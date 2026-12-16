#!/usr/bin/env python3
"""Cross-check x-rust against a real Xray-core binary over loopback.

Usage:
    set XRAY_BIN=D:\\tools\\xray\\xray.exe
    set XRUST_BIN=target\\debug\\x-rust.exe
    python tests\\xray_interop.py

Every case starts a TCP echo target, then tests both directions:
  * Xray server  <- x-rust client (SOCKS inbound)
  * x-rust server -> Xray client (SOCKS inbound)
"""
import json
import hashlib
import os
import socket
import ssl
import base64
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
XRAY = Path(os.environ.get("XRAY_BIN", r"D:\tools\xray\xray.exe"))
XRUST = Path(os.environ.get("XRUST_BIN", ROOT / "target" / "debug" / "x-rust.exe"))
CERT = ROOT / "tests" / "fixtures" / "localhost.crt"
KEY = ROOT / "tests" / "fixtures" / "localhost.key"
UUID = "00112233-4455-6677-8899-aabbccddeeff"
CERT_SHA256 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(CERT.read_text())).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.addr = self.listener.getsockname()
        threading.Thread(target=self._accept, daemon=True).start()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.udp_addr = self.udp.getsockname()
        threading.Thread(target=self._udp_echo, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    @staticmethod
    def _echo(c):
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    return
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def _udp_echo(self):
        while True:
            try:
                data, peer = self.udp.recvfrom(65535)
                self.udp.sendto(data, peer)
            except OSError:
                return


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def probe(proxy_port, target_addr, timeout=15):
    payload = bytes((i * 37 + 11) & 0xFF for i in range(90_000))
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "SOCKS greeting failed"
        host = socket.inet_aton(target_addr[0])
        s.sendall(b"\x05\x01\x00\x01" + host + target_addr[1].to_bytes(2, "big"))
        reply = s.recv(10)
        assert len(reply) == 10 and reply[:2] == b"\x05\x00", f"SOCKS CONNECT failed: {reply!r}"

        sender_error = []

        def sender():
            try:
                s.sendall(payload)
            except OSError as e:
                sender_error.append(e)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        got = bytearray()
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                raise AssertionError(f"early EOF after {len(got)}/{len(payload)} bytes")
            got.extend(chunk)
        t.join(timeout)
        assert not sender_error, f"sender failed: {sender_error!r}"
        assert bytes(got) == payload, "payload mismatch"
    finally:
        s.close()


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"EOF after {len(data)}/{n}")
        data.extend(chunk)
    return bytes(data)


def probe_udp(proxy_port, target_addr, timeout=15):
    control = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    control.settimeout(timeout)
    relay = None
    try:
        control.sendall(b"\x05\x01\x00")
        assert recv_exact(control, 2) == b"\x05\x00", "SOCKS greeting failed"
        control.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
        head = recv_exact(control, 4)
        assert head[0] == 5 and head[1] == 0, f"SOCKS UDP ASSOCIATE failed: {head!r}"
        if head[3] == 1:
            host = socket.inet_ntoa(recv_exact(control, 4))
        elif head[3] == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(control, 16))
        elif head[3] == 3:
            n = recv_exact(control, 1)[0]
            host = recv_exact(control, n).decode()
        else:
            raise AssertionError(f"bad BND address type {head[3]}")
        port = int.from_bytes(recv_exact(control, 2), "big")
        relay = ("127.0.0.1" if host in ("0.0.0.0", "::") else host, port)
        if ":" in relay[0]:
            relay = ("::1", port)

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        try:
            header = b"\x00\x00\x00\x01" + socket.inet_aton(target_addr[0]) + target_addr[1].to_bytes(2, "big")
            for payload in (b"udp-interop", bytes((i * 17 + 3) & 0xFF for i in range(1137))):
                udp.sendto(header + payload, relay)
                deadline = time.time() + timeout
                while True:
                    data, _ = udp.recvfrom(65535)
                    if len(data) >= len(header) and data[:len(header)] == header:
                        body = data[len(header):]
                        if body == payload:
                            break
                    if time.time() > deadline:
                        raise AssertionError("SOCKS5 UDP echo did not return matching datagram")
        finally:
            udp.close()
    finally:
        control.close()


def stream_for(kind):
    if kind == "tcp":
        return {}, {}
    if kind == "ws":
        return {"network": "ws", "wsSettings": {"path": "/x-rust"}}, {"network": "ws", "wsSettings": {"path": "/x-rust"}}
    if kind == "tls":
        srv = {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}}
        cli = {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": True}}
        return srv, cli
    if kind == "ws-tls":
        srv = {"network": "ws", "security": "tls", "wsSettings": {"path": "/x-rust"}, "tlsSettings": {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}}
        cli = {"network": "ws", "security": "tls", "wsSettings": {"path": "/x-rust"}, "tlsSettings": {"serverName": "localhost", "allowInsecure": True}}
        return srv, cli
    if kind == "grpc":
        opts = {"network": "grpc", "grpcSettings": {"serviceName": "xrust.Grpc"}}
        return opts, dict(opts)
    raise ValueError(kind)


def case(name, protocol, server_settings, client_settings, transport):
    udp = "-udp" in name
    srv_stream, cli_stream = stream_for(transport)
    print(f"[{name}] Xray server <- x-rust client ... ", end="", flush=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_port, cli_port = free_port(), free_port()
        xray_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": protocol, "settings": server_settings, "streamSettings": srv_stream}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        }
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {}}],
            "outbounds": [{"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream, "mux": {"enabled": False}}],
        }
        run_pair(name, "xray-server", xray_cfg, "x-rust-client", xrust_cfg, cli_port, td, udp)

    print("OK")
    print(f"[{name}] x-rust server -> Xray client ... ", end="", flush=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_port, cli_port = free_port(), free_port()
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": protocol, "settings": server_settings, "streamSettings": srv_stream}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        }
        xray_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": udp}}],
            "outbounds": [{"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream}],
        }
        run_pair(name, "x-rust-server", xrust_cfg, "xray-client", xray_cfg, cli_port, td, udp)
    print("OK")


def run_pair(name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp=False):
    configs = {server_kind: td / f"{server_kind}.json", client_kind: td / f"{client_kind}.json"}
    if server_kind == "xray-server":
        # Xray 26+ blocks private targets by default in freedom. Loopback echo
        # targets are intentional here.
        server_cfg["outbounds"][0]["settings"] = {"finalRules": [{"action": "allow"}]}
    if client_kind == "xray-client":
        stream = client_cfg.get("outbounds", [{}])[0].get("streamSettings", {})
        if stream.get("security") == "tls":
            # Xray 26 removed allowInsecure in favour of certificate pinning.
            tls = stream.setdefault("tlsSettings", {})
            tls.pop("allowInsecure", None)
            tls["pinnedPeerCertSha256"] = CERT_SHA256
    procs = []
    logs = []
    try:
        for kind, cfg in ((server_kind, server_cfg), (client_kind, client_cfg)):
            path = configs[kind]
            path.write_text(json.dumps(cfg), encoding="utf-8")
            exe = XRAY if kind.startswith("xray") else XRUST
            log = open(td / f"{kind}.log", "wb")
            logs.append(log)
            env = os.environ.copy()
            if kind.startswith("xray"):
                # Xray otherwise wraps UDP in Mux.Cool/XUDP cone mode; this
                # harness tests the direct VLESS UDP command.
                env["XRAY_CONE_DISABLED"] = "true"
            procs.append(subprocess.Popen([str(exe), "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT, env=env))
        echo = Echo()
        if not wait_port(client_port):
            raise AssertionError("client SOCKS port did not open")
        time.sleep(0.2)
        if udp:
            probe_udp(client_port, echo.udp_addr)
        else:
            probe(client_port, echo.addr)
    except Exception as e:
        for log in logs:
            log.flush()
        for p in procs:
            if p.poll() is None:
                p.kill()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for log in logs:
            log.close()
        detail = ""
        for kind in (server_kind, client_kind):
            p = td / f"{kind}.log"
            if p.exists():
                detail += f"\n--- {kind} log ---\n" + p.read_text(errors="replace")[-3000:]
        raise AssertionError(f"{name}: {e}{detail}")
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for log in logs:
            log.close()


def main():
    if not XRAY.exists() or not XRUST.exists():
        print(f"missing binary: XRAY_BIN={XRAY} XRUST_BIN={XRUST}")
        return 2

    vless_server = {"clients": [{"id": UUID}], "decryption": "none"}
    vless_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "encryption": "none"}]}]}
    vmess_server = {"clients": [{"id": UUID}]}
    vmess_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "security": "auto"}]}]}
    vmess_chacha_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "security": "chacha20-poly1305"}]}]}
    trojan_server = {"clients": [{"password": "interop-password"}]}
    trojan_client = lambda p: {"servers": [{"address": "127.0.0.1", "port": p, "password": "interop-password"}]}
    def proxy_client(p):
        return {"servers": [{"address": "127.0.0.1", "port": p, "users": []}]}

    def ss(method):
        return ({"method": method, "password": "interop-ss-password"},
                lambda p: {"servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": "interop-ss-password"}]})

    cases = [
        ("vless-tcp", "vless", vless_server, vless_client, "tcp"),
        ("vless-ws", "vless", vless_server, vless_client, "ws"),
        ("vless-tls", "vless", vless_server, vless_client, "tls"),
        ("vless-ws-tls", "vless", vless_server, vless_client, "ws-tls"),
        ("vless-grpc", "vless", vless_server, vless_client, "grpc"),
        ("vless-udp-tcp", "vless", vless_server, vless_client, "tcp"),
        ("vless-udp-ws-tls", "vless", vless_server, vless_client, "ws-tls"),
        ("vmess-aes-tcp", "vmess", vmess_server, vmess_client, "tcp"),
        ("vmess-chacha-ws", "vmess", vmess_server, vmess_chacha_client, "ws"),
        ("vmess-grpc", "vmess", vmess_server, vmess_chacha_client, "grpc"),
        ("trojan-tls", "trojan", trojan_server, trojan_client, "tls"),
        ("trojan-ws-tls", "trojan", trojan_server, trojan_client, "ws-tls"),
        ("trojan-udp-tls", "trojan", trojan_server, trojan_client, "tls"),
        ("trojan-udp-ws-tls", "trojan", trojan_server, trojan_client, "ws-tls"),
        ("socks5-tcp", "socks", {"auth": "noauth"}, proxy_client, "tcp"),
        ("http-tcp", "http", {}, proxy_client, "tcp"),
    ]
    for method in ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"):
        s, c = ss(method)
        cases.append((f"shadowsocks-{method}", "shadowsocks", {**s, "network": "tcp,udp"}, c, "tcp"))
    for method, key_len in (
        ("2022-blake3-aes-128-gcm", 16),
        ("2022-blake3-aes-256-gcm", 32),
        ("2022-blake3-chacha20-poly1305", 32),
    ):
        key = base64.b64encode(os.urandom(key_len)).decode()
        settings = {"method": method, "password": key, "network": "tcp,udp"}
        client_settings = lambda p, method=method, key=key: {
            "servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": key}]
        }
        cases.append((f"shadowsocks-{method}", "shadowsocks", settings, client_settings, "tcp"))

    # Classic AEAD UDP.
    for method in ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"):
        s, c = ss(method)
        cases.append((f"shadowsocks-{method}-udp", "shadowsocks", {**s, "network": "tcp,udp"}, c, "tcp"))

    # Shadowsocks 2022 single-user UDP.
    for method, key_len in (
        ("2022-blake3-aes-128-gcm", 16),
        ("2022-blake3-aes-256-gcm", 32),
        ("2022-blake3-chacha20-poly1305", 32),
    ):
        key = base64.b64encode(os.urandom(key_len)).decode()
        settings = {"method": method, "password": key, "network": "tcp,udp"}
        client_settings = lambda p, method=method, key=key: {
            "servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": key}]
        }
        cases.append((f"shadowsocks-{method}-udp", "shadowsocks", settings, client_settings, "tcp"))

    # Shadowsocks 2022 multi-user: server/master PSK + per-user PSK, client joins them with ":".
    for method, key_len in (
        ("2022-blake3-aes-128-gcm", 16),
        ("2022-blake3-aes-256-gcm", 32),
    ):
        master = base64.b64encode(os.urandom(key_len)).decode()
        user = base64.b64encode(os.urandom(key_len)).decode()
        settings = {
            "method": method,
            "password": master,
            "clients": [{"password": user, "email": "interop@example.com"}],
            "network": "tcp,udp",
        }
        client_password = f"{master}:{user}"
        for suffix, udp in (("", False), ("-udp", True)):
            client_settings = lambda p, method=method, password=client_password: {
                "servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]
            }
            cases.append((f"shadowsocks-2022-multi-{method}{suffix}", "shadowsocks", settings, client_settings, "tcp"))

    # Classic Shadowsocks multi-user AEAD server (four methods, each with its own password).
    classic_users = [
        {"method": "aes-128-gcm", "password": "classic-one"},
        {"method": "aes-256-gcm", "password": "classic-two"},
        {"method": "chacha20-ietf-poly1305", "password": "classic-three"},
        {"method": "xchacha20-ietf-poly1305", "password": "classic-four"},
    ]
    for method, password, suffix in (
        ("xchacha20-ietf-poly1305", "classic-four", ""),
        ("chacha20-ietf-poly1305", "classic-three", "-udp"),
    ):
        client_settings = lambda p, method=method, password=password: {
            "servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]
        }
        cases.append(
            (f"shadowsocks-classic-multi{suffix}", "shadowsocks", {"clients": classic_users, "network": "tcp,udp"}, client_settings, "tcp")
        )

    filters = sys.argv[1:]
    if filters:
        cases = [c for c in cases if any(f in c[0] for f in filters)]

    failures = []
    for name, protocol, s, c, t in cases:
        try:
            case(name, protocol, s, c, t)
        except Exception as e:
            failures.append((name, e))
            print("FAIL")
            print(e)
    if failures:
        print(f"\n{len(failures)} failure(s): {', '.join(n for n, _ in failures)}")
        return 1
    print(f"\nAll {len(cases)} Xray interop cases passed in both directions.")
    return 0


# --- P3 ---
#
# Protocol-layer scenarios: Mux.Cool/XUDP, VMess UDP, Shadowsocks 2022 relay
# server, SIP003 (local only, not run here) and VLESS Encryption.

import re


def _xray_version_p3():
    """Returns the Xray version tuple (major, minor) or None."""
    try:
        out = subprocess.check_output([str(XRAY), "version"], text=True, timeout=10, stderr=subprocess.DEVNULL)
    except Exception:
        return None
    m = re.search(r"Xray\s+(\d+)\.(\d+)", out)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _xray_tls_pin_p3():
    """Xray 26+ removed allowInsecure in favour of certificate pinning."""
    v = _xray_version_p3()
    return v is None or v[0] >= 26


def run_pair_p3(name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp=False):
    configs = {server_kind: td / f"{server_kind}.json", client_kind: td / f"{client_kind}.json"}
    if server_kind == "xray-server":
        server_cfg["outbounds"][0]["settings"] = {"finalRules": [{"action": "allow"}]}
    if client_kind == "xray-client":
        stream = client_cfg.get("outbounds", [{}])[0].get("streamSettings", {})
        if stream.get("security") == "tls":
            tls = stream.setdefault("tlsSettings", {})
            if _xray_tls_pin_p3():
                tls.pop("allowInsecure", None)
                tls["pinnedPeerCertSha256"] = CERT_SHA256
            else:
                tls["allowInsecure"] = True
    procs = []
    logs = []
    try:
        for kind, cfg in ((server_kind, server_cfg), (client_kind, client_cfg)):
            path = configs[kind]
            path.write_text(json.dumps(cfg), encoding="utf-8")
            exe = XRAY if kind.startswith("xray") else XRUST
            log = open(td / f"{kind}.log", "wb")
            logs.append(log)
            env = os.environ.copy()
            if kind.startswith("xray"):
                env["XRAY_CONE_DISABLED"] = "true"
            procs.append(subprocess.Popen([str(exe), "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT, env=env))
        echo = Echo()
        if not wait_port(client_port):
            raise AssertionError("client SOCKS port did not open")
        time.sleep(0.2)
        if udp:
            probe_udp(client_port, echo.udp_addr)
        else:
            probe(client_port, echo.addr)
    except Exception as e:
        for log in logs:
            log.flush()
        for p in procs:
            if p.poll() is None:
                p.kill()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for log in logs:
            log.close()
        detail = ""
        for kind in (server_kind, client_kind):
            p = td / f"{kind}.log"
            if p.exists():
                detail += f"\n--- {kind} log ---\n" + p.read_text(errors="replace")[-3000:]
        raise AssertionError(f"{name}: {e}{detail}")
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for log in logs:
            log.close()


def case_p3(name, protocol, server_settings, client_settings, transport, mux=None, udp=None):
    """Like case(), but both the x-rust and Xray clients can enable mux and
    the Xray TLS trust settings follow the binary's version."""
    if udp is None:
        udp = "-udp" in name
    srv_stream, cli_stream = stream_for(transport)
    print(f"[{name}] Xray server <- x-rust client ... ", end="", flush=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_port, cli_port = free_port(), free_port()
        xray_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": protocol, "settings": server_settings, "streamSettings": srv_stream}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        }
        outbound = {"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream}
        if mux:
            outbound["mux"] = mux
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {}}],
            "outbounds": [outbound],
        }
        run_pair_p3(name, "xray-server", xray_cfg, "x-rust-client", xrust_cfg, cli_port, td, udp)
    print("OK")
    print(f"[{name}] x-rust server -> Xray client ... ", end="", flush=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_port, cli_port = free_port(), free_port()
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": protocol, "settings": server_settings, "streamSettings": srv_stream}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        }
        outbound = {"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream}
        if mux:
            outbound["mux"] = mux
        xray_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": udp}}],
            "outbounds": [outbound],
        }
        run_pair_p3(name, "x-rust-server", xrust_cfg, "xray-client", xray_cfg, cli_port, td, udp)
    print("OK")


def relay_case_p3(name, method, key_len, relay_is_xrust, udp=False):
    """Shadowsocks 2022 relay server: Xray client -> relay -> final hop."""
    relay_psk = base64.b64encode(os.urandom(key_len)).decode()
    user_psk = base64.b64encode(os.urandom(key_len)).decode()
    relay_port, final_port, cli_port = free_port(), free_port(), free_port()
    relay_settings = {
        "method": method, "password": relay_psk, "network": "tcp,udp",
        "clients": [{"password": user_psk, "address": "127.0.0.1", "port": final_port, "email": "relay@example.com"}],
    }
    final_settings = {"method": method, "password": user_psk, "network": "tcp,udp"}
    client_settings = {"servers": [{"address": "127.0.0.1", "port": relay_port, "method": method, "password": f"{relay_psk}:{user_psk}"}]}
    label = "x-rust" if relay_is_xrust else "xray"
    print(f"[{name}] Xray client -> {label} relay -> x-rust final ... ", end="", flush=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        final_exe = XRUST
        relay_exe = XRUST if relay_is_xrust else XRAY
        procs, logs = [], []

        def spawn(exe, cfg, kind):
            path = td / f"{kind}.json"
            path.write_text(json.dumps(cfg), encoding="utf-8")
            log = open(td / f"{kind}.log", "wb")
            logs.append(log)
            env = os.environ.copy()
            env["XRAY_CONE_DISABLED"] = "true"
            procs.append(subprocess.Popen([str(exe), "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT, env=env))

        spawn(final_exe, {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": final_port, "protocol": "shadowsocks", "settings": final_settings}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        }, "final")
        spawn(relay_exe, {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": relay_port, "protocol": "shadowsocks", "settings": relay_settings}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
        }, "relay")
        spawn(XRAY, {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": udp}}],
            "outbounds": [{"tag": "proxy", "protocol": "shadowsocks", "settings": client_settings}],
        }, "client")
        echo = Echo()
        try:
            if not wait_port(cli_port):
                raise AssertionError("client SOCKS port did not open")
            time.sleep(0.2)
            if udp:
                probe_udp(cli_port, echo.udp_addr)
            else:
                probe(cli_port, echo.addr)
        except Exception as e:
            detail = ""
            for kind in ("final", "relay", "client"):
                p = td / f"{kind}.log"
                if p.exists():
                    detail += f"\n--- {kind} log ---\n" + p.read_text(errors="replace")[-2000:]
            raise AssertionError(f"{name}: {e}{detail}")
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for p in procs:
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            for log in logs:
                log.close()
    print("OK")


def vless_encryption_pairs_p3():
    """Returns [(decryption, encryption)] pairs from `xray vlessenc`, or None
    when the binary predates VLESS Encryption."""
    try:
        out = subprocess.check_output([str(XRAY), "vlessenc"], text=True, timeout=10, stderr=subprocess.DEVNULL)
    except Exception:
        return None
    dec = re.findall(r'"decryption":\s*"([^"]+)"', out)
    enc = re.findall(r'"encryption":\s*"([^"]+)"', out)
    pairs = list(zip(dec, enc))
    return pairs or None


def vless_encryption_case_p3(name, decryption, encryption, tls=False):
    """VLESS Encryption: both directions, two probes so the second connection
    exercises 0-RTT ticket resumption."""
    srv_stream, cli_stream = stream_for("tls" if tls else "tcp")
    server_settings = {"clients": [{"id": UUID}], "decryption": decryption}
    for direction in ("xray-server", "xray-client"):
        print(f"[{name}] {direction} ... ", end="", flush=True)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            srv_port, cli_port = free_port(), free_port()
            client_settings = {"vnext": [{"address": "127.0.0.1", "port": srv_port,
                                          "users": [{"id": UUID, "encryption": encryption}]}]}
            if direction == "xray-server":
                server_kind, client_kind = "xray-server", "x-rust-client"
                server_cfg = {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": "vless", "settings": server_settings, "streamSettings": srv_stream}],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
                }
                client_cfg = {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {}}],
                    "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": client_settings, "streamSettings": cli_stream, "mux": {"enabled": False}}],
                }
            else:
                server_kind, client_kind = "x-rust-server", "xray-client"
                server_cfg = {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": "vless", "settings": server_settings, "streamSettings": srv_stream}],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
                }
                client_cfg = {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
                    "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": client_settings, "streamSettings": cli_stream, "mux": {"enabled": False}}],
                }
            procs, logs = [], []
            try:
                for kind, cfg in ((server_kind, server_cfg), (client_kind, client_cfg)):
                    path = td / f"{kind}.json"
                    path.write_text(json.dumps(cfg), encoding="utf-8")
                    exe = XRAY if kind.startswith("xray") else XRUST
                    log = open(td / f"{kind}.log", "wb")
                    logs.append(log)
                    env = os.environ.copy()
                    env["XRAY_CONE_DISABLED"] = "true"
                    procs.append(subprocess.Popen([str(exe), "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT, env=env))
                echo = Echo()
                if not wait_port(cli_port):
                    raise AssertionError("client SOCKS port did not open")
                time.sleep(0.2)
                probe(cli_port, echo.addr)
                probe(cli_port, echo.addr)
            except Exception as e:
                detail = ""
                for kind in (server_kind, client_kind):
                    p = td / f"{kind}.log"
                    if p.exists():
                        detail += f"\n--- {kind} log ---\n" + p.read_text(errors="replace")[-3000:]
                raise AssertionError(f"{name} ({direction}): {e}{detail}")
            finally:
                for p in procs:
                    if p.poll() is None:
                        p.kill()
                for p in procs:
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                for log in logs:
                    log.close()
        print("OK")


def main_p3():
    if not XRAY.exists() or not XRUST.exists():
        print(f"missing binary: XRAY_BIN={XRAY} XRUST_BIN={XRUST}")
        return 2
    vless_server = {"clients": [{"id": UUID}], "decryption": "none"}
    vless_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "encryption": "none"}]}]}
    vmess_server = {"clients": [{"id": UUID}]}
    vmess_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "security": "auto"}]}]}
    trojan_server = {"clients": [{"password": "interop-password"}]}
    trojan_client = lambda p: {"servers": [{"address": "127.0.0.1", "port": p, "password": "interop-password"}]}
    mux = {"enabled": True, "concurrency": 8}
    cases = [
        ("mux-vless-tcp", "vless", vless_server, vless_client, "tcp", mux, False),
        ("mux-vless-udp", "vless", vless_server, vless_client, "tcp", mux, True),
        ("mux-vmess-tcp", "vmess", vmess_server, vmess_client, "tcp", mux, False),
        ("mux-vmess-udp", "vmess", vmess_server, vmess_client, "tcp", mux, True),
        ("mux-trojan-tcp", "trojan", trojan_server, trojan_client, "tls", mux, False),
        ("mux-trojan-udp", "trojan", trojan_server, trojan_client, "tls", mux, True),
        ("vmess-udp-tcp", "vmess", vmess_server, vmess_client, "tcp", None, True),
        ("vmess-udp-ws-tls", "vmess", vmess_server, vmess_client, "ws-tls", None, True),
    ]
    filters = sys.argv[1:]
    if filters:
        cases = [c for c in cases if any(f in c[0] for f in filters)]
    failures = []
    for name, protocol, s, c, t, m, udp in cases:
        try:
            case_p3(name, protocol, s, c, t, mux=m, udp=udp)
        except Exception as e:
            failures.append((name, e))
            print("FAIL")
            print(e)

    relay_cases = [
        ("shadowsocks-2022-relay-tcp", "2022-blake3-aes-128-gcm", 16, True, False),
        ("shadowsocks-2022-relay-udp", "2022-blake3-aes-128-gcm", 16, True, True),
        ("shadowsocks-2022-relay-aes256-tcp", "2022-blake3-aes-256-gcm", 32, True, False),
        ("shadowsocks-2022-relay-xray-server-tcp", "2022-blake3-aes-128-gcm", 16, False, False),
    ]
    for name, method, key_len, relay_is_xrust, udp in relay_cases:
        if filters and not any(f in name for f in filters):
            continue
        try:
            relay_case_p3(name, method, key_len, relay_is_xrust, udp)
        except Exception as e:
            failures.append((name, e))
            print("FAIL")
            print(e)

    pairs = vless_encryption_pairs_p3()
    if pairs:
        for i, (decryption, encryption) in enumerate(pairs):
            label = "x25519" if i == 0 else "mlkem768"
            name = f"vless-encryption-{label}"
            if filters and not any(f in name for f in filters):
                continue
            try:
                vless_encryption_case_p3(name, decryption, encryption)
            except Exception as e:
                failures.append((name, e))
                print("FAIL")
                print(e)
    else:
        print("[vless-encryption] skipped: this Xray binary has no `vlessenc` command (v1.8.20 predates VLESS Encryption)")

    # VMess security "none" was removed in Xray 26; only v1.8.x accepts it.
    ver = _xray_version_p3()
    if ver is not None and ver[0] < 26:
        vmess_none_client = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p,
                                                  "users": [{"id": UUID, "security": "none"}]}]}
        none_cases = [
            ("vmess-none-tcp", False),
            ("vmess-none-udp", True),
        ]
        for name, udp in none_cases:
            if filters and not any(f in name for f in filters):
                continue
            try:
                case_p3(name, "vmess", vmess_server, vmess_none_client, "tcp", mux=None, udp=udp)
            except Exception as e:
                failures.append((name, e))
                print("FAIL")
                print(e)
    else:
        print("[vmess-none] skipped: Xray 26 removed VMess security \"none\"")

    if failures:
        print(f"\n{len(failures)} P3 failure(s): {', '.join(n for n, _ in failures)}")
        return 1
    print("\nAll P3 interop cases passed.")
    return 0


if __name__ == "__main__":
    # The original run_pair() always switches an Xray TLS client to
    # pinnedPeerCertSha256 (Xray 26+). Xray 1.8.20 only understands
    # allowInsecure, so the version-aware runner from the P3 block above
    # replaces it at runtime (the original definition is left untouched).
    run_pair = run_pair_p3
    rc = main()
    if rc == 0:
        rc = main_p3()
    sys.exit(rc)
