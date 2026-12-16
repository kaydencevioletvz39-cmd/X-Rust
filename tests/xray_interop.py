#!/usr/bin/env python3
"""Cross-check x-rust against real Xray-core binaries over loopback.

Works on Linux, macOS and Windows. Only the Python standard library is used.

Usage:
    # one Xray-core binary (version detected from `xray version`)
    XRAY_BIN=/path/to/xray XRUST_BIN=target/debug/x-rust python3 tests/xray_interop.py

    # both pinned kernels (Xray-core v1.8.20 and v26.11.9)
    XRAY_BIN_1_8_20=/path/to/xray-1.8.20 XRAY_BIN_26_11_9=/path/to/xray-26.11.9 \
        python3 tests/xray_interop.py

    # explicit flags, filters and a machine-readable report
    python3 tests/xray_interop.py --version both \
        --xray-bin-1.8.20 /opt/xray-1.8.20/xray --xray-bin-26.11.9 /opt/xray/xray \
        --json target/tmp/xray-interop.json vless trojan

Every case starts a TCP (and UDP) echo target, then tests both directions:
  * Xray server  <- x-rust client (SOCKS inbound)
  * x-rust server -> Xray client (SOCKS inbound)

Pinned kernels: Xray-core **1.8.20** and **26.11.9**. Environment variables
XRAY_BIN_1_8_20 / XRAY_BIN_26_11_9 (or --xray-bin-1.8.20 / --xray-bin-26.11.9)
select the binaries; a generic XRAY_BIN / --xray-bin is used for every
requested version that has no dedicated binary. The detected version is always
reported so a mislabeled binary cannot go unnoticed.

Output: one human-readable line per case and direction, then a final line

    XRAY_INTEROP_RESULT {"tool": "xray_interop", ...}

with the full machine-readable report (also written to --json PATH when given).
Exit status is 0 only when every case passed in both directions on every
selected kernel.
"""
import argparse
import base64
import hashlib
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""
CERT = ROOT / "tests" / "fixtures" / "localhost.crt"
KEY = ROOT / "tests" / "fixtures" / "localhost.key"
UUID = "00112233-4455-6677-8899-aabbccddeeff"
CERT_SHA256 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(CERT.read_text())).hexdigest()

# The two Xray-core versions this harness is pinned to.
PINNED_VERSIONS = ("1.8.20", "26.11.9")
ENV_KEYS = {v: "XRAY_BIN_" + v.replace(".", "_") for v in PINNED_VERSIONS}


def default_xrust():
    return Path(os.environ.get("XRUST_BIN", ROOT / "target" / "debug" / ("x-rust" + EXE)))


# ---------------------------------------------------------------------------
# Scenario registry
# ---------------------------------------------------------------------------

#: Scenarios to run. Each entry is ``(name, protocol, server_settings,
#: client_settings, transport)``; see :func:`register`.
CASES = []


def register(name, protocol, server_settings, client_settings, transport):
    """Adds one interop scenario.

    ``server_settings`` is a dict (or a callable(port) -> dict) used verbatim
    as the inbound's ``settings``. ``client_settings`` is a callable(port) ->
    dict producing the outbound's ``settings``. ``transport`` is one of
    ``tcp``, ``ws``, ``tls``, ``ws-tls`` or ``grpc``. A scenario whose name
    contains ``-udp`` is driven through SOCKS5 UDP ASSOCIATE instead of a TCP
    echo.
    """
    CASES.append((name, protocol, server_settings, client_settings, transport))


# ---------------------------------------------------------------------------
# Loopback helpers
# ---------------------------------------------------------------------------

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


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"EOF after {len(data)}/{n}")
        data.extend(chunk)
    return bytes(data)


def probe(proxy_port, target_addr, timeout=15):
    payload = bytes((i * 37 + 11) & 0xFF for i in range(90_000))
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        assert recv_exact(s, 2) == b"\x05\x00", "SOCKS greeting failed"
        host = socket.inet_aton(target_addr[0])
        s.sendall(b"\x05\x01\x00\x01" + host + target_addr[1].to_bytes(2, "big"))
        reply = recv_exact(s, 10)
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


# ---------------------------------------------------------------------------
# Kernels
# ---------------------------------------------------------------------------

class Kernel:
    """One Xray-core binary to compare against."""

    def __init__(self, requested, path):
        self.requested = requested
        self.path = Path(path)
        self.version = detect_xray_version(self.path)
        self.major = major_version(self.version or requested)

    def label(self):
        return self.version or self.requested


def detect_xray_version(path):
    try:
        out = subprocess.run([str(path), "version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"Xray\s+(\d+\.\d+\.\d+)", out)
    return match.group(1) if match else None


def major_version(version):
    try:
        return int(str(version).split(".")[0])
    except (ValueError, IndexError):
        return 0


def is_modern(kernel):
    """Xray 26.x semantics: `pinnedPeerCertSha256` instead of `allowInsecure`,
    and freedom blocks loopback targets unless `finalRules` allows them."""
    return kernel.major >= 2


def prepare_configs(kernel, server_kind, server_cfg, client_kind, client_cfg):
    """Applies the per-version configuration differences in place."""
    if server_kind == "xray-server":
        # Xray 26+ blocks private targets by default in freedom. Loopback echo
        # targets are intentional here.
        if is_modern(kernel):
            server_cfg["outbounds"][0]["settings"] = {"finalRules": [{"action": "allow"}]}
    if client_kind == "xray-client":
        stream = client_cfg.get("outbounds", [{}])[0].get("streamSettings", {})
        if stream.get("security") == "tls":
            tls = stream.setdefault("tlsSettings", {})
            if is_modern(kernel):
                # Xray 26 removed allowInsecure in favour of certificate pinning.
                tls.pop("allowInsecure", None)
                tls["pinnedPeerCertSha256"] = CERT_SHA256
            else:
                # Xray 1.8.20 has allowInsecure; the 26.x pin field is ignored
                # there, so keep the simple insecure flag for the test cert.
                tls.pop("pinnedPeerCertSha256", None)
                tls["allowInsecure"] = True


# ---------------------------------------------------------------------------
# Running one direction of one case
# ---------------------------------------------------------------------------

def run_pair(kernel, xrust, name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp=False):
    configs = {server_kind: td / f"{server_kind}.json", client_kind: td / f"{client_kind}.json"}
    prepare_configs(kernel, server_kind, server_cfg, client_kind, client_cfg)
    procs = []
    logs = []
    try:
        for kind, cfg in ((server_kind, server_cfg), (client_kind, client_cfg)):
            path = configs[kind]
            path.write_text(json.dumps(cfg), encoding="utf-8")
            exe = kernel.path if kind.startswith("xray") else xrust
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


def build_direction_configs(protocol, server_settings, client_settings, transport, srv_port, cli_port, direction):
    """Returns ``(server_kind, server_cfg, client_kind, client_cfg, client_port)``."""
    udp = "-udp" in direction["name"]
    srv_stream, cli_stream = stream_for(transport)
    server_settings = server_settings(srv_port) if callable(server_settings) else server_settings
    if direction["server_kind"] == "xray-server":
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
        return "xray-server", xray_cfg, "x-rust-client", xrust_cfg, cli_port, udp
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
    return "x-rust-server", xrust_cfg, "xray-client", xray_cfg, cli_port, udp


def run_case(kernel, xrust, case, quiet=False):
    """Runs both directions of one scenario; returns a list of result dicts."""
    name, protocol, server_settings, client_settings, transport = case
    results = []
    for direction in (
        {"name": name, "server_kind": "xray-server", "label": "Xray server <- x-rust client"},
        {"name": name, "server_kind": "x-rust-server", "label": "x-rust server -> Xray client"},
    ):
        started = time.time()
        result = {
            "name": name,
            "protocol": protocol,
            "transport": transport,
            "udp": "-udp" in name,
            "kernel": kernel.label(),
            "kernel_requested": kernel.requested,
            "direction": direction["server_kind"],
            "ok": False,
            "error": None,
            "duration_ms": 0,
        }
        if not quiet:
            print(f"[{kernel.label()}] [{name}] {direction['label']} ... ", end="", flush=True)
        try:
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                srv_port, cli_port = free_port(), free_port()
                server_kind, server_cfg, client_kind, client_cfg, client_port, udp = build_direction_configs(
                    protocol, server_settings, client_settings, transport, srv_port, cli_port, direction
                )
                run_pair(kernel, xrust, name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp)
            result["ok"] = True
            if not quiet:
                print("OK")
        except Exception as e:  # noqa: BLE001 - every failure is reported
            result["error"] = str(e)
            if not quiet:
                print("FAIL")
                print(e)
        result["duration_ms"] = int((time.time() - started) * 1000)
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Built-in scenarios
# ---------------------------------------------------------------------------

def build_cases():
    """The protocol matrix verified against both pinned Xray-core versions."""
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
        for suffix, _udp in (("", False), ("-udp", True)):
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
    return cases


for _case in build_cases():
    CASES.append(_case)
del _case


# ---------------------------------------------------------------------------
# Kernel resolution
# ---------------------------------------------------------------------------

def resolve_kernels(args):
    """Returns the list of kernels selected by the command line."""
    explicit = {}
    for version in PINNED_VERSIONS:
        flag = getattr(args, "xray_bin_" + version.replace(".", "_"), None)
        path = flag or os.environ.get(ENV_KEYS[version])
        if path:
            explicit[version] = path
    generic = args.xray_bin or os.environ.get("XRAY_BIN") or shutil_which("xray")
    wanted = args.version
    if wanted in (None, "auto"):
        wanted = "both" if len(explicit) > 1 else ("both" if explicit and not generic else "auto")
    selected = []
    if wanted == "auto":
        if explicit:
            selected = list(explicit)
        elif generic:
            # A generic XRAY_BIN is not tied to a version: the detected
            # `xray version` decides the configuration semantics.
            selected = ["auto"]
        else:
            return []
    elif wanted == "both":
        selected = list(PINNED_VERSIONS)
    else:
        selected = [wanted]
    kernels = []
    for version in selected:
        path = explicit.get(version) or generic
        if not path:
            raise SystemExit(
                f"no Xray-core binary for {version}: set XRAY_BIN_{version.replace('.', '_')} or XRAY_BIN (or pass --xray-bin / --xray-bin-{version})"
            )
        if not Path(path).exists():
            raise SystemExit(f"Xray-core binary for {version} does not exist: {path}")
        kernels.append(Kernel(version, path))
    return kernels


def shutil_which(name):
    from shutil import which

    return which(name)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="X-Rust <-> Xray-core interop harness", epilog=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("filters", nargs="*", help="only run cases whose name contains one of these substrings")
    parser.add_argument("--version", choices=("auto", "both") + PINNED_VERSIONS, default="auto", help="Xray-core version(s) to compare against (default: auto)")
    parser.add_argument("--xray-bin", help="Xray-core binary used for every version without a dedicated binary (default: $XRAY_BIN or `xray` on PATH)")
    parser.add_argument("--xray-bin-1.8.20", dest="xray_bin_1_8_20", help="Xray-core v1.8.20 binary (default: $XRAY_BIN_1_8_20)")
    parser.add_argument("--xray-bin-26.11.9", dest="xray_bin_26_11_9", help="Xray-core v26.11.9 binary (default: $XRAY_BIN_26_11_9)")
    parser.add_argument("--xrust-bin", default=os.environ.get("XRUST_BIN", str(default_xrust())), help="x-rust binary (default: $XRUST_BIN or target/debug/x-rust)")
    parser.add_argument("--json", help="write the machine-readable report to this path")
    parser.add_argument("--list", action="store_true", help="list scenario names and exit")
    parser.add_argument("--quiet", action="store_true", help="only print failures and the final report")
    args = parser.parse_args(argv)

    xrust = Path(args.xrust_bin)
    cases = list(CASES)
    if args.filters:
        cases = [c for c in cases if any(f in c[0] for f in args.filters)]
    if args.list:
        for case in cases:
            print(case[0])
        return 0
    if not xrust.exists():
        print(f"missing x-rust binary: {xrust}", file=sys.stderr)
        return 2

    kernels = resolve_kernels(args)
    if not kernels:
        print("missing Xray-core binary: set XRAY_BIN, XRAY_BIN_1_8_20, XRAY_BIN_26_11_9 or pass --xray-bin", file=sys.stderr)
        return 2

    report = {
        "tool": "xray_interop",
        "platform": platform.system(),
        "python": platform.python_version(),
        "xrust_bin": str(xrust),
        "xrust_version": detect_xrust_version(xrust),
        "kernels": [
            {"requested": k.requested, "detected": k.version, "bin": str(k.path), "major": k.major} for k in kernels
        ],
        "filters": args.filters,
        "results": [],
        "summary": {},
    }
    for kernel in kernels:
        if not args.quiet:
            print(f"== Xray-core {kernel.label()} ({kernel.path}) ==")
    total = passed = 0
    kernel_summary_keys = {}
    for kernel in kernels:
        kernel_results = []
        for case in cases:
            kernel_results.extend(run_case(kernel, xrust, case, quiet=args.quiet))
        report["results"].extend(kernel_results)
        ok = sum(1 for r in kernel_results if r["ok"])
        total += len(kernel_results)
        passed += ok
        key = kernel.label()
        if key in report["summary"]:
            key = f"{key} ({kernel.requested})"
        report["summary"][key] = {
            "total": len(kernel_results),
            "passed": ok,
            "failed": len(kernel_results) - ok,
            "cases": len(cases),
        }
        kernel_summary_keys[kernel.label()] = key
    failures = [r for r in report["results"] if not r["ok"]]
    report["summary"]["total"] = total
    report["summary"]["passed"] = passed
    report["summary"]["failed"] = len(failures)
    report["ok"] = not failures

    if not args.quiet:
        for kernel in kernels:
            stats = report["summary"][kernel_summary_keys[kernel.label()]]
            print(f"Xray-core {kernel.label()}: {stats['passed']}/{stats['total']} directions passed across {stats['cases']} cases")
    if failures:
        print(f"\n{len(failures)} failure(s):")
        for r in failures:
            print(f"  [{r['kernel']}] {r['name']} ({r['direction']}): {(r['error'] or '').splitlines()[0]}")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("XRAY_INTEROP_RESULT " + json.dumps(report, ensure_ascii=False))
    return 0 if not failures else 1


def detect_xrust_version(path):
    try:
        out = subprocess.run([str(path), "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"x-rust\s+(\S+)", out)
    return match.group(1) if match else None


# ===========================================================================
# P1/P2/P3 extension point: append new scenario blocks ABOVE this line and
# register them with `register(name, protocol, server_settings,
# client_settings, transport)` (or append a tuple to `CASES`). Scenarios run
# for every selected Xray-core version and both directions.
# ===========================================================================

if __name__ == "__main__":
    sys.exit(main())
