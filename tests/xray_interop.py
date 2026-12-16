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

REALITY: the `p1-offline-*` cases use a local TLS 1.3 server as the REALITY
`dest` and run by default (no external network). The dest is the Go helper in
tests/reality_dest (X25519 only, GODEBUG=tlsmlkem=0; the Go toolchain is found
on PATH or via GO_BIN), which lets both directions run. Without Go the harness
falls back to a Python ssl dest, which only supports the "x-rust REALITY server
<- Xray REALITY client" direction (Xray's REALITY server rejects the Python
server flight). The external-dest `p1-*-reality` cases (both directions) are
opt-in with XRUST_INTEROP_REALITY=1; set XRUST_INTEROP_REALITY_DEST=host:port
to use another dest.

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

def _port_free_tcp_udp(port):
    """True when `port` can be bound for both TCP and UDP on 127.0.0.1.

    Interop inbounds listen on the same port for TCP and UDP, and on Linux the
    ephemeral range is shared between the two protocols: a port the OS hands
    out as "free" for TCP may already be held by an unrelated UDP socket.
    """
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        tcp.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        tcp.close()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        udp.close()
    return True


_LAST_FREE_PORT = None


def free_port(attempts=64):
    """Returns a loopback port that is currently free for both TCP and UDP.

    The port returned by the previous call is never handed out again, so a
    pair of consecutive calls (server port, client port) cannot collide.
    """
    global _LAST_FREE_PORT
    for _ in range(attempts):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        finally:
            probe.close()
        if port != _LAST_FREE_PORT and _port_free_tcp_udp(port):
            _LAST_FREE_PORT = port
            return port
    raise RuntimeError(f"no loopback port free for both TCP and UDP after {attempts} attempts")


# A bind race between `free_port()` and the processes under test shows up as a
# startup error from either kernel. The port was free when probed, so retrying
# the case with fresh ports is the right recovery.
_PORT_BUSY_MARKERS = (
    "address already in use",
    "os error 98",  # Linux EADDRINUSE
    "os error 48",  # macOS EADDRINUSE
    "os error 10048",  # Windows WSAEADDRINUSE
    "only one usage of each socket address",
)


def _is_port_conflict(error):
    # Go (Xray) says "bind: address already in use" (lowercase), Rust says
    # "Address already in use (os error 98)", Windows says "Only one usage...".
    # Match case-insensitively so a bind race in either kernel is retried.
    text = str(error).lower()
    return any(marker in text for marker in _PORT_BUSY_MARKERS)


def _run_with_port_retry(fn, label=None, attempts=3):
    """Runs ``fn()``; retries with fresh ports when a bind conflict happens.

    The legacy P1/P2/P3 blocks build their own configs (with new ports) inside
    ``fn``, so retrying the whole case is the simplest recovery from a port
    race between ``free_port()`` and the kernel binding the port.
    """
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except Exception as e:
            if attempt < attempts and _is_port_conflict(e):
                suffix = f" {label}" if label else ""
                print(f"RETRY{suffix} {attempt}/{attempts - 1} (port race)")
                continue
            raise
    return None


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

def _run_pair_new(kernel, xrust, name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp=False):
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
        max_attempts = 3  # first try + up to 2 retries with fresh ports
        for attempt in range(1, max_attempts + 1):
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
                    print("OK" if attempt == 1 else f"OK (attempt {attempt})")
                break
            except Exception as e:  # noqa: BLE001 - every failure is reported
                if _is_port_conflict(e) and attempt < max_attempts:
                    if not quiet:
                        print(f"RETRY {attempt}/{max_attempts - 1} (port race)")
                    continue
                result["error"] = str(e)
                if not quiet:
                    print("FAIL")
                    print(e)
                break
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
    global _SELECTED_KERNELS
    _SELECTED_KERNELS = kernels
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


# ===========================================================================
# Compatibility layer for the P1/P2/P3 blocks appended below: they were
# written against the older single-kernel harness. `run_pair` dispatches on
# the first argument so both the new harness and the legacy blocks work.
# ===========================================================================

XRAY = Path(os.environ.get("XRAY_BIN") or "xray")
XRUST = Path(os.environ.get("XRUST_BIN") or str(default_xrust()))
_SELECTED_KERNELS = []


def _legacy_filters():
    """Positional case filters from argv, ignoring harness options and their values."""
    takes_value = {"--version", "--xray-bin", "--xray-bin-1.8.20", "--xray-bin-26.11.9", "--xrust-bin", "--json"}
    out = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in takes_value:
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def _legacy_kernel():
    if _SELECTED_KERNELS:
        return _SELECTED_KERNELS[0]
    return Kernel("auto", XRAY)


def _run_pair_legacy(name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp=False):
    return _run_pair_new(_legacy_kernel(), XRUST, name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, udp)


def run_pair(*args, **kwargs):
    if args and isinstance(args[0], Kernel):
        return _run_pair_new(*args, **kwargs)
    return _run_pair_legacy(*args, **kwargs)



# --- P1 ---
def _p1_xray_major_version():
    try:
        output = subprocess.check_output([str(XRAY), "version"], stderr=subprocess.STDOUT, timeout=5)
        import re
        match = re.search(r"Xray (\d+)\.", output.decode(errors="replace"))
        return int(match.group(1)) if match else 0
    except Exception:
        return 0


def _go_binary():
    """Path to the Go toolchain, or None (GO_BIN overrides PATH lookup)."""
    candidate = os.environ.get("GO_BIN") or shutil_which("go")
    return candidate if candidate and Path(candidate).exists() else None


class RealityDest:
    """Local TLS 1.3 server used as an offline REALITY ``dest``.

    Preferred: the Go helper in ``tests/reality_dest`` (standard library only),
    run with ``GODEBUG=tlsmlkem=0`` so it offers X25519 only. Xray 26's REALITY
    server replays the dest's ServerHello and rejects the OpenSSL/Python server
    flight (X25519MLKEM768, different encrypted-extensions record shape), so
    with the Go dest **both** REALITY directions run fully offline.

    Fallback when no Go toolchain is available: a Python ``ssl`` TLS 1.3
    server. Xray's REALITY server rejects its flight, so only the
    "x-rust server <- Xray client" direction can run (x-rust's REALITY server
    only touches ``dest`` for the fallback path). ``self.directions`` tells the
    caller which directions this dest supports.
    """

    def __init__(self):
        self._proc = None
        self._listener = None
        self._ctx = None
        self._build_dir = None
        self.kind = None
        self.port = None
        self.directions = ("xray-server", "x-rust-server")
        go = _go_binary()
        if go:
            try:
                self._start_go(go)
                self.kind = "go"
                return
            except (OSError, subprocess.SubprocessError, RuntimeError) as e:
                print(f"note: Go REALITY dest unavailable ({e}); falling back to the Python dest")
        self._start_python()
        self.kind = "python"
        self.directions = ("x-rust-server",)

    def _start_go(self, go):
        src_dir = ROOT / "tests" / "reality_dest"
        build_dir = Path(tempfile.mkdtemp(prefix="xrust-reality-dest-"))
        exe = build_dir / ("reality_dest" + EXE)
        build_env = os.environ.copy()
        build = subprocess.run(
            [str(go), "build", "-o", str(exe), "main.go"],
            cwd=str(src_dir),
            env=build_env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if build.returncode != 0 or not exe.exists():
            raise RuntimeError(
                "go build failed: " + (build.stderr or build.stdout).strip()[-400:]
            )
        portfile = build_dir / "port"
        run_env = os.environ.copy()
        # Xray 26's REALITY server only accepts an X25519-only server flight
        # from the dest; GODEBUG=tlsmlkem=0 keeps the Go TLS stack on X25519.
        debug = run_env.get("GODEBUG", "")
        run_env["GODEBUG"] = (debug + ",tlsmlkem=0").lstrip(",")
        proc = subprocess.Popen(
            [str(exe), str(CERT), str(KEY), str(portfile)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=run_env,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if portfile.exists():
                text = portfile.read_text(errors="replace").strip()
                if text:
                    self.port = int(text.rsplit(":", 1)[1])
                    self._proc = proc
                    self._build_dir = build_dir
                    return
            if proc.poll() is not None:
                err = proc.stderr.read().decode(errors="replace")[-400:] if proc.stderr else ""
                raise RuntimeError(f"reality_dest exited early: {err.strip()}")
            time.sleep(0.02)
        proc.kill()
        raise RuntimeError("reality_dest did not report a port")

    def _start_python(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(CERT), str(KEY))
        self._ctx = ctx
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(64)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            tls = self._ctx.wrap_socket(conn, server_side=True)
            while True:
                data = tls.recv(65536)
                if not data:
                    break
                tls.sendall(data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        if self._proc is not None:
            if self._proc.poll() is None:
                self._proc.kill()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            if self._proc.stderr is not None:
                self._proc.stderr.close()
            self._proc = None
        if self._build_dir is not None:
            import shutil

            shutil.rmtree(self._build_dir, ignore_errors=True)
            self._build_dir = None
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None


def p1_case(
    name,
    protocol,
    server_settings,
    client_settings,
    srv_stream,
    cli_stream,
    directions=("xray-server", "x-rust-server"),
):
    if "xray-server" not in directions:
        print(
            f"[{name}] Xray server <- x-rust client ... SKIP "
            "(offline REALITY dest does not support this direction; install Go for both)"
        )
    else:
        print(f"[{name}] Xray server <- x-rust client ... ", end="", flush=True)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            srv_port, cli_port = free_port(), free_port()
            xray_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": srv_port, "protocol": protocol, "settings": server_settings, "streamSettings": srv_stream}],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
            }
            xrust_cfg = {
                "log": {"loglevel": "debug"},
                "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {}}],
                "outbounds": [{"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream, "mux": {"enabled": False}}],
            }
            run_pair(name, "xray-server", xray_cfg, "x-rust-client", xrust_cfg, cli_port, td, False)
        print("OK")
    if "x-rust-server" not in directions:
        print(f"[{name}] x-rust server -> Xray client ... SKIP (not requested)")
    else:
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
                "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth"}}],
                "outbounds": [{"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream}],
            }
            run_pair(name, "x-rust-server", xrust_cfg, "xray-client", xray_cfg, cli_port, td, False)
        print("OK")


def _p1_dest_reachable(host, port, timeout=4.0):
    import socket

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_p1_cases():
    tls_srv = {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}}
    tls_cli = {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": True}}
    reality_srv = {
        "network": "tcp", "security": "reality",
        "realitySettings": {
            "show": False, "dest": "www.apple.com:443", "xver": 0,
            "serverNames": ["www.apple.com"],
            "privateKey": "MPn-F49EvywkMPyeyRcScR_eAFROajJ4n4PuFzWKVFk",
            "shortIds": ["0123456789abcdef"],
        },
    }
    reality_cli = {
        "network": "tcp", "security": "reality",
        "realitySettings": {
            "show": False, "fingerprint": "chrome", "serverName": "www.apple.com",
            "publicKey": "JX8RMOZJu5hSO_y2FYHsqZnw1lumZrCuo5JUES8Sd3Y",
            "shortId": "0123456789abcdef", "spiderX": "/",
        },
    }
    vision_srv = {"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"}
    vision_cli = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]}
    plain_srv = {"clients": [{"id": UUID}], "decryption": "none"}
    plain_cli = lambda p: {"vnext": [{"address": "127.0.0.1", "port": p, "users": [{"id": UUID, "encryption": "none"}]}]}
    trojan_srv = {"clients": [{"password": "p1-interop-password"}]}
    trojan_cli = lambda p: {"servers": [{"address": "127.0.0.1", "port": p, "password": "p1-interop-password"}]}

    # `XRUST_INTEROP_REALITY_DEST=host:port` replaces the external dest used by
    # the REALITY cases below and sets serverNames/serverName to that host.
    # A loopback dest only works for the Xray-server direction when it serves
    # an X25519-only TLS 1.3 flight (like tests/reality_dest, GODEBUG=tlsmlkem=0).
    dest_override = os.environ.get("XRUST_INTEROP_REALITY_DEST", "").strip()
    if dest_override:
        dest_host = dest_override.rsplit(":", 1)[0].strip("[]")
        reality_srv["realitySettings"]["dest"] = dest_override
        reality_srv["realitySettings"]["serverNames"] = [dest_host]
        reality_cli["realitySettings"]["serverName"] = dest_host

    both = ("xray-server", "x-rust-server")
    p1_cases = [
        ("p1-vless-vision-tls", "vless", vision_srv, vision_cli, tls_srv, tls_cli, both),
        ("p1-vless-vision-reality", "vless", vision_srv, vision_cli, reality_srv, reality_cli, both),
        ("p1-trojan-reality", "trojan", trojan_srv, trojan_cli, reality_srv, reality_cli, both),
        ("p1-fingerprint-chrome", "vless", plain_srv, plain_cli, tls_srv, {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": True, "fingerprint": "chrome"}}, both),
        ("p1-fingerprint-firefox", "vless", plain_srv, plain_cli, tls_srv, {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": True, "fingerprint": "firefox"}}, both),
    ]

    # Offline REALITY cases: a local TLS 1.3 server is the dest, so no external
    # network is needed and they run by default (including on CI). With the Go
    # dest (tests/reality_dest, X25519 only, GODEBUG=tlsmlkem=0) both directions
    # run; the Python fallback only supports the "x-rust server <- Xray client"
    # direction. The opt-in external-dest cases above remain for real sites.
    offline_cases = []
    offline_dest = None
    try:
        offline_dest = RealityDest()
        offline_srv = json.loads(json.dumps(reality_srv))
        offline_srv["realitySettings"]["dest"] = f"127.0.0.1:{offline_dest.port}"
        offline_srv["realitySettings"]["serverNames"] = ["localhost"]
        offline_cli = json.loads(json.dumps(reality_cli))
        offline_cli["realitySettings"]["serverName"] = "localhost"
        print(
            f"offline REALITY dest: {offline_dest.kind} TLS 1.3 server on 127.0.0.1:{offline_dest.port} "
            f"(directions: {', '.join(offline_dest.directions)})"
        )
        offline_cases = [
            ("p1-offline-vless-vision-reality", "vless", vision_srv, vision_cli, offline_srv, offline_cli, offline_dest.directions),
            ("p1-offline-trojan-reality", "trojan", trojan_srv, trojan_cli, offline_srv, offline_cli, offline_dest.directions),
        ]
    except (OSError, ssl.SSLError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
        print(f"SKIP offline REALITY case(s): local TLS 1.3 dest unavailable: {e}")

    filters = _legacy_filters()
    if filters:
        p1_cases = [c for c in p1_cases if any(f in c[0] for f in filters)]
        offline_cases = [c for c in offline_cases if any(f in c[0] for f in filters)]
    # The external-dest REALITY cases point the Xray server's `dest` at
    # www.apple.com:443 (the server fetches the real certificate chain from
    # there). They need outbound TLS to that site, so they are opt-in: set
    # XRUST_INTEROP_REALITY=1 to run them (or XRUST_INTEROP_REALITY_DEST to
    # choose another dest).
    reality_cases = {"p1-vless-vision-reality", "p1-trojan-reality"}
    selected_reality = [c for c in p1_cases if c[0] in reality_cases]
    reality_opt_in = os.environ.get("XRUST_INTEROP_REALITY", "") not in ("", "0", "false", "False") or bool(dest_override)
    if selected_reality and (not reality_opt_in or not dest_override and not _p1_dest_reachable("www.apple.com", 443)):
        skipped = [c[0] for c in selected_reality]
        p1_cases = [c for c in p1_cases if c[0] not in reality_cases]
        reason = (
            "requires XRUST_INTEROP_REALITY=1 or XRUST_INTEROP_REALITY_DEST"
            if not reality_opt_in
            else "www.apple.com:443 unreachable from this host"
        )
        print(
            f"SKIP P1 REALITY case(s) ({reason}): " + ", ".join(skipped)
        )

    selected_cases = p1_cases + offline_cases
    failures = []
    for name, protocol, s, c, srv_stream, cli_stream, directions in selected_cases:
        try:
            _run_with_port_retry(
                lambda: p1_case(name, protocol, s, c, srv_stream, cli_stream, directions),
                label=name,
            )
        except Exception as e:
            failures.append((name, e))
            print("FAIL")
            print(e)
    if offline_dest is not None:
        offline_dest.close()
    if failures:
        print(f"\n{len(failures)} P1 failure(s): {', '.join(n for n, _ in failures)}")
        return 1
    print(f"\nAll {len(selected_cases)} P1 Xray interop cases passed.")
    return 0


# --- P2 ---
# Transport-layer scenarios added by the transport work stream:
#   h2 / http, XHTTP (xhttp | splithttp), QUIC, mKCP, DomainSocket,
#   gRPC multiMode, finalmask (fragment, header-custom).
# The original scenarios above are untouched; the wrapper at the very bottom
# runs them first and then these, honouring the same argv filters.
import re as _p2_re

P2_ORIGINAL_MAIN = main


def p2_xray_version():
    try:
        out = subprocess.run(
            [str(XRAY), "version"], capture_output=True, text=True, timeout=15
        ).stdout
    except Exception:
        return (0, 0, 0)
    m = _p2_re.search(r"Xray\s+(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return (0, 0, 0)
    return tuple(int(x) for x in m.groups())


def p2_tls_server(alpn=None):
    tls = {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}
    if alpn:
        tls["alpn"] = alpn
    return {"security": "tls", "tlsSettings": tls}


def p2_tls_client(alpn=None):
    tls = {"serverName": "localhost", "allowInsecure": True}
    if alpn:
        tls["alpn"] = alpn
    return {"security": "tls", "tlsSettings": tls}


def p2_merge(*parts):
    out = {}
    for part in parts:
        out.update(part)
    return out


def p2_streams(kind, major):
    """Returns (server_stream, client_stream) for a P2 transport kind."""
    if kind == "h2":
        srv = p2_merge({"network": "h2"}, p2_tls_server(), {"httpSettings": {"path": "/h2", "host": ["www.example.com"]}})
        cli = p2_merge({"network": "h2"}, p2_tls_client(), {"httpSettings": {"path": "/h2", "host": ["www.example.com"]}})
        return srv, cli
    if kind.startswith("xhttp"):
        tls = kind.endswith("-tls")
        mode = None
        if "stream-up" in kind:
            mode = "stream-up"
        elif "stream-one" in kind:
            mode = "stream-one"
        elif "packet-up" in kind:
            mode = "packet-up"
        name = "xhttp" if major >= 26 else "splithttp"
        key = "xhttpSettings" if major >= 26 else "splithttpSettings"
        x = {"path": "/xhttp"}
        if mode and major >= 26:
            x["mode"] = mode
        srv = {"network": name, key: dict(x)}
        cli = {"network": name, key: dict(x)}
        if tls:
            # HTTP/1.1 is forced with an explicit ALPN on both sides.
            srv = p2_merge(srv, p2_tls_server(alpn=["http/1.1"]))
            cli = p2_merge(cli, p2_tls_client(alpn=["http/1.1"]))
        return srv, cli
    if kind == "grpc-multi":
        s = {"network": "grpc", "grpcSettings": {"serviceName": "xrust.Grpc", "multiMode": True}}
        return dict(s), dict(s)
    if kind == "grpc-multi-tls":
        s = {"network": "grpc", "grpcSettings": {"serviceName": "xrust.Grpc", "multiMode": True}}
        return p2_merge(s, p2_tls_server()), p2_merge(s, p2_tls_client())
    if kind == "kcp":
        k = {"mtu": 1350, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20, "congestion": False, "readBufferSize": 2, "writeBufferSize": 2}
        return {"network": "kcp", "kcpSettings": dict(k)}, {"network": "kcp", "kcpSettings": dict(k)}
    if kind == "kcp-tls":
        k = {"mtu": 1350, "tti": 50}
        return (
            p2_merge({"network": "kcp", "kcpSettings": dict(k)}, p2_tls_server()),
            p2_merge({"network": "kcp", "kcpSettings": dict(k)}, p2_tls_client()),
        )
    if kind == "kcp-srtp-seed":
        k = {"mtu": 1350, "tti": 50, "header": {"type": "srtp"}, "seed": "xrust-mkcp-seed"}
        return {"network": "kcp", "kcpSettings": dict(k)}, {"network": "kcp", "kcpSettings": dict(k)}
    if kind == "kcp-wechat-seed":
        k = {"mtu": 1350, "tti": 50, "header": {"type": "wechat-video"}, "seed": "xrust-mkcp-seed-2"}
        return {"network": "kcp", "kcpSettings": dict(k)}, {"network": "kcp", "kcpSettings": dict(k)}
    if kind == "quic":
        q = {"security": "none", "key": "", "header": {"type": "none"}}
        srv = {"network": "quic", "quicSettings": dict(q), "tlsSettings": {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}}
        cli = {"network": "quic", "quicSettings": dict(q)}
        return srv, cli
    if kind == "quic-srtp-aes":
        q = {"security": "aes-128-gcm", "key": "xrust-quic-key", "header": {"type": "srtp"}}
        srv = {"network": "quic", "quicSettings": dict(q), "tlsSettings": {"certificates": [{"certificateFile": str(CERT), "keyFile": str(KEY)}]}}
        cli = {"network": "quic", "quicSettings": dict(q)}
        return srv, cli
    if kind == "quic-tls":
        q = {"security": "none", "header": {"type": "wireguard"}}
        srv = p2_merge({"network": "quic", "quicSettings": dict(q)}, p2_tls_server())
        cli = p2_merge({"network": "quic", "quicSettings": dict(q)}, p2_tls_client())
        return srv, cli
    if kind == "tcp-fragment":
        f = {"network": "tcp", "finalmask": {"tcp": [{"type": "fragment", "settings": {"length": "1000-2000", "delay": "1-5", "maxSplit": "2-4"}}]}}
        return dict(f), dict(f)
    if kind == "tcp-tls-fragment":
        f = {"network": "tcp", "finalmask": {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "100-200", "delay": "1-5"}}]}}
        return p2_merge(dict(f), p2_tls_server()), p2_merge(dict(f), p2_tls_client())
    if kind == "tcp-header-custom":
        hc = {
            "network": "tcp",
            "finalmask": {
                "tcp": [
                    {
                        "type": "header-custom",
                        "settings": {
                            "clients": [
                                [{"type": "str", "packet": "GET / HTTP/1.1\r\n"}, {"type": "array", "packet": [13, 10]}]
                            ],
                            "servers": [[{"type": "str", "packet": "HTTP/1.1 200 OK\r\n\r\n"}]],
                        },
                    }
                ]
            },
        }
        return dict(hc), dict(hc)
    raise ValueError(kind)


def p2_build_cases(major):
    vless_s = {"clients": [{"id": UUID}], "decryption": "none"}

    def vless_c(port):
        return {"vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "encryption": "none"}]}]}

    cases = []

    def add(name, kind, direction="both"):
        srv, cli = p2_streams(kind, major)
        cases.append((name, "vless", vless_s, vless_c, srv, cli, direction))

    if major < 26:
        add("vless-h2-tls", "h2")
    add("vless-xhttp-plain", "xhttp")
    if major >= 26:
        # Xray 1.8.20's splithttp listener serves plaintext even with TLS
        # configured (its own client fails with "server gave HTTP response to
        # HTTPS client"), so TLS is only verified against Xray 26+.
        add("vless-xhttp-tls", "xhttp-tls")
    add("vless-xhttp-packet-up", "xhttp-packet-up")
    if major >= 26:
        # stream-up/stream-one are verified in both directions against Xray 26+:
        # the x-rust client sends `Connection: close` on every XHTTP request,
        # matching the Xray client, so the Xray server keeps reading the upload
        # body. (Xray 1.8.20's splithttp has no mode field.)
        add("vless-xhttp-stream-up", "xhttp-stream-up")
        add("vless-xhttp-stream-up-tls", "xhttp-stream-up-tls")
        add("vless-xhttp-stream-one", "xhttp-stream-one")
        add("vless-xhttp-stream-one-tls", "xhttp-stream-one-tls")
    add("vless-grpc-multimode", "grpc-multi")
    add("vless-grpc-multimode-tls", "grpc-multi-tls")
    add("vless-kcp", "kcp")
    add("vless-kcp-tls", "kcp-tls")
    if major < 26:
        add("vless-kcp-srtp-seed", "kcp-srtp-seed")
        add("vless-kcp-wechat-seed", "kcp-wechat-seed")
        add("vless-quic", "quic")
        add("vless-quic-srtp-aes", "quic-srtp-aes")
        add("vless-quic-tls", "quic-tls")
    if major >= 26:
        add("vless-tcp-fragment", "tcp-fragment")
        add("vless-tcp-tls-fragment", "tcp-tls-fragment")
        add("vless-tcp-header-custom", "tcp-header-custom")
    return cases


def p2_run_pair(name, server_kind, server_cfg, client_kind, client_cfg, client_port, td, major):
    run_pair(name, server_kind, server_cfg, client_kind, client_cfg, client_port, td)


def p2_case(name, protocol, server_settings, client_settings, srv_stream, cli_stream, major, direction="both"):
    if direction == "both":
        print(f"[P2 {name}] Xray server <- x-rust client ... ", end="", flush=True)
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
            p2_run_pair(name, "xray-server", xray_cfg, "x-rust-client", xrust_cfg, cli_port, td, major)
        print("OK")
    else:
        print(f"[P2 {name}] Xray server <- x-rust client ... SKIP (covered by x-rust server -> Xray client only)")
    print(f"[P2 {name}] x-rust server -> Xray client ... ", end="", flush=True)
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
            "inbounds": [{"listen": "127.0.0.1", "port": cli_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"tag": "proxy", "protocol": protocol, "settings": client_settings(srv_port), "streamSettings": cli_stream}],
        }
        p2_run_pair(name, "x-rust-server", xrust_cfg, "xray-client", xray_cfg, cli_port, td, major)
    print("OK")


def p2_main():
    if not XRAY.exists() or not XRUST.exists():
        return 2
    major = p2_xray_version()[0]
    cases = p2_build_cases(major)
    filters = _legacy_filters()
    if filters:
        cases = [c for c in cases if any(f in c[0] for f in filters)]
    failures = []
    for name, protocol, s, c, srv_stream, cli_stream, direction in cases:
        try:
            _run_with_port_retry(
                lambda: p2_case(name, protocol, s, c, srv_stream, cli_stream, major, direction),
                label=name,
            )
        except Exception as e:
            failures.append((name, e))
            print("FAIL")
            print(e)
    if failures:
        print(f"\nP2: {len(failures)} failure(s): {', '.join(n for n, _ in failures)}")
        return 1
    print(f"\nP2: all {len(cases)} transport interop cases passed in both directions (Xray major {major}).")
    return 0


def main():
    # Run the original scenarios first, then the P1 security cases, then the
    # P2 transport cases. All three honour the same argv filters.
    global XRAY
    code = P2_ORIGINAL_MAIN()
    if code != 0:
        return code
    if _SELECTED_KERNELS:
        XRAY = Path(_SELECTED_KERNELS[0].path)
    code = run_p1_cases()
    if code != 0:
        return code
    return p2_main()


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
    filters = _legacy_filters()
    if filters:
        cases = [c for c in cases if any(f in c[0] for f in filters)]
    failures = []
    for name, protocol, s, c, t, m, udp in cases:
        try:
            _run_with_port_retry(
                lambda: case_p3(name, protocol, s, c, t, mux=m, udp=udp), label=name
            )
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
            _run_with_port_retry(
                lambda: relay_case_p3(name, method, key_len, relay_is_xrust, udp),
                label=name,
            )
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
                _run_with_port_retry(
                    lambda: vless_encryption_case_p3(name, decryption, encryption),
                    label=name,
                )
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
                _run_with_port_retry(
                    lambda: case_p3(
                        name, "vmess", vmess_server, vmess_none_client, "tcp", mux=None, udp=udp
                    ),
                    label=name,
                )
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
    # `main()` runs the new harness (base cases, --version/--json support),
    # then the P1/P2 blocks run through the legacy `run_pair` shim and the P3
    # block through its own `run_pair_p3`. The module-level `run_pair` must
    # stay the dispatcher so the new harness keeps working.
    rc = main()
    if rc == 0:
        rc = main_p3()
    sys.exit(rc)
