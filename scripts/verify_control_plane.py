#!/usr/bin/env python3
"""End-to-end check of the X-Rust control plane (P4) with only the built binary.

What it does, on Linux / macOS / Windows:

1. writes a config shaped like the one XrayR-rs generates for Xray-core
   (`log.access` / `log.error`, `api` + `stats` + `policy`, a `dokodemo-door`
   inbound tagged `api` and the `inboundTag: ["api"] -> outboundTag: "api"`
   routing rule) and runs `x-rust check -c` on it;
2. starts an X-Rust server (VLESS over WS inbound with a user email) and an
   X-Rust client (SOCKS inbound -> VLESS outbound), sends traffic through it;
3. reads the traffic counters with `x-rust api statsquery` / `statsget` and
   checks the per-user `user>>>{email}>>>traffic>>>uplink|downlink` names;
4. renames `access.log` away, calls `x-rust api restartlogger`, sends more
   traffic and checks the file was reopened;
5. parses the access log with a Python port of XrayR-rs's
   `common/accesslog.rs` parser and asserts the fields it extracts;
6. asks `x-rust api adduser` / `removeuser` for the VLESS inbound (which
   implements `UserStore` in the merged build) and checks both calls succeed.

Usage:
    XRUST_BIN=target/debug/x-rust python3 scripts/verify_control_plane.py
    python3 scripts/verify_control_plane.py --json report.json

Exit code 0 means every check passed. The last line printed is a JSON object
with the machine-readable summary.
"""
import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
XRUST = Path(os.environ.get("XRUST_BIN", ROOT / "target" / "debug" / ("x-rust" + EXE_SUFFIX)))
UUID = "11111111-1111-1111-1111-111111111111"
USER_EMAIL = "alice@example.com"

CHECKS = []


def make_workdir(base):
    """Creates a fresh scratch directory below `base`.

    The default is `target/tmp` inside the checkout rather than the system
    temp dir: on Windows, `tempfile.mkdtemp()` applies a restrictive DACL and
    some sandboxes refuse writes to %TEMP% from spawned processes, while a
    directory under the checkout is always writable.
    """
    base.mkdir(parents=True, exist_ok=True)
    for attempt in range(1000):
        candidate = base / f"x-rust-control-{os.getpid()}-{attempt}"
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError(f"could not create a scratch directory under {base}")


def check(name, ok, detail=""):
    CHECKS.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    return ok


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class Echo:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.addr = self.listener.getsockname()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()


def socks_echo(proxy_port, target_addr, payload):
    """SOCKS5 CONNECT through the proxy, send `payload`, read the echo back."""
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=15)
    s.settimeout(15)
    try:
        s.sendall(b"\x05\x01\x00")
        assert recv_exact(s, 2) == b"\x05\x00", "SOCKS greeting failed"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target_addr[0]) + target_addr[1].to_bytes(2, "big"))
        reply = recv_exact(s, 10)
        assert reply[:2] == b"\x05\x00", f"SOCKS CONNECT failed: {reply!r}"
        errors = []

        def sender():
            try:
                s.sendall(payload)
            except OSError as e:  # pragma: no cover - only on failure
                errors.append(e)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        got = bytearray()
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                raise AssertionError(f"early EOF after {len(got)}/{len(payload)} bytes")
            got.extend(chunk)
        t.join(15)
        assert not errors, f"sender failed: {errors!r}"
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


# ---------------------------------------------------------------------------
# Python port of XrayR-rs common/accesslog.rs::parse_access_line
# ---------------------------------------------------------------------------

def strip_proto_prefix(s):
    for prefix in ("tcp:", "udp:"):
        if s.startswith(prefix):
            return s[len(prefix):]
    return s


def split_host_port(s):
    s = s.strip()
    if s.startswith("["):
        rest = s[1:]
        end = rest.find("]")
        if end >= 0:
            host = rest[:end]
            tail = rest[end + 1:]
            port = tail[1:] if tail.startswith(":") else ""
            try:
                return host, int(port)
            except ValueError:
                return host, None
    if ":" in s:
        host, port = s.rsplit(":", 1)
        try:
            return host, int(port)
        except ValueError:
            pass
    return s, None


def split_detour(inner):
    inner = inner.strip()
    for sep in (" ==> ", " -> ", " >> "):
        if sep in inner:
            a, b = inner.split(sep, 1)
            return a.strip(), b.strip()
    return inner, ""


def parse_access_line(line):
    line = line.strip()
    if not line:
        return None
    tokens = line.split()
    try:
        accepted_idx = tokens.index("accepted")
    except ValueError:
        return None
    if accepted_idx == 0 or accepted_idx + 1 >= len(tokens):
        return None
    src_tok = strip_proto_prefix(tokens[accepted_idx - 1])
    src_ip, src_port = split_host_port(src_tok)
    dest_tok = tokens[accepted_idx + 1]
    dest_clean = strip_proto_prefix(dest_tok)
    dest_host, dest_port = split_host_port(dest_clean)
    proto = "udp" if dest_tok.startswith("udp:") else "tcp"
    dest = f"{proto}:{dest_host}:{dest_port or 0}"

    inbound_tag = ""
    outbound_tag = ""
    start = next((i for i, t in enumerate(tokens) if t.startswith("[")), None)
    if start is not None:
        inner = ""
        for t in tokens[start:]:
            if inner:
                inner += " "
            inner += t
            if t.endswith("]"):
                break
        inner = inner.lstrip("[").rstrip("]")
        inbound_tag, outbound_tag = split_detour(inner)

    email = ""
    if "email:" in tokens:
        pos = tokens.index("email:")
        if pos + 1 < len(tokens):
            email = tokens[pos + 1]

    if not inbound_tag:
        return None
    return {
        "src_ip": src_ip,
        "src_port": src_port,
        "dest": dest,
        "dest_host": dest_host,
        "dest_port": dest_port,
        "inbound_tag": inbound_tag,
        "outbound_tag": outbound_tag,
        "email": email,
        "raw": line,
    }


# ---------------------------------------------------------------------------
# Configs
# ---------------------------------------------------------------------------

def server_config(api_port, node_port, access_log, error_log):
    """Shaped like XrayR-rs's Xray-core config: api inbound + stats + policy."""
    return {
        "log": {"loglevel": "warning", "access": str(access_log), "error": str(error_log)},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService", "LoggerService"]},
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "handshake": 4,
                    "connIdle": 300,
                    "uplinkOnly": 1,
                    "downlinkOnly": 1,
                    "bufferSize": 0,
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                }
            },
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            },
        },
        "inbounds": [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "Vless_0.0.0.0_%d" % node_port,
                "listen": "127.0.0.1",
                "port": node_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "email": USER_EMAIL}],
                    "decryption": "none",
                },
                "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/ws"}},
            },
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
    }


def client_config(socks_port, node_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "local", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {"address": "127.0.0.1", "port": node_port, "users": [{"id": UUID, "encryption": "none"}]}
                    ]
                },
                "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}},
            }
        ],
    }


def run_api(*args):
    proc = subprocess.run(
        [str(XRUST), "api", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    return proc.returncode, proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", help="write the machine-readable report to this path")
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    parser.add_argument("--workdir", default=str(ROOT / "target" / "tmp"), help="parent directory for the scratch directory")
    args = parser.parse_args()

    if not XRUST.exists():
        print(f"missing x-rust binary: XRUST_BIN={XRUST}", file=sys.stderr)
        return 2

    report = {
        "tool": "verify_control_plane",
        "platform": platform.system(),
        "xrust_bin": str(XRUST),
        "checks": CHECKS,
    }
    tmp = make_workdir(Path(args.workdir))
    procs = []
    logs = []
    try:
        api_port, node_port, socks_port = free_port(), free_port(), free_port()
        access_log = tmp / "access.log"
        error_log = tmp / "error.log"
        server_cfg_path = tmp / "server.json"
        client_cfg_path = tmp / "client.json"
        server_cfg_path.write_text(json.dumps(server_config(api_port, node_port, access_log, error_log), indent=2), encoding="utf-8")
        client_cfg_path.write_text(json.dumps(client_config(socks_port, node_port), indent=2), encoding="utf-8")

        # 1. `x-rust check` accepts the XrayR-rs-shaped config.
        proc = subprocess.run(
            [str(XRUST), "check", "-c", str(server_cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        check("check accepts the XrayR-rs shaped config", proc.returncode == 0, proc.stdout.strip())

        # 2. Start the server and the client, send traffic.
        for cfg_path, name in ((server_cfg_path, "server"), (client_cfg_path, "client")):
            log = open(tmp / f"{name}.out", "wb")
            logs.append(log)
            procs.append(subprocess.Popen([str(XRUST), "run", "-c", str(cfg_path)], stdout=log, stderr=subprocess.STDOUT))
        up = wait_port(socks_port) and wait_port(api_port)
        check("server and client start listening", up)
        if not up:
            raise AssertionError("ports did not open")
        echo = Echo()
        payload = bytes((i * 31 + 7) & 0xFF for i in range(64 * 1024))
        socks_echo(socks_port, echo.addr, payload)
        time.sleep(0.3)
        check("traffic flows through the VLESS inbound", True)

        # 3. Traffic counters via the gRPC API (x-rust api = self-written client).
        code, out = run_api("statsquery", "-s", f"127.0.0.1:{api_port}", "-p", "user>>>")
        stats = {}
        for line in out.splitlines():
            if ": " in line:
                name, value = line.rsplit(": ", 1)
                if value.strip().isdigit():
                    stats[name.strip()] = int(value)
        # A second query without a pattern shows the inbound/outbound counters.
        code_all, out_all = run_api("statsquery", "-s", f"127.0.0.1:{api_port}", "-p", "")
        for line in out_all.splitlines():
            if ": " in line:
                name, value = line.rsplit(": ", 1)
                if value.strip().isdigit():
                    stats.setdefault(name.strip(), int(value))
        up_name = f"user>>>{USER_EMAIL}>>>traffic>>>uplink"
        down_name = f"user>>>{USER_EMAIL}>>>traffic>>>downlink"
        check(
            "StatsService reports per-user counters",
            code == 0 and stats.get(up_name, 0) >= len(payload) and stats.get(down_name, 0) >= len(payload),
            f"exit={code} stats={stats} out={out.strip()[:400]}",
        )
        check(
            "StatsService reports inbound/outbound tag counters",
            code_all == 0
            and stats.get("inbound>>>Vless_0.0.0.0_%d>>>traffic>>>uplink" % node_port, 0) >= len(payload)
            and stats.get("outbound>>>direct>>>traffic>>>downlink", 0) >= len(payload),
            f"stats={stats}",
        )
        before = stats.get(up_name, 0)
        code, out = run_api("statsget", "-s", f"127.0.0.1:{api_port}", "-r", up_name)
        check("StatsService.GetStats with reset returns and clears", code == 0 and out.strip().isdigit() and int(out.strip()) == before, f"exit={code} out={out.strip()}")
        code, out = run_api("statsget", "-s", f"127.0.0.1:{api_port}", up_name)
        check("counter reads zero after reset", code == 0 and out.strip() == "0", f"exit={code} out={out.strip()}")

        # 4. RestartLogger reopens the access log.
        lines_before = access_log.read_text(encoding="utf-8").splitlines() if access_log.exists() else []
        rotated = tmp / "access.log.1"
        if access_log.exists():
            os.replace(access_log, rotated)
        code, out = run_api("restartlogger", "-s", f"127.0.0.1:{api_port}")
        check("LoggerService.RestartLogger succeeds", code == 0, out.strip())
        socks_echo(socks_port, echo.addr, b"after-restart" * 100)
        time.sleep(0.3)
        reopened = access_log.read_text(encoding="utf-8").splitlines() if access_log.exists() else []
        check("access log file is recreated after RestartLogger", len(reopened) > 0, f"reopened={reopened[:3]}")

        # 5. Access log format, parsed by the XrayR-rs grammar.
        all_lines = lines_before + reopened
        events = [e for e in (parse_access_line(line) for line in all_lines) if e]
        check("access log has lines", len(events) > 0, f"lines={all_lines[:3]}")
        target = events[0] if events else {}
        check(
            "XrayR-rs access-log parser extracts source and destination",
            target.get("src_ip") == "127.0.0.1" and target.get("dest_host") == echo.addr[0] and target.get("dest_port") == echo.addr[1],
            f"event={target}",
        )
        check(
            "XrayR-rs access-log parser extracts inbound/outbound tags and email",
            target.get("inbound_tag") == "Vless_0.0.0.0_%d" % node_port
            and target.get("outbound_tag") == "direct"
            and target.get("email") == USER_EMAIL,
            f"event={target}",
        )
        check(
            "access log line matches Xray's token layout",
            bool(all_lines)
            and len(all_lines[0].split()) >= 10
            and all_lines[0].split()[2] == "from"
            and all_lines[0].split()[4] == "accepted"
            and all_lines[0].split()[5].startswith("tcp:"),
            f"line={all_lines[:1]}",
        )

        # 6. AlterInbound on the VLESS inbound: the merged build implements
        # UserStore for VLESS/VMess/Trojan/Shadowsocks, so AddUser/RemoveUser
        # succeed and are reflected by the API.
        code, out = run_api(
            "adduser",
            "-s",
            f"127.0.0.1:{api_port}",
            "--tag",
            "Vless_0.0.0.0_%d" % node_port,
            "--protocol",
            "vless",
            "bob@example.com",
            "22222222-2222-2222-2222-222222222222",
        )
        check(
            "AlterInbound AddUser succeeds on an inbound with UserStore",
            code == 0 and "added" in out,
            f"exit={code} out={out.strip()}",
        )
        code, out = run_api(
            "removeuser",
            "-s",
            f"127.0.0.1:{api_port}",
            "--tag",
            "Vless_0.0.0.0_%d" % node_port,
            "bob@example.com",
        )
        check(
            "AlterInbound RemoveUser succeeds on an inbound with UserStore",
            code == 0 and "removed" in out,
            f"exit={code} out={out.strip()}",
        )

        # 7. `--version` is consistent with Cargo.toml.
        version = subprocess.run([str(XRUST), "--version"], stdout=subprocess.PIPE, text=True, timeout=15).stdout.strip()
        cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        expected = next(line.split("=", 1)[1].strip().strip('"') for line in cargo.splitlines() if line.startswith("version ="))
        check("--version matches Cargo.toml", version == f"x-rust {expected}", f"version={version!r} expected={expected!r}")
    except Exception as exc:  # noqa: BLE001 - report every failure
        check("unexpected error", False, f"{type(exc).__name__}: {exc}")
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

    failed = [c for c in CHECKS if not c["ok"]]
    report["ok"] = not failed
    report["passed"] = len(CHECKS) - len(failed)
    report["failed"] = len(failed)
    if failed:
        for name in ("server.out", "client.out"):
            path = tmp / name
            if path.exists():
                print(f"--- {name} ---\n{path.read_text(errors='replace')[-2000:]}", file=sys.stderr)
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if not args.keep:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
