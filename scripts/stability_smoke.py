#!/usr/bin/env python3
"""Long-running stability smoke for x-rust (default: 72 hours, optional).

Continuously drives short-lived SOCKS5 connections through an x-rust instance
(or an x-rust -> x-rust VLESS chain with --mode vless), checks that every echo
matches, and samples the x-rust process RSS. At the end it prints a JSON
report (and writes it with --json): request counts, failures, RSS growth and
the final health check.

Usage:
    python3 scripts/stability_smoke.py --hours 72 --json stability.json
    python3 scripts/stability_smoke.py --seconds 60          # quick smoke
    python3 scripts/stability_smoke.py --mode vless --interval 0.5

A run of the full 72 hours is meant for a dedicated machine; the short
`--seconds` form is what CI can afford.
"""
import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""
UUID = "00112233-4455-6677-8899-aabbccddeeff"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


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
        self.listener.listen(64)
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


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"EOF after {len(data)}/{n}")
        data.extend(chunk)
    return bytes(data)


def socks_roundtrip(proxy_port, echo, payload, timeout=15):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        assert recv_exact(s, 2) == b"\x05\x00", "SOCKS greeting failed"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(echo.addr[0]) + echo.addr[1].to_bytes(2, "big"))
        reply = recv_exact(s, 10)
        assert reply[:2] == b"\x05\x00", f"SOCKS CONNECT failed: {reply!r}"
        s.sendall(payload)
        got = recv_exact(s, len(payload))
        assert got == payload, "payload mismatch"
    finally:
        s.close()


def rss_kib(pid):
    """Resident set size of `pid` in KiB, or None when unavailable."""
    try:
        if os.name == "nt":
            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                stdout=subprocess.PIPE,
                text=True,
                timeout=15,
            ).stdout
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 5 and parts[1] == str(pid):
                    return int(parts[4].replace(",", "").replace(" K", "").strip() or 0)
            return None
        if Path(f"/proc/{pid}/status").exists():
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
            return None
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], stdout=subprocess.PIPE, text=True, timeout=15).stdout.strip()
        return int(out) if out else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="x-rust stability smoke")
    parser.add_argument("--xrust-bin", default=os.environ.get("XRUST_BIN", str(ROOT / "target" / "debug" / ("x-rust" + EXE))))
    parser.add_argument("--mode", choices=("socks", "vless"), default="socks")
    parser.add_argument("--hours", type=float, default=72.0, help="how long to run (default 72 hours)")
    parser.add_argument("--seconds", type=float, help="override --hours with a number of seconds")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between requests")
    parser.add_argument("--payload-bytes", type=int, default=4096)
    parser.add_argument("--rss-interval", type=float, default=60.0, help="seconds between RSS samples")
    parser.add_argument("--json", help="write the JSON report to this path")
    args = parser.parse_args(argv)

    xrust = Path(args.xrust_bin)
    if not xrust.exists():
        print(f"missing x-rust binary: {xrust}", file=sys.stderr)
        return 2

    duration = args.seconds if args.seconds is not None else args.hours * 3600.0
    workdir = ROOT / "target" / "tmp"
    workdir.mkdir(parents=True, exist_ok=True)
    run_dir = workdir / f"stability-{os.getpid()}"
    run_dir.mkdir(exist_ok=True)

    echo = Echo()
    procs = []
    logs = []
    report = {
        "tool": "stability_smoke",
        "platform": platform.system(),
        "mode": args.mode,
        "xrust_bin": str(xrust),
        "planned_seconds": duration,
        "interval_seconds": args.interval,
    }
    ok = True
    requests = failures = 0
    rss_samples = []
    started = time.time()
    try:
        socks_port = free_port()
        if args.mode == "socks":
            client_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}}],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            }
        else:
            node_port = free_port()
            server_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {"tag": "vless-in", "listen": "127.0.0.1", "port": node_port, "protocol": "vless", "settings": {"clients": [{"id": UUID}], "decryption": "none"}}
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            }
            (run_dir / "server.json").write_text(json.dumps(server_cfg, indent=2), encoding="utf-8")
            log = open(run_dir / "server.out", "wb")
            logs.append(log)
            procs.append(subprocess.Popen([str(xrust), "run", "-c", str(run_dir / "server.json")], stdout=log, stderr=subprocess.STDOUT))
            client_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}}],
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "127.0.0.1", "port": node_port, "users": [{"id": UUID, "encryption": "none"}]}]},
                    }
                ],
            }
        (run_dir / "client.json").write_text(json.dumps(client_cfg, indent=2), encoding="utf-8")
        log = open(run_dir / "client.out", "wb")
        logs.append(log)
        procs.append(subprocess.Popen([str(xrust), "run", "-c", str(run_dir / "client.json")], stdout=log, stderr=subprocess.STDOUT))
        if not wait_port(socks_port):
            raise AssertionError("SOCKS port did not open")

        payload = bytes((i * 13 + 5) & 0xFF for i in range(args.payload_bytes))
        deadline = started + duration
        last_rss = 0.0
        last_progress = started
        while time.time() < deadline:
            try:
                socks_roundtrip(socks_port, echo, payload)
                requests += 1
            except Exception as e:  # noqa: BLE001 - counted and reported
                failures += 1
                if failures <= 5:
                    print(f"request failed: {type(e).__name__}: {e}", file=sys.stderr)
            now = time.time()
            if now - last_rss >= args.rss_interval:
                last_rss = now
                for proc in procs:
                    if proc.poll() is None:
                        value = rss_kib(proc.pid)
                        if value is not None:
                            rss_samples.append({"t": round(now - started, 1), "pid": proc.pid, "rss_kib": value})
            if now - last_progress >= max(60.0, args.interval * 10):
                last_progress = now
                print(f"[{round(now - started)}s] requests={requests} failures={failures}", file=sys.stderr)
            time.sleep(args.interval)
        # Health check at the end.
        for proc in procs:
            if proc.poll() is not None:
                ok = False
                report["process_exit"] = proc.returncode
        if failures:
            ok = False
    except Exception as exc:  # noqa: BLE001
        ok = False
        report["error"] = f"{type(exc).__name__}: {exc}"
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

    report["seconds"] = round(time.time() - started, 1)
    report["requests"] = requests
    report["failures"] = failures
    if rss_samples:
        first = rss_samples[0]["rss_kib"]
        last = rss_samples[-1]["rss_kib"]
        report["rss_kib"] = {"first": first, "last": last, "samples": len(rss_samples)}
        report["rss_growth_kib"] = last - first
    report["ok"] = ok and failures == 0 and requests > 0
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("STABILITY_RESULT " + json.dumps(report, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
