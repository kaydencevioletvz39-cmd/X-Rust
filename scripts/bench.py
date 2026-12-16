#!/usr/bin/env python3
"""Loopback benchmark for x-rust: throughput, concurrency and connect latency.

Uses only the Python standard library. The benchmark drives traffic through an
x-rust instance with a SOCKS5 inbound and either a `freedom` outbound
(`--mode socks`, one process) or a VLESS outbound to a second x-rust instance
(`--mode vless`, two processes), against an in-process echo server.

Usage:
    python3 scripts/bench.py --xrust-bin target/release/x-rust --json target/bench.json
    python3 scripts/bench.py --mode vless --duration 5 --connections 32

The last line printed is `BENCH_RESULT <json>` with the measurements; --json
also writes the report to a file. Results are loopback numbers: they measure
the proxy's own overhead, not a network.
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
    """Echo server; counts bytes so the benchmark can verify nothing was lost."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(256)
        self.addr = self.listener.getsockname()
        self.bytes = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn):
        try:
            while True:
                data = conn.recv(262144)
                if not data:
                    return
                conn.sendall(data)
                with self.lock:
                    self.bytes += len(data)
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


def socks_connect(proxy_port, target_addr, timeout=30):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    assert recv_exact(s, 2) == b"\x05\x00", "SOCKS greeting failed"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target_addr[0]) + target_addr[1].to_bytes(2, "big"))
    reply = recv_exact(s, 10)
    assert reply[:2] == b"\x05\x00", f"SOCKS CONNECT failed: {reply!r}"
    return s


def write_config(path, cfg):
    Path(path).write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def start_xrust(xrust, cfg_path, log_path):
    log = open(log_path, "wb")
    proc = subprocess.Popen([str(xrust), "run", "-c", str(cfg_path)], stdout=log, stderr=subprocess.STDOUT)
    return proc, log


def stream_once(proxy_port, echo, payload):
    """Sends `payload`, reads the echo back; returns seconds elapsed."""
    started = time.time()
    s = socks_connect(proxy_port, echo.addr)
    try:
        sender_error = []

        def sender():
            try:
                s.sendall(payload)
            except OSError as e:  # pragma: no cover - failure path
                sender_error.append(e)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        got = 0
        remaining = len(payload)
        while remaining > 0:
            chunk = s.recv(min(262144, remaining))
            if not chunk:
                raise AssertionError(f"early EOF after {got}/{len(payload)} bytes")
            got += len(chunk)
            remaining -= len(chunk)
        t.join(30)
        assert not sender_error, f"sender failed: {sender_error!r}"
    finally:
        s.close()
    return time.time() - started


def percentile(values, fraction):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]


def main(argv=None):
    parser = argparse.ArgumentParser(description="x-rust loopback benchmark")
    parser.add_argument("--xrust-bin", default=os.environ.get("XRUST_BIN", str(ROOT / "target" / "release" / ("x-rust" + EXE))))
    parser.add_argument("--mode", choices=("socks", "vless"), default="socks")
    parser.add_argument("--connections", type=int, default=32, help="concurrent connections for the concurrency test")
    parser.add_argument("--payload-kib", type=int, default=4096, help="payload per stream for the throughput test (KiB)")
    parser.add_argument("--latency-samples", type=int, default=200, help="SOCKS CONNECT + echo samples")
    parser.add_argument("--duration", type=float, default=3.0, help="seconds per concurrency round")
    parser.add_argument("--json", help="write the JSON report to this path")
    args = parser.parse_args(argv)

    xrust = Path(args.xrust_bin)
    if not xrust.exists():
        print(f"missing x-rust binary: {xrust}", file=sys.stderr)
        return 2

    workdir = ROOT / "target" / "tmp"
    workdir.mkdir(parents=True, exist_ok=True)
    run_dir = workdir / f"bench-{os.getpid()}"
    run_dir.mkdir(exist_ok=True)

    echo = Echo()
    procs = []
    logs = []
    report = {
        "tool": "bench",
        "platform": platform.system(),
        "mode": args.mode,
        "xrust_bin": str(xrust),
        "xrust_version": subprocess.run([str(xrust), "--version"], stdout=subprocess.PIPE, text=True, timeout=15).stdout.strip(),
    }
    try:
        socks_port = free_port()
        inbounds = [{"tag": "local", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}}]
        if args.mode == "socks":
            outbounds = [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        else:
            node_port = free_port()
            server_cfg = {
                "log": {"loglevel": "error"},
                "inbounds": [
                    {"tag": "vless-in", "listen": "127.0.0.1", "port": node_port, "protocol": "vless", "settings": {"clients": [{"id": UUID}], "decryption": "none"}}
                ],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            }
            write_config(run_dir / "server.json", server_cfg)
            proc, log = start_xrust(xrust, run_dir / "server.json", run_dir / "server.out")
            procs.append(proc)
            logs.append(log)
            outbounds = [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": node_port, "users": [{"id": UUID, "encryption": "none"}]}]},
                }
            ]
        client_cfg = {"log": {"loglevel": "error"}, "inbounds": inbounds, "outbounds": outbounds}
        write_config(run_dir / "client.json", client_cfg)
        proc, log = start_xrust(xrust, run_dir / "client.json", run_dir / "client.out")
        procs.append(proc)
        logs.append(log)
        if not wait_port(socks_port):
            raise AssertionError("SOCKS port did not open")

        # 1. Connect + tiny echo latency.
        latencies = []
        for _ in range(args.latency_samples):
            started = time.time()
            s = socks_connect(socks_port, echo.addr)
            s.sendall(b"x")
            assert s.recv(1) == b"x"
            s.close()
            latencies.append((time.time() - started) * 1000.0)
        report["latency_ms"] = {
            "samples": len(latencies),
            "p50": round(percentile(latencies, 0.50), 3),
            "p95": round(percentile(latencies, 0.95), 3),
            "p99": round(percentile(latencies, 0.99), 3),
            "mean": round(sum(latencies) / len(latencies), 3),
        }

        # 2. Single-stream throughput.
        payload = os.urandom(args.payload_kib * 1024)
        elapsed = stream_once(socks_port, echo, payload)
        report["single_stream"] = {
            "payload_kib": args.payload_kib,
            "seconds": round(elapsed, 3),
            "mb_per_second": round(len(payload) / elapsed / (1024 * 1024), 1),
        }

        # 3. Concurrent streams for `duration` seconds.
        chunk = os.urandom(64 * 1024)
        totals = {"bytes": 0}
        lock = threading.Lock()
        errors = []
        stop_at = time.time() + args.duration

        def worker():
            try:
                s = socks_connect(socks_port, echo.addr)
                try:
                    while time.time() < stop_at:
                        s.sendall(chunk)
                        got = 0
                        while got < len(chunk):
                            piece = s.recv(len(chunk) - got)
                            if not piece:
                                raise AssertionError("early EOF")
                            got += len(piece)
                        with lock:
                            totals["bytes"] += len(chunk)
                finally:
                    s.close()
            except Exception as e:  # noqa: BLE001 - reported below
                errors.append(f"{type(e).__name__}: {e}")

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(args.connections)]
        started = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join(args.duration + 30)
        elapsed = time.time() - started
        report["concurrency"] = {
            "connections": args.connections,
            "seconds": round(elapsed, 3),
            "mb_per_second": round(totals["bytes"] / max(elapsed, 1e-9) / (1024 * 1024), 1),
            "errors": errors[:5],
            "error_count": len(errors),
        }
        report["ok"] = len(errors) == 0
    except Exception as exc:  # noqa: BLE001 - report every failure
        report["ok"] = False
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

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("BENCH_RESULT " + json.dumps(report, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
