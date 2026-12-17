#!/usr/bin/env python3
"""Head-to-head loopback benchmark: x-rust vs. real Xray-core.

Both proxies are started from the *same* configuration shape -- one SOCKS5
inbound (no auth, no UDP) on 127.0.0.1 plus a `freedom` outbound -- and are
driven by the *same* echo server and the *same* load generators as
`scripts/bench.py` (reused by import, not copied):

  * latency: SOCKS5 CONNECT + 1-byte echo + close, per sample, p50/p95/p99;
  * single stream: one CONNECT, upload 4 MiB, read the echo back completely;
  * concurrency: N persistent connections each echoing one 64 KiB chunk at a
    time for `--duration` seconds.

Only the Python standard library is used. Each engine is warmed up before
measurement, and the engine order is reversed on every other round so that
clock drift / thermal effects do not systematically favour one process. An
optional `direct-echo` pseudo engine (no proxy at all) measures the ceiling of
the Python load generator itself; it is context for interpreting the ratios,
never a DoD baseline.

DoD evaluated per Xray baseline (docs/ROADMAP.md section 8, item 4):
  * throughput (single stream and concurrent) >= 90% of the baseline;
  * p50 connect latency <= 1.1x the baseline.

Usage:
    python scripts/bench_compare.py --json tmp/p5/bench-compare.json
    python scripts/bench_compare.py --rounds 5 --duration 5 --connections 32
    python scripts/bench_compare.py --xray-bin D:/tools/xray/xray.exe

The last line printed is `BENCH_COMPARE_RESULT <json>`; the exit code is 0
when every engine produced a complete, error-free measurement (even if the
DoD is missed -- the verdict is in the JSON), 1 when a measurement failed and
2 for usage / missing-binary errors.
"""
import argparse
import hashlib
import json
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bench as benchlib  # noqa: E402  (scripts/bench.py: Echo, socks_connect, stream_once, percentile, ...)

EXE = ".exe" if os.name == "nt" else ""
DOD_MIN_THROUGHPUT_RATIO = 0.90
DOD_MAX_LATENCY_RATIO = 1.10
DEFAULT_XRAY_CANDIDATES = [
    r"D:\tools\xray\xray.exe",
    r"D:\tools\xray-1.8.20\xray.exe",
]

# The single SOCKS inbound + freedom outbound configuration handed to every
# real proxy (x-rust and Xray-core alike). Only the port differs per process.
def proxy_config(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "local", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }


def write_json_config(path, cfg):
    """Write strict UTF-8 JSON without a BOM and with LF newlines."""
    text = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    Path(path).write_bytes(text.encode("utf-8"))


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-").lower()


# ---------------------------------------------------------------------------
# Listener port allocation
# ---------------------------------------------------------------------------
# Proxies must not listen inside the OS ephemeral port range: on Windows a
# client socket's auto-assigned local port can otherwise equal the proxy's
# listening port (observed as WinError 10048/10054 and garbled SOCKS replies).
# Listener ports are therefore drawn from a band outside that range and
# probe-bound before use.
PORT_BAND_LOW, PORT_BAND_HIGH = 16000, 60000
_ALLOCATED_PORTS = set()


def ephemeral_range():
    """(first, last) port of the OS ephemeral range, or None if unknown."""
    try:
        if os.name == "nt":
            out = subprocess.run(
                ["netsh", "int", "ipv4", "show", "dynamicport", "tcp"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
            ).stdout.decode("mbcs", "replace")
            numbers = {}
            for line in out.splitlines():
                found = re.findall(r"\d+", line)
                if not found:
                    continue
                low = line.lower()
                if "start" in low or "起始" in line or "开始" in line:
                    numbers["start"] = int(found[0])
                elif "number" in low or "数量" in line or "数目" in line or "个数" in line:
                    numbers["count"] = int(found[0])
            if "start" in numbers and "count" in numbers and numbers["count"] > 0:
                return numbers["start"], numbers["start"] + numbers["count"] - 1
            return None
        for proc_file in ("/proc/sys/net/ipv4/ip_local_port_range",):
            if Path(proc_file).exists():
                parts = Path(proc_file).read_text().split()
                return int(parts[0]), int(parts[1])
        # macOS and other Unix: ask the kernel for a bound ephemeral port.
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return max(49152, port - 16384), 65535
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def listener_port_band():
    """A port band disjoint from the ephemeral range (best effort)."""
    low, high = PORT_BAND_LOW, PORT_BAND_HIGH
    dyn = ephemeral_range()
    if dyn:
        dlow, dhigh = dyn
        segments = [(low, min(high, dlow - 1)), (max(low, dhigh + 1), high)]
        segments = [(a, b) for a, b in segments if a <= b]
        if segments:
            # Prefer the larger segment when the ephemeral range splits the band.
            return max(segments, key=lambda seg: seg[1] - seg[0])
    if not dyn:
        # Unknown ephemeral range: stay below the usual 32768+ ranges.
        return low, min(high, 32000)
    return low, high


def _probe_bind(port):
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def allocate_listener_port():
    low, high = listener_port_band()
    rng = random.SystemRandom()
    for _ in range(400):
        port = rng.randint(low, high)
        if port in _ALLOCATED_PORTS:
            continue
        if _probe_bind(port):
            _ALLOCATED_PORTS.add(port)
            return port
    raise RuntimeError(f"no free listener port in {low}-{high}")


class SafeEcho(benchlib.Echo):
    """scripts/bench.py's Echo (same _accept/_echo code), but listening outside
    the OS ephemeral port range. The base class binds port 0, which on Windows
    can return an ephemeral port that a proxy client socket is later assigned
    as its local port (connection refused / reset)."""

    def __init__(self):
        import socket

        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", allocate_listener_port()))
        self.listener.listen(256)
        self.addr = self.listener.getsockname()
        self.bytes = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()


def run_version(binary, kind):
    args = [str(binary), "--version"] if kind == "x-rust" else [str(binary), "version"]
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        lines = [ln.strip() for ln in proc.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
        return lines[0] if lines else ""
    except (OSError, subprocess.SubprocessError) as exc:
        return f"<version detection failed: {type(exc).__name__}: {exc}>"


def xray_name(version_line, binary):
    match = re.search(r"Xray\s+(\d[^\s]*)", version_line)
    if match:
        return f"Xray {match.group(1)}"
    match = re.search(r"x-rust\s+(\S+)", version_line)
    if match:
        return f"x-rust {match.group(1)}"
    return Path(binary).stem


def stop_process(proc, timeout=5.0):
    """Reliably stop a child: terminate(), then kill() if it does not exit."""
    if proc is None:
        return None
    info = {"pid": proc.pid, "already_exited": proc.poll() is not None}
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                info["still_running"] = True
    info["exit_code"] = proc.poll()
    return info


def latency_summary(values):
    return {
        "samples": len(values),
        "p50": round(benchlib.percentile(values, 0.50), 3),
        "p95": round(benchlib.percentile(values, 0.95), 3),
        "p99": round(benchlib.percentile(values, 0.99), 3),
        "mean": round(sum(values) / len(values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


def measure_latency(port, echo, samples, direct):
    values = []
    for _ in range(samples):
        started = time.time()
        if direct:
            s = socket_create(port)
        else:
            s = benchlib.socks_connect(port, echo.addr)
        try:
            s.sendall(b"x")
            if benchlib.recv_exact(s, 1) != b"x":
                raise AssertionError("latency echo mismatch")
        finally:
            s.close()
        values.append((time.time() - started) * 1000.0)
    return latency_summary(values)


def socket_create(port):
    import socket

    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.settimeout(30)
    return s


def measure_single_stream(port, echo, payload, direct):
    """One stream, payload echoed back in full; returns seconds and a hash check."""
    started = time.time()
    if direct:
        import socket

        s = socket.create_connection(("127.0.0.1", echo.addr[1]), timeout=30)
        s.settimeout(30)
    else:
        s = benchlib.socks_connect(port, echo.addr)
    try:
        sender_error = []

        def sender():
            try:
                s.sendall(payload)
            except OSError as exc:  # pragma: no cover - failure path
                sender_error.append(exc)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        received = bytearray()
        remaining = len(payload)
        while remaining > 0:
            chunk = s.recv(min(262144, remaining))
            if not chunk:
                raise AssertionError(f"early EOF after {len(received)}/{len(payload)} bytes")
            received.extend(chunk)
            remaining -= len(chunk)
        t.join(30)
        if sender_error:
            raise AssertionError(f"sender failed: {sender_error!r}")
        if hashlib.sha256(received).digest() != hashlib.sha256(payload).digest():
            raise AssertionError("single-stream echo content mismatch")
    finally:
        s.close()
    return time.time() - started


def measure_concurrency(port, echo, connections, duration, direct):
    """`connections` persistent streams, each echoing a 64 KiB chunk in a loop."""
    chunk = os.urandom(64 * 1024)
    totals = {"bytes": 0}
    lock = threading.Lock()
    errors = []
    stop_at = time.time() + duration

    def worker():
        try:
            s = socket_create(port) if direct else benchlib.socks_connect(port, echo.addr)
            try:
                while time.time() < stop_at:
                    s.sendall(chunk)
                    buf = bytearray()
                    while len(buf) < len(chunk):
                        piece = s.recv(len(chunk) - len(buf))
                        if not piece:
                            raise AssertionError("early EOF")
                        buf.extend(piece)
                    if buf != chunk:
                        raise AssertionError("echo content mismatch")
                    with lock:
                        totals["bytes"] += len(chunk)
            finally:
                s.close()
        except Exception as exc:  # noqa: BLE001 - collected and reported
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(connections)]
    started = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join(duration + 30)
    elapsed = time.time() - started
    hung = sum(1 for t in threads if t.is_alive())
    if hung:
        errors.append(f"{hung} worker(s) did not finish")
    mb_per_second = totals["bytes"] / max(elapsed, 1e-9) / (1024 * 1024)
    return {
        "connections": connections,
        "seconds": round(elapsed, 3),
        "bytes": totals["bytes"],
        "mb_per_second": round(mb_per_second, 3),
        "error_count": len(errors),
        "errors": errors[:5],
    }


def verify_echo(port, echo, direct):
    """Correctness gate before a process is measured: 128 KiB pattern round-trip."""
    pattern = bytes((i * 37 + 11) & 0xFF for i in range(128 * 1024))
    if direct:
        import socket

        s = socket.create_connection(("127.0.0.1", echo.addr[1]), timeout=30)
        s.settimeout(30)
    else:
        s = benchlib.socks_connect(port, echo.addr)
    try:
        s.sendall(pattern)
        got = benchlib.recv_exact(s, len(pattern))
    finally:
        s.close()
    if got != pattern:
        raise AssertionError("echo verification failed: payload mismatch")


def warmup(port, echo, direct, warmup_seconds, connections):
    verify_echo(port, echo, direct)
    measure_latency(port, echo, 20, direct)
    small = os.urandom(256 * 1024)
    elapsed = measure_single_stream(port, echo, small, direct)
    if elapsed <= 0:
        raise AssertionError("warmup single stream returned non-positive duration")
    warm = measure_concurrency(port, echo, connections, warmup_seconds, direct)
    if warm["error_count"]:
        raise AssertionError(f"warmup concurrency errors: {warm['errors']}")


def aggregate(rounds):
    """Aggregate only complete rounds; incomplete runs are reported, not averaged."""
    if not rounds or not all(r.get("ok") for r in rounds):
        return None

    def series(getter):
        return [getter(r) for r in rounds]

    def stats(values):
        return {
            "median": round(statistics.median(values), 3),
            "min": round(min(values), 3),
            "max": round(max(values), 3),
            "values": [round(v, 3) for v in values],
        }

    return {
        "rounds": len(rounds),
        "latency_p50_ms": stats(series(lambda r: r["latency_ms"]["p50"])),
        "latency_p95_ms": stats(series(lambda r: r["latency_ms"]["p95"])),
        "latency_p99_ms": stats(series(lambda r: r["latency_ms"]["p99"])),
        "single_stream_mb_per_second": stats(series(lambda r: r["single_stream"]["mb_per_second"])),
        "concurrency_mb_per_second": stats(series(lambda r: r["concurrency"]["mb_per_second"])),
        "concurrency_error_count": sum(r["concurrency"]["error_count"] for r in rounds),
        "errors": [e for r in rounds for e in r["concurrency"]["errors"]],
    }


def compare(candidate, baseline):
    """Ratios candidate/baseline and DoD verdict for one Xray baseline."""
    ca, ba = candidate["aggregate"], baseline["aggregate"]
    out = {"candidate": candidate["name"], "baseline": baseline["name"]}
    for key, label in (("single_stream_mb_per_second", "single_stream"), ("concurrency_mb_per_second", "concurrency")):
        c, b = ca[key]["median"], ba[key]["median"]
        ratio = c / b if b > 0 else None
        out[label] = {
            "candidate_mb_per_second": c,
            "baseline_mb_per_second": b,
            "ratio": round(ratio, 4) if ratio is not None else None,
            "dod_min_ratio": DOD_MIN_THROUGHPUT_RATIO,
            "pass": bool(ratio is not None and ratio >= DOD_MIN_THROUGHPUT_RATIO),
        }
    c, b = ca["latency_p50_ms"]["median"], ba["latency_p50_ms"]["median"]
    ratio = c / b if b > 0 else None
    out["latency_p50"] = {
        "candidate_ms": c,
        "baseline_ms": b,
        "ratio": round(ratio, 4) if ratio is not None else None,
        "dod_max_ratio": DOD_MAX_LATENCY_RATIO,
        "pass": bool(ratio is not None and ratio <= DOD_MAX_LATENCY_RATIO),
        "lower_is_better": True,
    }
    out["dod_pass"] = bool(out["single_stream"]["pass"] and out["concurrency"]["pass"] and out["latency_p50"]["pass"])
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="x-rust vs Xray-core loopback benchmark (same config, echo server and load generators)")
    parser.add_argument("--xrust-bin", default=os.environ.get("XRUST_BIN", str(ROOT / "target" / "release" / ("x-rust" + EXE))))
    parser.add_argument("--xray-bin", action="append", default=None, help="Xray-core binary; repeatable. Default: $XRAY_BINS, else the two known local installs")
    parser.add_argument("--rounds", type=int, default=3, help="measured rounds per engine (default 3)")
    parser.add_argument("--warmup-seconds", type=float, default=1.0, help="discarded warmup load per engine (default 1.0s)")
    parser.add_argument("--duration", type=float, default=3.0, help="seconds per concurrency round (same default as scripts/bench.py)")
    parser.add_argument("--connections", type=int, default=32, help="concurrent connections for the concurrency test")
    parser.add_argument("--payload-kib", type=int, default=4096, help="payload per stream for the single-stream test (KiB)")
    parser.add_argument("--latency-samples", type=int, default=200, help="SOCKS CONNECT + echo samples per round")
    parser.add_argument("--no-direct", action="store_true", help="do not measure the direct-echo harness ceiling")
    parser.add_argument("--run-dir", default=str(ROOT / "tmp" / "p5" / "bench-compare-run"), help="where per-engine configs and logs are written")
    parser.add_argument("--json", help="write the JSON report to this path")
    args = parser.parse_args(argv)

    if args.rounds < 1 or args.connections < 1 or args.latency_samples < 1 or args.duration <= 0 or args.payload_kib < 1:
        parser.error("rounds, connections, latency-samples, duration and payload-kib must be positive")

    xrust = Path(args.xrust_bin).resolve()
    if not xrust.exists():
        print(f"missing x-rust binary: {xrust}", file=sys.stderr)
        return 2
    xray_bins = args.xray_bin
    if not xray_bins:
        env_bins = os.environ.get("XRAY_BINS")
        if env_bins:
            xray_bins = [p for p in env_bins.split(os.pathsep) if p]
        elif os.environ.get("XRAY_BIN"):
            xray_bins = [os.environ["XRAY_BIN"]]
        else:
            existing = [p for p in DEFAULT_XRAY_CANDIDATES if Path(p).exists()]
            xray_bins = existing or ["xray"]
    for path in xray_bins:
        if not Path(path).exists() and not any(Path(d, path + EXE).exists() for d in os.environ.get("PATH", "").split(os.pathsep)):
            print(f"missing Xray binary: {path}", file=sys.stderr)
            return 2

    # Absolute paths everywhere: Xray is started with its own directory as cwd
    # (so auxiliary files next to the binary resolve), which would break a
    # relative -c path.
    xray_bins = [str(Path(p).resolve()) for p in xray_bins]
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    echo = SafeEcho()
    procs = []
    logs = []
    started_at = time.time()
    report = {
        "tool": "bench_compare",
        "platform": platform.system(),
        "platform_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started_at)),
        "xrust_bin": str(xrust),
        "xray_bins": list(xray_bins),
        "parameters": {
            "rounds": args.rounds,
            "warmup_seconds": args.warmup_seconds,
            "duration": args.duration,
            "connections": args.connections,
            "payload_kib": args.payload_kib,
            "latency_samples": args.latency_samples,
            "chunk_kib": 64,
            "echo_addr": list(echo.addr),
            "direct_echo": not args.no_direct,
            "load_generator": "scripts/bench.py (Echo, socks_connect, percentile, stream_once)",
            "proxy_config": proxy_config("<free port>"),
        },
        "dod": {
            "min_throughput_ratio": DOD_MIN_THROUGHPUT_RATIO,
            "max_latency_ratio": DOD_MAX_LATENCY_RATIO,
            "metrics": ["single_stream", "concurrency", "latency_p50"],
            "aggregation": "median across rounds; p50 per round from scripts/bench.py percentile()",
        },
        "engines": [],
        "comparisons": [],
        "ok": False,
    }
    engines = []

    def add_process_engine(kind, name, binary, command_kind):
        port = allocate_listener_port()
        cfg = proxy_config(port)
        cfg_path = run_dir / f"{kind}.json"
        write_json_config(cfg_path, cfg)
        raw = cfg_path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise AssertionError("config unexpectedly contains a UTF-8 BOM")
        log_path = run_dir / f"{kind}.out"
        log = open(log_path, "wb")
        logs.append(log)
        if command_kind == "x-rust":
            cmd = [str(binary), "run", "-c", str(cfg_path)]
            cwd = None
        else:
            cmd = [str(binary), "run", "-c", str(cfg_path)]
            cwd = str(Path(binary).parent)
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=cwd)
        procs.append(proc)
        engine = {
            "name": name,
            "kind": command_kind,
            "id": kind,
            "bin": str(binary),
            "version": run_version(binary, command_kind),
            "pid": proc.pid,
            "socks_port": port,
            "command": cmd,
            "config_path": str(cfg_path),
            "config": cfg,
            "config_sha256_without_port": None,
            "log_path": str(log_path),
            "direct": False,
            "rounds": [],
            "errors": [],
        }
        # Hash of the config with the port normalised, to show every proxy got
        # byte-identical settings apart from the listen port.
        normalised = proxy_config(0)
        engine["config_sha256_without_port"] = hashlib.sha256(json.dumps(normalised, sort_keys=True).encode()).hexdigest()
        if not benchlib.wait_port(port, timeout=20.0):
            err = f"{name}: SOCKS port {port} did not open within 20s"
            engine["errors"].append(err)
            tail = ""
            try:
                tail = log_path.read_bytes().decode("utf-8", "replace")[-800:]
            except OSError:
                pass
            engine["log_tail"] = tail
        return engine

    try:
        direct_engine = None
        if not args.no_direct:
            direct_engine = {
                "name": "direct-echo (no proxy; harness ceiling)",
                "kind": "direct",
                "direct": True,
                "socks_port": echo.addr[1],
                "rounds": [],
                "errors": [],
            }
            engines.append(direct_engine)

        xrust_engine = add_process_engine("x-rust", "x-rust", xrust, "x-rust")
        engines.append(xrust_engine)

        seen_names = set()
        for idx, xbin in enumerate(xray_bins, start=1):
            version_line = run_version(xbin, "xray")
            name = xray_name(version_line, xbin)
            if name in seen_names:
                name = f"{name} ({Path(xbin).parent.name})"
            seen_names.add(name)
            engines.append(add_process_engine(slug(f"xray-{name}-{idx}"), name, xbin, "xray"))

        for engine in engines:
            if engine["errors"]:
                continue
            try:
                warmup(engine["socks_port"], echo, engine["direct"], args.warmup_seconds, args.connections)
            except Exception as exc:  # noqa: BLE001
                engine["errors"].append(f"warmup failed: {type(exc).__name__}: {exc}")

        for round_index in range(args.rounds):
            # Reverse the engine order on odd rounds.
            order = engines if round_index % 2 == 0 else list(reversed(engines))
            for engine in order:
                if engine["errors"]:
                    continue
                port, direct = engine["socks_port"], engine["direct"]
                record = {"round": round_index + 1, "order_position": order.index(engine) + 1}
                try:
                    record["latency_ms"] = measure_latency(port, echo, args.latency_samples, direct)
                    payload = os.urandom(args.payload_kib * 1024)
                    seconds = measure_single_stream(port, echo, payload, direct)
                    record["single_stream"] = {
                        "payload_kib": args.payload_kib,
                        "bytes": len(payload),
                        "seconds": round(seconds, 4),
                        "mb_per_second": round(len(payload) / max(seconds, 1e-9) / (1024 * 1024), 3),
                    }
                    record["concurrency"] = measure_concurrency(port, echo, args.connections, args.duration, direct)
                    if record["concurrency"]["error_count"]:
                        engine["errors"].append(f"round {round_index + 1}: concurrency errors: {record['concurrency']['errors']}")
                    # The proxy must still be alive after the round.
                    if not direct:
                        proc = procs[[e for e in engines if e["kind"] != "direct"].index(engine)]
                        if proc.poll() is not None:
                            engine["errors"].append(f"round {round_index + 1}: proxy exited unexpectedly with code {proc.returncode}")
                    record["ok"] = True
                except Exception as exc:  # noqa: BLE001
                    record["ok"] = False
                    record["error"] = f"{type(exc).__name__}: {exc}"
                    engine["errors"].append(f"round {round_index + 1}: {record['error']}")
                engine["rounds"].append(record)
                if record["ok"]:
                    summary = (
                        f"p50 {record['latency_ms']['p50']} ms, single {record['single_stream']['mb_per_second']} MiB/s, "
                        f"concurrency {record['concurrency']['mb_per_second']} MiB/s ({record['concurrency']['bytes']} bytes, {record['concurrency']['error_count']} errors)"
                    )
                else:
                    summary = f"FAILED: {record['error']}"
                print(f"[round {round_index + 1}/{args.rounds}] {engine['name']}: {summary}", file=sys.stderr, flush=True)
    finally:
        stop_info = []
        for proc in procs:
            info = stop_process(proc)
            if info is not None:
                stop_info.append(info)
        for log in logs:
            try:
                log.close()
            except OSError:
                pass
        try:
            echo.listener.close()
        except OSError:
            pass

    # Attach stop info and finish aggregates.
    proc_engines = [e for e in engines if e["kind"] != "direct"]
    for engine, info in zip(proc_engines, stop_info):
        engine["stop"] = info
        if info.get("still_running"):
            engine["errors"].append("process could not be stopped with terminate()+kill()")
    for engine in engines:
        engine["ok"] = bool(not engine["errors"] and engine["rounds"] and all(r.get("ok") for r in engine["rounds"]))
        engine["aggregate"] = aggregate(engine["rounds"])
        report["engines"].append(engine)

    if xrust_engine["ok"]:
        for engine in engines:
            if engine["kind"] != "xray" or not engine["ok"]:
                continue
            report["comparisons"].append(compare(xrust_engine, engine))
    report["direct_reference"] = None
    if direct_engine is not None and direct_engine.get("ok") and direct_engine.get("aggregate"):
        report["direct_reference"] = {"aggregate": direct_engine["aggregate"]}
        if xrust_engine["ok"] and xrust_engine.get("aggregate"):
            report["direct_reference"]["xrust_vs_direct"] = compare(xrust_engine, direct_engine)
        for engine in engines:
            if engine["kind"] == "xray" and engine["ok"] and engine.get("aggregate"):
                report["direct_reference"].setdefault("xray_vs_direct", []).append(compare(engine, direct_engine))
    report["seconds"] = round(time.time() - started_at, 2)
    xray_engines = [e for e in engines if e["kind"] == "xray"]
    report["ok"] = bool(
        xrust_engine["ok"]
        and xray_engines
        and all(e["ok"] for e in xray_engines)
        and all(e["ok"] for e in engines)
    )
    if report["ok"] and len(report["comparisons"]) != len(xray_engines):
        raise AssertionError("internal error: missing DoD comparison for an Xray baseline")
    report["listener_port_band"] = list(listener_port_band())
    report["ephemeral_port_range"] = list(ephemeral_range() or [])

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    for cmp in report["comparisons"]:
        verdict = "PASS" if cmp["dod_pass"] else "MISS"
        print(
            f"{cmp['candidate']} vs {cmp['baseline']}: single-stream throughput {cmp['single_stream']['ratio']}x "
            f"(DoD >= {DOD_MIN_THROUGHPUT_RATIO}x: {'PASS' if cmp['single_stream']['pass'] else 'FAIL'}), "
            f"concurrent throughput {cmp['concurrency']['ratio']}x "
            f"(DoD >= {DOD_MIN_THROUGHPUT_RATIO}x: {'PASS' if cmp['concurrency']['pass'] else 'FAIL'}), "
            f"p50 connect latency {cmp['latency_p50']['ratio']}x "
            f"(DoD <= {DOD_MAX_LATENCY_RATIO}x: {'PASS' if cmp['latency_p50']['pass'] else 'FAIL'}) => DoD {verdict}",
            file=sys.stderr,
        )
    print("BENCH_COMPARE_RESULT " + json.dumps(report, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
