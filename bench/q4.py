#!/usr/bin/env python3
"""Q4 benchmark: latency overhead and memory of `dwcore server`.

Measures N bursts of 20 simultaneous `tools/call` HTTP requests, sent
alternately to a local Streamable HTTP MCP upstream (direct path) and to the
same upstream through `dwcore server` (gateway path). Reports p50/p95 of both
paths, the p95 overhead, and the peak RSS of the `dwcore server` process.

Each concurrent request uses its own client token (20 clients), as the token
store limits every client to 120 requests/min by default.

Targets (gate G1): p95 overhead < 50 ms, peak RSS < 80 MiB, 20 concurrent calls,
no ONNX.

Stdlib only. Requires `dwcore` (dw-mcp-core) on PATH, Linux (/proc).

    python bench/q4.py                 # 30 measured bursts of 20
    python bench/q4.py --rounds 50 --json

dw-mcp-guard 1.3.5 defaults to 8 concurrent executions (2 s slot wait) and 16
connections per client IP: 20 simultaneous calls from one IP (here loopback)
then get HTTP 503 "Server busy". To measure the Q4 target itself:

    python bench/q4.py --max-connections-per-ip 20
    python bench/q4.py --max-connections-per-ip 20 --max-concurrency 20
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

P95_OVERHEAD_MS = 50.0
RSS_LIMIT_MIB = 80.0

TOOL = {
    "name": "echo",
    "description": "Echo the given text back.",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
}


# --------------------------------------------------------------------------- upstream

class _Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    delay_s = 0.0

    def log_message(self, *_a: object) -> None:  # silence
        pass

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        msg = json.loads(self.rfile.read(length) or b"{}")
        if "id" not in msg:  # notification
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        method = msg.get("method")
        params = msg.get("params") or {}
        extra: dict[str, str] = {}
        if method == "initialize":
            result: dict = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "q4-upstream", "version": "1"},
            }
            extra["Mcp-Session-Id"] = "q4-session"
        elif method == "tools/list":
            result = {"tools": [TOOL]}
        elif method == "tools/call":
            if self.delay_s:
                time.sleep(self.delay_s)
            text = str((params.get("arguments") or {}).get("text", ""))
            result = {"content": [{"type": "text", "text": f"echo:{text}"}]}
        else:
            result = {}
        body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


def run_upstream(port: int, delay_ms: float) -> None:
    _Upstream.delay_s = delay_ms / 1000.0
    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128  # default 5 drops SYNs under a 20-request burst

    _Server(("127.0.0.1", port), _Upstream).serve_forever()


# --------------------------------------------------------------------------- helpers

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 20.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} not listening after {timeout}s")


def post(port: int, payload: dict, headers: dict[str, str]) -> tuple[int, dict, dict]:
    body = json.dumps(payload).encode()
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("POST", "/mcp", body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw) if raw else {}
        return resp.status, data, dict(resp.getheaders())
    finally:
        conn.close()


def mcp_session(port: int, auth: dict[str, str]) -> dict[str, str]:
    st, data, hdrs = post(port, {
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "q4-bench", "version": "1"}},
    }, auth)
    if st != 200 or "result" not in data:
        raise RuntimeError(f"initialize failed on :{port}: {st} {data}")
    h = dict(auth)
    sid = {k.lower(): v for k, v in hdrs.items()}.get("mcp-session-id")
    if sid:
        h["Mcp-Session-Id"] = sid
    post(port, {"jsonrpc": "2.0", "method": "notifications/initialized"}, h)
    return h


FIRST_ERROR: dict[str, str] = {}


def burst(port: int, headers: list[dict[str, str]], tool: str, n: int) -> tuple[list[float], int]:
    """Fire n simultaneous tools/call (request i uses headers[i]); return latencies (ms) and error count."""
    barrier = threading.Barrier(n)
    lat: list[float] = []
    errors = [0]
    lock = threading.Lock()

    def worker(i: int) -> None:
        payload = {"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                   "params": {"name": tool, "arguments": {"text": f"q4-{i}"}}}
        barrier.wait()
        t0 = time.perf_counter()
        try:
            st, data, _ = post(port, payload, headers[i % len(headers)])
            ok = st == 200 and f"echo:q4-{i}" in json.dumps(data) and not data.get("result", {}).get("isError")
            if not ok:
                FIRST_ERROR.setdefault(str(port), f"HTTP {st}: {json.dumps(data)[:300]}")
        except Exception as exc:  # noqa: BLE001
            ok = False
            FIRST_ERROR.setdefault(str(port), repr(exc)[:300])
        dt = (time.perf_counter() - t0) * 1000.0
        with lock:
            lat.append(dt)
            if not ok:
                errors[0] += 1

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return lat, errors[0]


def pct(values: list[float], p: float) -> float:
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * len(s) + 0.5)) - 1))  # nearest rank
    return s[k]


def rss_kib(pid: int) -> tuple[int, int]:
    rss = hwm = 0
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
    return rss, hwm


# --------------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=30, help="measured bursts per path")
    ap.add_argument("--warmup", type=int, default=3, help="unmeasured bursts per path")
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--upstream-delay-ms", type=float, default=0.0, help="simulated tool work")
    ap.add_argument("--max-concurrency", type=int, default=None, help="passed to dwcore server")
    ap.add_argument("--max-connections-per-ip", type=int, default=None, help="passed to dwcore server")
    ap.add_argument("--dwcore", default=shutil.which("dwcore"))
    ap.add_argument("--json", action="store_true", help="print only the JSON result")
    ap.add_argument("--upstream-only", type=int, help=argparse.SUPPRESS)
    args = ap.parse_args()

    if args.upstream_only:
        run_upstream(args.upstream_only, args.upstream_delay_ms)
        return 0
    if not args.dwcore:
        print("ERROR: dwcore not found on PATH (pip install dw-mcp-core)", file=sys.stderr)
        return 2

    td = Path(tempfile.mkdtemp(prefix="dwcore-q4-"))
    procs: list[subprocess.Popen] = []
    try:
        up_port, gw_port = free_port(), free_port()
        procs.append(subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--upstream-only", str(up_port),
             "--upstream-delay-ms", str(args.upstream_delay_ms)]))
        wait_port(up_port)

        policy = td / "policy.toml"
        policy.write_text(
            '[policy]\nmode = "enforce"\n\n'
            f'[server.bench]\ntransport = "http"\nurl = "http://127.0.0.1:{up_port}/mcp"\ntimeout_s = 30\n\n'
            '[server.bench.tools]\necho = { class = "read" }\n'
            'default = { class = "unknown", decision = "deny" }\n'
        )
        tokens = td / "tokens.json"
        # One client token per concurrent request: the default token store limits each client
        # to 120 requests/min, which a single client would exhaust long before the end of the run.
        client_tokens = [
            subprocess.run([args.dwcore, "token", "create", f"q4-{i:02d}", "--tokens", str(tokens)],
                           check=True, capture_output=True, text=True).stdout.strip()
            for i in range(args.concurrency)
        ]
        version = subprocess.run([args.dwcore, "version"], capture_output=True, text=True).stdout.strip()

        cmd = [args.dwcore, "server", str(policy), "--tokens", str(tokens), "--port", str(gw_port),
               "--ledger", str(td / "ledger.sqlite3")]
        if args.max_concurrency:
            cmd += ["--max-concurrency", str(args.max_concurrency)]
        if args.max_connections_per_ip:
            cmd += ["--max-connections-per-ip", str(args.max_connections_per_ip)]
        gw_log = (td / "gateway.log").open("w")
        gw = subprocess.Popen(cmd, stdout=gw_log, stderr=subprocess.STDOUT)
        procs.append(gw)
        try:
            wait_port(gw_port)
        except RuntimeError:
            gw_log.flush()
            print((td / "gateway.log").read_text(), file=sys.stderr)
            raise
        rss_idle_kib, _ = rss_kib(gw.pid)

        direct_h = [mcp_session(up_port, {})]
        gw_h = [mcp_session(gw_port, {"Authorization": f"Bearer {t}"}) for t in client_tokens]

        # RSS sampler (VmHWM also captured at the end)
        samples: list[int] = []
        stop = threading.Event()

        def sampler() -> None:
            while not stop.is_set():
                try:
                    samples.append(rss_kib(gw.pid)[0])
                except OSError:
                    return
                stop.wait(0.02)

        sth = threading.Thread(target=sampler, daemon=True)
        sth.start()

        res = {"direct": {"lat": [], "err": 0}, "gateway": {"lat": [], "err": 0}}
        targets = {"direct": (up_port, direct_h, "echo"), "gateway": (gw_port, gw_h, "bench__echo")}
        for r in range(args.warmup + args.rounds):
            order = ("direct", "gateway") if r % 2 == 0 else ("gateway", "direct")
            for name in order:
                port, h, tool = targets[name]
                lat, err = burst(port, h, tool, args.concurrency)
                if r >= args.warmup:
                    res[name]["lat"].extend(lat)
                    res[name]["err"] += err
        stop.set()
        sth.join()
        _, hwm_kib = rss_kib(gw.pid)
        peak_kib = max([hwm_kib, *samples])

        out: dict = {
            "benchmark": "Q4",
            "dwcore_version": version,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpus": os.cpu_count(),
            "concurrency": args.concurrency,
            "rounds": args.rounds,
            "requests_per_path": args.rounds * args.concurrency,
            "upstream_delay_ms": args.upstream_delay_ms,
            "max_concurrency": args.max_concurrency,
        "max_connections_per_ip": args.max_connections_per_ip,
        }
        for name in ("direct", "gateway"):
            lat = res[name]["lat"]
            out[name] = {
                "p50_ms": round(pct(lat, 50), 2),
                "p95_ms": round(pct(lat, 95), 2),
                "p99_ms": round(pct(lat, 99), 2),
                "max_ms": round(max(lat), 2),
                "errors": res[name]["err"],
            }
        overhead = out["gateway"]["p95_ms"] - out["direct"]["p95_ms"]
        out["p95_overhead_ms"] = round(overhead, 2)
        out["p50_overhead_ms"] = round(out["gateway"]["p50_ms"] - out["direct"]["p50_ms"], 2)
        if FIRST_ERROR:
            out["first_errors"] = {("direct" if k == str(up_port) else "gateway"): v for k, v in FIRST_ERROR.items()}
        out["gateway_rss_idle_mib"] = round(rss_idle_kib / 1024, 1)
        out["gateway_rss_peak_mib"] = round(peak_kib / 1024, 1)
        out["pass"] = {
            "p95_overhead_lt_50ms": overhead < P95_OVERHEAD_MS,
            "rss_lt_80mib": peak_kib / 1024 < RSS_LIMIT_MIB,
            "no_errors": out["direct"]["errors"] == 0 and out["gateway"]["errors"] == 0,
        }
        ok = all(out["pass"].values())
        out["verdict"] = "PASS" if ok else "FAIL"

        if not args.json:
            print(f"Q4 — {version} — {out['platform']} ({out['cpus']} CPU)")
            print(f"{args.rounds} bursts x {args.concurrency} concurrent tools/call per path")
            for name in ("direct", "gateway"):
                d = out[name]
                print(f"  {name:8s} p50 {d['p50_ms']:7.2f} ms  p95 {d['p95_ms']:7.2f} ms  "
                      f"p99 {d['p99_ms']:7.2f} ms  max {d['max_ms']:7.2f} ms  errors {d['errors']}")
            print(f"  p95 overhead {out['p95_overhead_ms']:.2f} ms (< {P95_OVERHEAD_MS:.0f})  "
                  f"RSS idle {out['gateway_rss_idle_mib']} MiB, peak {out['gateway_rss_peak_mib']} MiB "
                  f"(< {RSS_LIMIT_MIB:.0f})")
            print(f"  verdict: {out['verdict']}")
        print(json.dumps(out, indent=None if not args.json else 2))
        return 0 if ok else 1
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
