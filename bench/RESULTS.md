# Gate G1 measurements — 2026-12-11

Host: homelab server, Linux 7.0 x86_64, 4 CPU, shared with other services
(load average ~1.5–2). Every run uses a throwaway `python:3.13-alpine`
container with `pip install dw-mcp-core==0.1.1` from PyPI
(`dw-core 0.1.1 (dw-mcp-guard 1.3.5)`), no ONNX.

## Q4 — latency overhead and memory (`bench/q4.py`)

30 measured bursts (after 3 warm-up bursts) of 20 simultaneous `tools/call`
per path, direct and gateway bursts alternated, 20 client tokens, stdlib HTTP
upstream answering instantly. Raw output: `results/2026-12-11-q4-runs.jsonl`
(3 runs per configuration), `results/2026-12-11-q4-sequential.json`.

| `dwcore server` configuration | errors (gateway) | direct p95 | gateway p50 / p95 | p95 overhead | RSS idle / peak |
|---|---|---|---|---|---|
| defaults (8 exec slots, 16 conn/IP) | **120/600** per run (HTTP 503 `Server busy`) | 15.6–18.0 ms | 39–43 / 70–78 ms | 54–61 ms (not meaningful: 20 % rejected) | 29 / 56 MiB |
| `--max-connections-per-ip 20` | 0 | 16.6–18.0 ms | 59–61 / 86–102 ms | **68–86 ms** | 29 / 56 MiB |
| `--max-connections-per-ip 20 --max-concurrency 20` | 0 | 17.2–21.5 ms | 66–68 / 93–99 ms | **71–82 ms** | 29 / 56 MiB |
| sequential (1 call at a time, defaults) | 0 | 1.8 ms | 8.0 / 11.4 ms | 9.6 ms (p50: 6.9 ms) | 29 / 56 MiB |

Verdict against the G1 target:

- **RAM < 80 MiB: PASS** (peak 56.5 MiB, idle 29 MiB).
- **p95 overhead < 50 ms at 20 concurrent calls: FAIL** (68–86 ms with no
  error). A single call costs ~7 ms (p50) / ~10 ms (p95); the excess comes
  from contention when 20 calls are in flight in one Python process.
- **Defaults reject 20 simultaneous calls from one IP**: 4 of every 20 get
  HTTP 503 (`DEFAULT_MAX_CONNECTIONS_PER_IP = 16` in dw-mcp-guard 1.3.5).
  Also note the token store default of 120 requests/min per client.

Reproduce:

    python bench/q4.py --max-connections-per-ip 20

## Q4 after the V0.1.2 performance lot (branch `perf-v0.1.2`, 2026-12-11 evening)

Same host and container setup, dw-core `perf-v0.1.2` with dw-mcp-guard `perf-v0.1.2`, **`dwcore server` defaults**
(no flag). Gate rule, fixed before these runs: **every** run must be under 50 ms (the median is information only).

| configuration | p95 overhead per run | errors | RSS peak |
|---|---|---|---|
| 0.1.1, `--max-connections-per-ip 20` (best 0.1.1 setting) | 71.6 / 75.3 / 80.9 ms | 0 | 56.4 MiB |
| V0.1.2 defaults | 43.6 / 41.4 / 44.0 ms | 0 | 56.4 MiB |
| V0.1.2 defaults, `--pin` | 46.5 / 48.9 / 38.2 ms | 0 | 56.5 MiB |
| V0.1.2, 1 call at a time | p50 6.6–6.9 ms, p95 10.5–15.0 ms (0.1.1: 6.9 / 9.6 ms overhead) | 0 | — |

**Verdict: PASS**, with a thin margin (2–12 ms). Runs taken while the test suites ran on the same host went up to
170 ms (0.1.1) and 690 ms (V0.1.2): only quiet-host runs are comparable.

Where the time went (cProfile of every thread + process CPU time):

1. **Ledger lock convoy**: 2 transactions per call behind one global lock. Now a single writer thread with group
   commit (one `BEGIN IMMEDIATE`, one `SAVEPOINT` per event, one `COMMIT`; callers return after the COMMIT,
   `synchronous=FULL` kept). `fsync` itself was not the cost (`synchronous=NORMAL` changed nothing).
2. **One `logger` fork per call** in containers without `/dev/log` (busybox `logger` even exits 0): now at most
   one fork per 30 s, carrying the count of dropped lines (dw-mcp-guard telemetry).
3. **Nagle × delayed ACK, ~40 ms per response** on kept-alive connections: responses are written as headers then
   body. dw-mcp-guard now sets `TCP_NODELAY` on accepted connections (agents using keep-alive were exposed,
   the benchmark was not); the upstream client sets `TCP_NODELAY` and `TCP_QUICKACK`.
4. **New upstream connection per call** (`urllib`, `Connection: close`): now a keep-alive pool (`http.client`),
   dropped idle connections detected before use, a `tools/call` never replayed.
5. **Defaults**: `dwcore server` now allows 20 executions and 32 connections per IP (dw-mcp-guard defaults
   8 / 16 answered 4 of 20 simultaneous calls with HTTP 503).
6. Smaller: token file `lstat` without the lock when unchanged (revocation still checked on every request),
   permission fix-up only when the mode is wrong.

Remaining limit: one Python process serialises CPU work (GIL). Measured ~3.5 ms of CPU per call before the TCP
fix, so p95 at 20 concurrent calls grows with per-call CPU. Beyond ~20–25 concurrent calls, multi-process
workers (or a free-threaded Python) are the next lever, not more micro-optimisation.

Reproduce (quiet host):

    python bench/q4.py --repeat 3
    python bench/q4.py --pin --repeat 5

## PyPI collision — `dw-mcp-core` vs third-party `dw-core` (`bench/pypi_collision.sh`)

`dw-core` 0.0.3 on PyPI ("Core library for DeskWatch", 2022, unrelated) ships
top-level packages `dw_core`, `dw_datastore`, `dw_query`, `dw_transform`.
`dw-mcp-core` also imports as `dw_core`: both distributions write into the same
`site-packages/dw_core/` directory and pip reports nothing (`pip check`: no
broken requirements). Raw output: `results/2026-12-11-pypi-collision.txt`.

| scenario (blank env) | `import dw_core` | `dwcore` |
|---|---|---|
| D. `dw-mcp-core` alone | ours | OK (version + e2e PASS) |
| A. `dw-mcp-core` then `dw-core` | merged dir, **their `__init__.py`** | **broken**: `ImportError: cannot import name '__version__'` |
| B. `dw-core` then `dw-mcp-core` | merged dir, our `__init__.py` | OK (theirs is the one damaged) |
| C. A then `pip uninstall dw-core` | shared files removed, namespace stub | **broken** |

Recommendation:

1. Now (docs only): state in README / integration guide that `dw-mcp-core` must
   not share an environment with the PyPI package `dw-core`; install the CLI in
   a dedicated venv or with `pipx install dw-mcp-core`.
2. V0.2 (breaking, needs a decision): give the import package a unique name
   (e.g. `dw_mcp_core`), keeping the `dwcore` command. A `dw_core` compatibility
   shim would keep the clash, so drop the old name instead.
