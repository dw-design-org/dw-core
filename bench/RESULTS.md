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
