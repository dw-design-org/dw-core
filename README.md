<div align="center">
  <img src="assets/banner.svg" alt="DW Core — Intelligence under control. Sovereign governance and control layer for AI agents." width="100%"/>
  <br/><br/>
  <a href="https://github.com/dw-design-org/dw-core/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/dw-design-org/dw-core/ci.yml?branch=main&style=flat-square&label=CI&color=C6FF3D&labelColor=0B0C0D" alt="CI Status"/>
  </a>
  <a href="https://pypi.org/project/dw-mcp-core/">
    <img src="https://img.shields.io/badge/PyPI-dw--mcp--core%200.1.2-C6FF3D?style=flat-square&labelColor=0B0C0D" alt="PyPI dw-mcp-core 0.1.2"/>
  </a>
  <a href="https://github.com/dw-design-org/dw-core/pkgs/container/dw-core">
    <img src="https://img.shields.io/badge/GHCR-0.1.2-FFFFFF?style=flat-square&labelColor=0B0C0D" alt="GHCR Image 0.1.2"/>
  </a>
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-FFFFFF?style=flat-square&labelColor=0B0C0D" alt="Python 3.11 to 3.14"/>
  <img src="https://img.shields.io/badge/status-V0.1%20Alpha-FFB547?style=flat-square&labelColor=0B0C0D" alt="Status V0.1 Alpha"/>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-Apache--2.0-FFFFFF?style=flat-square&labelColor=0B0C0D" alt="Apache-2.0 License"/>
  </a>
  <br/><br/>
  <a href="#dw-core-at-a-glance">At a Glance</a> ·
  <a href="#the-six-pillars">Six Pillars</a> ·
  <a href="#dw-core-in-action">In Action</a> ·
  <a href="#2-minute-quickstart">Quickstart</a> ·
  <a href="#technical-documentation">Docs &amp; Diagrams</a> ·
  <a href="#known-v01-alpha-limits">V0.1 Limits</a> ·
  <a href="SECURITY.md">Security</a>
</div>

---

**DW Core** is a sovereign, self-hosted **governance and control layer** for AI agents — **not an agent orchestrator, not an LLM, and not a dumb reverse proxy**.

It sits deterministically between any MCP-compatible AI client (Claude Desktop, Claude Code, Cursor, Codex, custom agents) and your upstream MCP servers (`stdio` and Streamable HTTPS), enforcing declarative policy, cryptographic human approval, pinned tool definitions, and tamper-evident audit logs without binding you to any model vendor.

---

## DW Core at a Glance

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/at-a-glance-dark.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="assets/at-a-glance-light.svg"/>
    <img src="assets/at-a-glance-dark.svg" alt="DW Core at a Glance — Trust Boundary Architecture between AI Agents and Upstream MCP Servers" width="100%"/>
  </picture>
</div>

| Why DW Core? | Without a Trust Boundary | With DW Core |
|---|---|---|
| **Prompt safety vs. enforcement** | System prompts ask the model not to delete data | `destructive`, `egress`, and `unknown` tools can **never** be configured as `allow` |
| **Sensitive actions** | Agent executes writes directly or relies on in-context confirmation | Out-of-band **DW Approve** binds client, args, tool hash, rule, and policy hash for **single-use** execution |
| **Upstream tool drift** | Silent schema or description changes can inject instructions ("rug-pull") | Startup canonical SHA-256 pinning quarantines drifted or injection-flagged definitions |
| **Policy rollout** | Blind rule changes break workflows or leave gaps | Time-bounded **Shadow Mode** (`<= 30d`) + offline **Policy Replay** against recorded ledger calls |
| **Supply chain** | Heavy runtime dependency trees | Core depends **only** on Python `>= 3.11` stdlib + [`dw-mcp-guard`](https://github.com/dw-design-org/dw-mcp-guard) (`ADR-02 / ADR-30`) |

---

## The Six Pillars

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/six-pillars-dark.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="assets/six-pillars-light.svg"/>
    <img src="assets/six-pillars-dark.svg" alt="The Six Pillars of DW Core" width="100%"/>
  </picture>
</div>

| Pillar | What It Enforces | Deep Dive |
|---|---|---|
| **Policy Guard** | Re-reads declarative TOML policy on every `tools/call` via a fail-closed `PolicyReloader`. Most restrictive decision wins; `destructive`, `egress`, and `unknown` can never be `allow`. | [Architecture & Call Path](docs/architecture.md) |
| **Human Approval** | Single-use out-of-band HITL (`dw-approve-ui` or CLI) binding `(client, call_fingerprint, tool_definition_hash, matched_rule, policy_hash)`. Self-approval disabled by default; payloads > 32 KiB require explicit truncated-payload confirmation. | [HITL & Resilience](docs/hitl-and-resilience.md) |
| **Flight Recorder** | Append-only SHA-256 hash-chained SQLite `events` ledger with transactional HITL audit (`BEGIN IMMEDIATE`) and external anchor verification (`dwcore audit verify --anchor-seq ... --anchor-hash ...`). | [Registry & Ledger](docs/registry-and-ledger.md) |
| **Registry & Pinning** | Canonical SHA-256 pinning over `name`, `title`, `description`, `inputSchema`, and `outputSchema`. Quarantines drifted tools, new unapproved tools, injection-like descriptions, and schemas deeper than 20 levels. | [Registry & Ledger](docs/registry-and-ledger.md) |
| **Shadow Mode** | Time-bounded observation (`shadow_until`, max 30 days) with automatic fallback to `enforce` on expiry — while keeping `ToolClass.DESTRUCTIVE`, `OutputGuard`, `CaMeL-lite`, and `Registry` quarantine active. | [Shadow Mode & Policy Replay](docs/shadow-and-replay.md) |
| **Policy Replay** | Deterministic offline policy impact simulation against recorded ledger calls (`dwcore policy replay`), with exact `call_id` deduplication, zero business-argument leakage, and explicit unseen-rule coverage metrics. | [Shadow Mode & Policy Replay](docs/shadow-and-replay.md) |

---

## DW Core in Action

### 1. Single-Use Human Approval & Hash-Chained Audit

<div align="center">
  <img src="assets/demo-hitl-flow.svg" alt="DW Core terminal walkthrough showing HITL approval suspension, CLI approval, single-use replay, and ledger verification" width="100%"/>
</div>

### 2. Out-of-Band Review in DW Approve UI

`dwcore approve-ui run` serves a zero-JavaScript, strict-CSP (`default-src 'none'`), `scrypt`-authenticated web interface where human operators inspect masked arguments and `CaMeL-lite` taint provenance before approving or denying a pending request:

<div align="center">
  <img src="assets/dw-approve-ui.png" alt="DW Approve UI reviewing a pending crm.export_contacts egress request with untrusted provenance warning and redacted secrets" width="760"/>
</div>

<details>
<summary>Inspect synthetic CLI outputs for <code>dwcore policy replay</code> and <code>dwcore audit verify</code></summary>

```text
$ dwcore policy replay candidate-policy.toml --ledger ~/.local/state/dw-core/ledger.sqlite3
Replayed 14 recorded call(s) against candidate-policy.toml
  coverage  : 4 distinct tool(s) replayed; 1/5 explicit rule(s) unseen in ledger
  decisions : {'allow': 9, 'approval': 4, 'deny': 1}
  deltas    : 2 call(s) changed decision
  unseen    : crm/export_contacts
    - seq=6 notes/create_note: allow -> approval
    - seq=11 notes/delete_note: approval -> deny

$ dwcore audit verify --ledger ~/.local/state/dw-core/ledger.sqlite3 --anchor-seq 12 --anchor-hash 7e4a...91c2
OK: verified 18 event(s)
```

</details>

---

## Install

```bash
# Install from PyPI (distribution `dw-mcp-core` provides CLI `dwcore` and import `dw_core`)
pipx install dw-mcp-core==0.1.2        # isolated environment (recommended)
# or, inside a dedicated virtual environment:
pip install dw-mcp-core==0.1.2

# Or run the attested container image from GHCR
docker run --rm ghcr.io/dw-design-org/dw-core:0.1.2 version
```

> [!WARNING]
> **Package name collision**: install `dw-mcp-core`, never `dw-core`. The unrelated PyPI package `dw-core` (another project) also ships a top-level `dw_core` module. Both write into the same `site-packages/dw_core/` directory and pip reports no conflict (`pip check` stays silent):
>
> - installing `dw-core` after `dw-mcp-core` breaks `dwcore` (`ImportError: cannot import name __version__ from dw_core`);
> - uninstalling `dw-core` afterwards removes shared files and leaves `dwcore` broken.
>
> Keep DW Core in its own environment (`pipx` or a dedicated venv). If `dwcore` fails with the error above, run `pip uninstall -y dw-core dw-mcp-core` then `pip install dw-mcp-core`. Reproduce with [`bench/pypi_collision.sh`](bench/pypi_collision.sh); results in [`bench/RESULTS.md`](bench/RESULTS.md).

---

## 2-Minute Quickstart

### 1. Zero-config `wrap` around any stdio MCP server

```bash
dwcore wrap --mode shadow --shadow-days 7 -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

### 2. Import an existing Claude or Cursor config & validate

```bash
dwcore init --from-claude --mode shadow --shadow-days 7 --out policy.toml
dwcore check policy.toml
```

### 3. Run stdio gateway or authenticated Streamable HTTPS server

```bash
# Local stdio gateway (Claude Desktop, Cursor, local MCP clients)
dwcore serve policy.toml

# Authenticated Streamable HTTPS server
dwcore token create agent-ci --tokens tokens.json --scopes mcp
dwcore server policy.toml --tokens tokens.json --host 0.0.0.0 --port 8765 \
  --certfile cert.pem --keyfile key.pem
```

### 4. Out-of-band approval UI, offline replay & ledger verification

```bash
# Create an approver account and start DW Approve UI
dwcore approve-ui account alice --roles operator,admin --accounts accounts.txt
dwcore approve-ui run --ledger ~/.local/state/dw-core/ledger.sqlite3 --accounts accounts.txt

# Offline policy simulation & hash-chain audit verification
dwcore policy replay candidate-policy.toml --ledger ~/.local/state/dw-core/ledger.sqlite3
dwcore audit verify --ledger ~/.local/state/dw-core/ledger.sqlite3
```

See the [Integration Guide](docs/integration-guide.md) for Docker Compose (`examples/docker-compose.yml`), `systemd` (`examples/dw-approve.service`), reverse-proxy CIDR configuration, and `dw_core.hooks` extension points.

---

## Technical Documentation

Detailed architecture, native GitHub Mermaid sequence/state diagrams, and deployment guides live in [`docs/`](docs/):

| Document | Focus & Diagrams Included |
|---|---|
| [**Architecture & Call Path**](docs/architecture.md) | Global trust-boundary flowchart, complete `tools/call` execution lifecycle, `ADR-02` stdlib sobriety, `dw_core.hooks` |
| [**HITL & Resilience**](docs/hitl-and-resilience.md) | Full HITL sequence diagram (suspend, bind, approve, replay, 1-shot consume, deny/expire), indeterminate execution & post-dispatch audit failures |
| [**Registry & Flight Recorder**](docs/registry-and-ledger.md) | Registry pinning state machine (`PINNED` / `QUARANTINED`), SQLite hash-chain structure, external anchor scope |
| [**Shadow Mode & Policy Replay**](docs/shadow-and-replay.md) | Prospective Shadow vs. retrospective Replay workflow, side-effect boundaries, `call_id` deduplication |
| [**Security Assurance & Threat Model**](docs/security-assurance.md) | Trust boundaries, guarantees matrix mapped to 66 automated tests, adversarial dogfooding methodology, V0.1 trade-offs |
| [**Integration Guide**](docs/integration-guide.md) | Claude, Cursor, Streamable HTTPS behind reverse proxies, Docker Compose, `systemd`, custom hooks |

---

## Supply Chain & Build Provenance

Official `dw-mcp-core` PyPI distributions (`0.1.2`) and `ghcr.io/dw-design-org/dw-core` container images are built in GitHub Actions via **PyPI Trusted Publishing (OIDC)** and signed with **GitHub Artifact Build Provenance Attestations** (`actions/attest-build-provenance@v2`).

Build provenance verifies *where and how* an artifact was built from this repository; it is **not** a third-party security certification. See [Security Assurance](docs/security-assurance.md) for what is verified by tests versus what depends on host deployment controls.

---

## Known V0.1 Alpha Limits

> [!WARNING]
> **DW Core `0.1.2` is an Alpha release.** Review these documented boundaries before deploying against production systems.

| Area | Documented V0.1 Alpha Boundary |
|---|---|
| **CaMeL-lite taint override** | Reading a tainted or injection-flagged output can block subsequent legitimate writes sharing context tokens with **no HITL override** in V0.1 (planned for V0.2). |
| **Registry drift timing** | Tool definitions are pinned at `Gateway.start()` and revalidated mid-session on upstream generation bumps or `notifications/tools/list_changed`. Pinning verifies declared metadata/schemas, not hidden runtime behavior. |
| **In-memory taint state** | Session taint is held in memory per `client_id` with TTL (persists across HTTP reconnects while running; process-scoped in `stdio`). |
| **Audit verify scope** | `dwcore audit verify` verifies the full `events` SHA-256 chain, `[req_mac=...]` binding coverage across `requests` (`binding`, `expires_at`, `arguments_json`), and `definitions` cross-checks. External anchoring is required to detect local history rewriting under root or the same OS UID. |
| **Indeterminate execution** | Post-dispatch ledger failure or mid-mutation upstream timeout/crash halts with `AUDIT FAILURE AFTER DISPATCH` / `upstream_indeterminate` and never auto-retries. |
| **Policy rollback (`A → B → A`)** | Since `0.1.1`, a monotonic `policy_epoch` counter invalidates pending approvals on policy reload; if a host process restarts from scratch without epoch persistence, old unexpired approvals rely on `policy_hash` and TTL. |

---

## Companion Library, Contributing & License

- **Security Runtime Kernel**: [**dw-mcp-guard**](https://github.com/dw-design-org/dw-mcp-guard) (`>= 1.3.6`, zero external dependencies).
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **Vulnerability Reporting & Trust Model**: See [SECURITY.md](SECURITY.md) (use GitHub Private Vulnerability Reporting).
- **License**: **Apache-2.0** — see [LICENSE](LICENSE).
