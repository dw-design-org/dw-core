# Architecture & Complete Call Path

**DW Core** (`dw-mcp-core` `0.1.0a2`) is a sovereign, self-hosted governance gateway sitting between MCP-compatible AI clients and upstream MCP servers. It is **not** an LLM, **not** an agent orchestrator, and **not** a passive pass-through proxy.

> **Back to overview**: [README](../README.md) · **Next**: [HITL & Resilience](hitl-and-resilience.md)

---

## Global Architecture & Trust Boundaries

Every upstream tool is exposed to clients under a reversible, client-safe alias (`<server>__<tool>`, or `<server>__<safe>_<sha8>` when sanitized/truncated). AI agents never receive upstream credentials or direct stdio handles.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Caller Zone"]
        Agent["AI Agent / MCP Client<br/>(Claude, Cursor, Codex, Custom)"]
    end

    subgraph Boundary["DW Core Trust Boundary (dw_core + dw-mcp-guard)"]
        Transport["Transport & Identity<br/>(stdio | Streamable HTTPS + Bearer SHA-256)"]
        Gate["Pre-Call Gate<br/>(PolicyReloader · Registry Pinning · Schema · BeforeCallHook)"]
        HITL["HITL Gate<br/>(5-tuple Crypto Binding · Single-Use consume)"]
        ApproveUI["DW Approve UI<br/>(Out-of-band · scrypt · zero-JS CSP)"]
        Post["Post-Call Sanitization<br/>(OutputGuard · CaMeL-lite Taint · AfterCallHook)"]
        Ledger[("Flight Recorder<br/>SQLite WAL · SHA-256 events + requests")]
    end

    subgraph Upstream["Isolated Upstream MCP Servers"]
        StdioMCP["Local stdio MCP<br/>(Explicit env allowlist + env:/file: refs)"]
        HttpMCP["Remote HTTPS MCP<br/>(Custom CA pinning · TLS SNI)"]
    end

    Agent -- "tools/call (server__tool)" --> Transport
    Transport --> Gate
    Gate -- "ALLOW" --> Post
    Gate -- "APPROVAL (suspend R-...)" --> HITL
    HITL -. "review & decide" .-> ApproveUI
    ApproveUI -. "approved" .-> Ledger
    HITL -- "exact replay & consume()" --> Post
    Gate -- "DENY / QUARANTINED" --> Ledger
    Post -- "forward call" --> StdioMCP
    Post -- "forward call" --> HttpMCP
    Gate --> Ledger
    Post --> Ledger
```

### Responsibility Boundaries

| Component | Owns | Explicitly Does Not Own |
|---|---|---|
| **AI Agent / Host** | Planning, reasoning, prompting, retrying after human approval | Policy enforcement, upstream secrets, audit integrity |
| **DW Core Gateway** | Policy evaluation, HITL binding, registry pinning, output filtering, taint tracking, ledger recording | Host OS sandboxing of untrusted upstream binaries (deployer responsibility) |
| **Upstream MCP Server** | Executing domain operations (`notes`, `crm`, filesystem, internal APIs) | Deciding which agent client is authorized or whether human approval occurred |

---

## Complete MCP `tools/call` Lifecycle

The flowchart below mirrors the exact execution order implemented in `dw_core.proxy.Gateway._handle()` and `dw_core.proxy.Gateway._execute()`:

```mermaid
flowchart TD
    Call["Incoming tools/call<br/>(server__tool, args, client_id)"] --> Reload["1. PolicyReloader.current()<br/>Re-read TOML on every call"]
    Reload -- "Parse/reload error" --> FailPolicy["DENY (fail-closed)<br/>status=policy_error -> Ledger"]
    Reload -- "Valid policy" --> Decide["2. policy.decide(server, tool)<br/>Most restrictive match wins"]

    Decide --> RegCheck{"3. Registry State<br/>state.usable == PINNED?"}
    RegCheck -- "QUARANTINED" --> DenyQuar["DENY (call_quarantined)<br/>Zero upstream call -> Ledger"]
    RegCheck -- "PINNED" --> SchemaCheck{"4. input_validation == strict<br/>schema violations?"}

    SchemaCheck -- "Violations" --> DenySchema["DENY (invalid_input)<br/>status=invalid_input -> Ledger"]
    SchemaCheck -- "OK / log / off" --> HooksBefore["5. BeforeCallHook(s)<br/>Fail-closed on exception or allow=false"]

    HooksBefore -- "Hook denies/errors" --> DenyHook["DENY (hook_denied) -> Ledger"]
    HooksBefore -- "Passes" --> Verdict{"6. Policy Verdict +<br/>Shadow Mode Check"}

    Verdict -- "DENY<br/>(or shadow disabled / DESTRUCTIVE)" --> DenyPol["DENY (call_denied)<br/>Nothing executed -> Ledger"]
    Verdict -- "APPROVAL<br/>(enforced or DESTRUCTIVE)" --> HitlCheck["7. _validate_or_request()<br/>Check 5-tuple binding in Ledger"]
    Verdict -- "ALLOW or non-DESTRUCTIVE Shadow" --> LogStart["8. Ledger.append_event('call_started')<br/>(+ call_shadow if shadow)"]

    HitlCheck -- "Pending / Denied / New" --> ReturnRef["Return R-... ref or DENY<br/>Nothing executed"]
    HitlCheck -- "Approved & consume() 1x" --> LogStart

    LogStart --> ExecUp["9. upstream.call_tool(tool, args)"]
    ExecUp -- "UpstreamError" --> Indet{"tool_class == read?"}
    Indet -- "No (mutation)" --> MarkIndet["status=upstream_indeterminate<br/>Never auto-retry"]
    Indet -- "Yes (read)" --> MarkErr["status=upstream_error"]

    ExecUp -- "Result received" --> LogFin["10. Ledger.append_event('call_finished')"]
    LogFin -- "SQLite OperationalError" --> PostFail["Return AUDIT FAILURE AFTER DISPATCH<br/>Halt cleanly"]
    LogFin -- "Recorded" --> OutGuard["11. Unwrap upstream_guarded envelope (if set)<br/>Strip spoofed banners + OutputGuard + CaMeL-lite taint"]
    OutGuard --> AfterHooks["12. AfterCallHook(s) -> Return ToolOutcome"]
```

> [!NOTE]
> Inside `GuardedMcpApp`, `CircuitBreaker` tracks failures per `(client_id, tool, target_key)` — and `policy_refusal=True` outcomes (policy denials, quarantines, HITL pending prompts) **never** trip the circuit breaker.

---

## Core Architectural Decisions

- **Technical Sobriety (`ADR-02 / ADR-30`)**: `dw-core` runtime imports **only** the Python `>= 3.11` standard library and `dw-mcp-guard >= 1.3.4` (verified by `tests/test_adr02_stdlib.py`). No `pydantic`, `fastapi`, `sqlalchemy`, or `cryptography` dependencies exist in the core runtime path.
- **Extension Hooks (`dw_core.hooks`)**: Optional enterprise integrations (custom `BeforeCallHook`, `AfterCallHook`, or `EventSink`) load strictly via standard-library `importlib.metadata.entry_points(group="dw_core.hooks")` (`dw_core/plugins.py`).
- **Dual-Era MCP Protocol Support**: Inherited from `dw-mcp-guard`, supporting stateful `initialize` revisions (`2024-11-05` to `2025-06-18`) as well as stateless `2026-07-28` (`_meta`, SSE progress, stream cancellation), plus `text-only` and `dual` (`content` + `structuredContent` `oneOf` envelope) response modes.
- **No Literal Upstream Secrets**: `dw_core.policy` rejects literal secrets in TOML (`credentials` / `env`). Upstreams receive only explicit `env:VAR` or `chmod 0600` `file:/path` references, while stdio subprocesses inherit only a restricted environment allowlist.

---

## Trade-Offs

| Decision | Benefit | Trade-Off in V0.1 Alpha |
|---|---|---|
| **Stdlib-only SQLite + HTTP** | Tiny attack surface, zero supply-chain bloat, runs under `python3 -I` | Single-node SQLite WAL ledger; multi-host HA requires external replication/anchoring |
| **Per-call TOML reload** | Policy edits take effect immediately without restart and fail closed on syntax error | Small per-call stat/hash check; invalid edits block all calls until corrected |
| **Explicit `server__tool` aliasing** | Deterministic collision-free routing across multiple upstreams | Tool names longer than 64 chars or containing unusual characters receive a deterministic `_<sha8>` suffix |
