# Shadow Mode & Policy Replay

Rolling out governance policies safely requires both **prospective observation** before tightening enforcement (**Shadow Mode**) and **retrospective simulation** before modifying live rules (**Policy Replay**).

> **Back to overview**: [README](../README.md) · **Previous**: [Registry & Ledger](registry-and-ledger.md) · **Next**: [Security Assurance](security-assurance.md)

---

## Prospective vs. Retrospective Workflow

```mermaid
flowchart TB
    subgraph Shadow["1. Shadow Mode (Prospective — Live Traffic)"]
        Cfg["mode = 'shadow'<br/>shadow_until = YYYY-MM-DD (max 30d)"] --> Live["Live tools/call"]
        Live --> Guardrail{"ToolClass.DESTRUCTIVE<br/>or Registry Quarantine<br/>or CaMeL-lite Sink?"}
        Guardrail -- "Yes" --> HardBlock["STILL ENFORCED / BLOCKED<br/>(Safety invariants stay active)"]
        Guardrail -- "No (read / write / egress / unknown)" --> LogShadow["Log call_shadow<br/>(shadow_would_approve / shadow_would_deny)<br/>+ Dispatch upstream"]
        Cfg -. "Date > shadow_until" .-> AutoEnf["Auto-fallback to enforce<br/>(no silent infinite shadow)"]
    end

    LogShadow --> LedgerDB[("SQLite Flight Recorder<br/>call_id deduplicated")]

    subgraph Replay["2. Policy Replay (Retrospective — Offline)"]
        LedgerDB --> ReplayCmd["dwcore policy replay candidate.toml"]
        ReplayCmd --> Dedup["Deduplicate call_shadow + call_started by call_id"]
        Dedup --> Sim["Re-evaluate policy.decide(server, tool)"]
        Sim --> Report["Delta Report + Coverage:<br/>• decision deltas (no business args)<br/>• unseen explicit policy rules"]
    end
```

---

## Shadow Mode Safety Boundaries

Shadow mode is designed for safe onboarding (`dwcore wrap --mode shadow --shadow-days 7` or `dwcore init --mode shadow --shadow-days 7`), **not** as an unguarded bypass:

| Protection | Behavior in Shadow Mode |
|---|---|
| `ToolClass.DESTRUCTIVE` | **Always enforced** — never bypassed by shadow mode |
| `Registry` quarantine (`QUARANTINED` tools) | **Always enforced** — quarantined tools never execute |
| `OutputGuard` (secrets, PEM, PII, injections) | **Always active** on upstream responses |
| `CaMeL-lite` taint tracking & sink blocking | **Always active** |
| `BeforeCallHook` / `AfterCallHook` | **Always active** |
| `approval` rules (non-destructive) | Logged as `call_shadow` (`status="shadow_would_approve"`), **executes upstream** |
| `deny` rules (non-destructive) | Only logged/executed if `shadow_include_deny = true`; otherwise **still denied** |
| Expiry (`shadow_until`) | Mandatory ISO date at most `30` days ahead; expires automatically to `enforce` |

> [!WARNING]
> **Shadow Mode Side Effects**: Because non-destructive `approval` calls actually execute against upstream MCP servers during Shadow Mode, only enable Shadow Mode on servers whose `write` / `egress` actions are acceptable during the observation window.

---

## Policy Replay (`dwcore policy replay`)

`dw_core.onboarding.replay_policy()` evaluates a candidate TOML policy offline against `iter_started_calls()` in the ledger without touching any upstream server:

- **Exact `call_id` deduplication**: In Shadow Mode, DW Core writes both a `call_shadow` row and a `call_started` row sharing the same `call_id`. `replay_policy()` deduplicates them so each call is counted **once**.
- **Explicit coverage reporting**: Reports `distinct_tools_replayed` and `unseen_policy_rules` (`X/Y explicit rule(s) unseen in ledger`) so operators never mistake zero deltas on unused rules for complete validation.
- **Zero business-argument leakage**: Replay evaluates `(server, tool)` decisions without reading or printing tool arguments (and `--json` emits clean structured diffs for CI checks).
- **Honest scope**: Replay simulates `Policy.decide(server, tool)` rules — it does not re-simulate runtime `CaMeL-lite` taint state or `BeforeCallHook` dynamic decisions.
