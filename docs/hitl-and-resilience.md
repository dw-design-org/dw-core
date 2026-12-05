# Human-in-the-Loop (HITL) & Execution Resilience

DW Core separates **proposing** a sensitive action from **authorizing** it. When a policy verdict is `approval`, the agent never receives an in-context "confirm?" prompt that an injected payload could forge — execution halts and requires an out-of-band human decision bound cryptographically to the exact call.

> **Back to overview**: [README](../README.md) · **Previous**: [Architecture](architecture.md) · **Next**: [Registry & Ledger](registry-and-ledger.md)

---

## Single-Use Cryptographic HITL Sequence

Every pending request binds a canonical SHA-256 hash over **5 elements** (`dw_core.ledger.binding()`):
`(client, call_fingerprint, definition_hash, rule, policy_hash)`.

```mermaid
sequenceDiagram
    autonumber
    actor Agent as AI Agent (MCP Client)
    participant GW as DW Core Gateway
    participant Ledger as SQLite Ledger (events + requests)
    participant UI as DW Approve UI / CLI
    actor Human as Operator (alice)
    participant Up as Upstream MCP Server

    Agent->>GW: tools/call crm__export_contacts(args)
    GW->>GW: Compute 5-tuple binding hash B
    GW->>Ledger: bound_request(B) returns None
    GW->>Ledger: create_request(id="R-...", masked_args, provenance, B)
    GW->>Ledger: append_event("call_pending", request_id="R-...")
    GW-->>Agent: HUMAN APPROVAL REQUIRED: request R-... (NOT executed)

    Note over UI,Human: Out-of-band review (scrypt auth, zero-JS CSP)
    Human->>UI: Inspect masked args, effect & CaMeL-lite provenance
    alt Approved (role matches, caller != decider, over 32 KiB confirmed)
        Human->>UI: Approve R-...
        UI->>Ledger: BEGIN IMMEDIATE, update requests=approved, append request_approved
        Agent->>GW: Replay exact tools/call crm__export_contacts(args)
        GW->>Ledger: bound_request(B) is APPROVED, consume(R-..., B) [1-shot]
        Ledger-->>GW: Consumed (status sets to executed)
        GW->>Ledger: append_event("call_started")
        GW->>Up: call_tool("export_contacts", args)
        Up-->>GW: Result
        GW->>Ledger: append_event("call_finished", status="ok")
        GW-->>Agent: Sanitized ToolOutcome
    else Denied by operator
        Human->>UI: Deny R-...
        UI->>Ledger: BEGIN IMMEDIATE, update requests=denied, append request_denied
        Agent->>GW: Replay call
        GW-->>Agent: DENIED (nothing executed)
    else Request or approval expired (60m pending / 10m approved TTL)
        Agent->>GW: Replay call after expires_at
        GW->>Ledger: Create new request R-new (notes expired previous approval)
        GW-->>Agent: HUMAN APPROVAL REQUIRED: R-new
    end
```

### WYSIWYS & Safety Invariants

- **Self-approval disabled by default**: `Ledger.decide()` rejects `by == client` unless `--allow-self-approval` (or `allow_self_approval = true`) is explicitly enabled.
- **Role enforcement**: If a rule specifies `approval = "security"`, only an account carrying `security` or `*` can decide it.
- **Payload truncation guard (`> 32 KiB`)**: Requests whose masked JSON exceeds `32,768` bytes set `arguments_truncated = 1`. `DW Approve` displays a red WYSIWYS danger banner and rejects approval unless the operator explicitly checks the acknowledgment box.
- **Zero business-argument leakage in notifications**: Webhook notifications (`dw_core.notify.WebhookNotifier`) send only metadata (`event`, `request_id`, `server`, `tool`, `tool_class`, `client`, `url`, `summary_only`) — never raw call arguments.

> [!WARNING]
> **Known V0.1 Alpha Limit — Policy Rollback (`A → B → A`)**: Because V0.1 does not carry a monotonic `policy_epoch` counter, if a policy temporarily changes from hash `H_A` to `H_B` and then reverts strictly to `H_A` within the 10-minute execution TTL (`EXECUTION_TTL_S = 600`), an unexpired unconsumed approval created under `H_A` becomes valid again. Planned for V0.2.

---

## Resilience & Indeterminate Execution

Distributed calls can fail *after* leaving the gateway. DW Core refuses to hide ambiguity behind blind retries:

```mermaid
flowchart TD
    Started["call_started logged in SQLite"] --> Dispatch["upstream.call_tool(tool, args)"]

    Dispatch -- "UpstreamError (crash / timeout)" --> ClassCheck{"tool_class == read?"}
    ClassCheck -- "Yes (read)" --> ReadErr["Log call_finished(status='upstream_error')<br/>Return: Upstream server unavailable"]
    ClassCheck -- "No (write / destructive / egress / unknown)" --> Indet["Log call_finished(status='upstream_indeterminate')<br/>NEVER auto-retry<br/>Return: INDETERMINATE EXECUTION — verify target state"]

    Dispatch -- "Response received" --> LedgerFin["Ledger.append_event('call_finished')"]
    LedgerFin -- "sqlite3.OperationalError" --> AuditFail["Log stderr alert<br/>Return: AUDIT FAILURE AFTER DISPATCH<br/>Halt cleanly — verify target state & ledger"]
    LedgerFin -- "Committed" --> ReturnOK["Run OutputGuard & AfterCallHooks<br/>Return sanitized ToolOutcome"]
```

- **Fail-closed pre-dispatch**: If SQLite is read-only or unavailable *before* dispatch (`call_started` fails), DW Core aborts immediately and **never** calls the upstream server (`test_q5_readonly_ledger_fails_closed_without_calling_upstream`).
- **Bounded stdio crash recovery**: If a `stdio` upstream subprocess exits unexpectedly, `dw_core.upstream` restarts it within bounded limits while preserving deterministic `UpstreamError` reporting on mid-call failure.
