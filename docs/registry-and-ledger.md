# Registry & Pinning + Flight Recorder

DW Core defends against **tool-definition rug-pulls / schema poisoning** (`OWASP MCP03`) via `dw_core.registry.Registry` and records execution evidence in an append-only SQLite hash chain (`dw_core.ledger.Ledger`).

> **Back to overview**: [README](../README.md) · **Previous**: [HITL & Resilience](hitl-and-resilience.md) · **Next**: [Shadow Mode & Policy Replay](shadow-and-replay.md)

---

## Tool Registry & Pinning Lifecycle

At `Gateway.start()`, DW Core computes a canonical SHA-256 fingerprint over each upstream tool's declared contract: `("name", "title", "description", "inputSchema", "outputSchema")`.

```mermaid
stateDiagram-v2
    [*] --> Inspected: Gateway.start() fetches tools/list

    Inspected --> QUARANTINED: schema depth > 20 (fail-closed)
    Inspected --> QUARANTINED: description/schema matches injection heuristic
    Inspected --> PINNED: first run for server AND clean definition (TOFU)
    Inspected --> PINNED: known tool AND seen_hash == pinned_hash
    Inspected --> QUARANTINED: known server AND (new tool OR hash drifted)

    state QUARANTINED {
        [*] --> BlockedCalls: Calls fail closed (call_quarantined)
        BlockedCalls --> OperatorInspect: dwcore registry show <server> <tool>
    }

    QUARANTINED --> PINNED: dwcore registry approve <server> <tool> --hash <prefix> --by <op>
```

### Trust vs. Authorization Separation

- **Registry Pinning answers**: *"Is this tool definition structurally identical to what the administrator reviewed/pinned?"* (Trust in tool contract).
- **Policy Guard + HITL answers**: *"Is this specific client allowed to invoke this tool right now, or does it require human approval?"* (Authorization to act).
- Approving a quarantined tool in the Registry (`dwcore registry approve`) **never** bypasses Policy Guard or HITL rules. Conversely, a `QUARANTINED` tool cannot run even if policy would otherwise `allow` it.
- To prevent TOCTOU races between `dwcore registry show` and `dwcore registry approve`, operators pass `--hash <seen_hash_prefix>`; `Registry.approve()` rejects any mismatch inside `BEGIN IMMEDIATE`.

> [!WARNING]
> **Honest V0.1 Alpha Limit — Startup Scope & Metadata Only**:
> 1. Drift is verified at `Gateway.start()`. Persistent Streamable HTTP mode does **not** re-poll `tools/list` mid-session in V0.1.
> 2. Initial discovery on an unseen server uses **Trust-On-First-Use (TOFU)** if clean (`depth <= 20` and zero injection heuristics).
> 3. Pinning verifies **declared JSON metadata and schemas**, not hidden upstream runtime behavior under an unchanged schema.

---

## Flight Recorder (Hash-Chained SQLite Ledger)

`dw_core.ledger.Ledger` uses SQLite `WAL` mode with `PRAGMA synchronous=FULL` and `0600` file permissions, storing two tables: `events` (strictly append-only) and `requests` (HITL state machine).

```mermaid
flowchart LR
    G["GENESIS_HASH<br/>(64 zeroes)"] --> E1["seq=1<br/>gateway_started<br/>entry_hash = SHA256(prev | canonical_row)"]
    E1 --> E2["seq=2<br/>call_pending<br/>request_id = R-..."]
    E2 --> E3["seq=3<br/>request_approved<br/>decided_by = alice"]
    E3 --> E4["seq=4<br/>call_started / call_finished<br/>duration_ms, status"]

    Req[("requests table<br/>status, decided_by,<br/>binding, expires_at")] -. "BEGIN IMMEDIATE<br/>transactional cross-check" .- E2
    Req -. "status & decided_by verified" .- E3
    Anchor["External Anchor<br/>(--anchor-seq N --anchor-hash H)"] -. "dwcore audit verify" .-> E4
```

### Exact Integrity Verification Scope (`dwcore audit verify`)

What `Ledger.verify_chain()` **verifies**:
1. Contiguous `seq` numbering (`1..N`) with zero gaps.
2. Exact `prev_hash -> entry_hash` SHA-256 chain across every column of every `events` row.
3. Cross-table consistency between `events` and `requests` (detecting missing/deleted `requests` rows, `requests.status` mismatches, `requests.decided_by` tampering, and unlogged `requests` approvals/denials after the S1 epoch).
4. Optional `--anchor-seq` / `--anchor-hash` check against an externally stored head hash.

> [!IMPORTANT]
> **Honest Verification Boundary (No Claim of Absolute Immutability)**:
> - `requests.binding` and `requests.expires_at` are **enforced at runtime** during `consume()`, but they are **not** duplicated into the hash-chained `events` table. Even with external anchoring of `events`, `dwcore audit verify` does not detect direct local SQLite edits to `requests.binding` or `requests.expires_at`.
> - Without periodic external anchoring (or shipping `dwcore audit export` JSONL to WORM / remote syslog), an attacker holding `root` or write access as the same OS UID can rewrite local `events` rows and recompute hashes.
