# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (Alpha) | Security & bug fixes |

## Reporting a Vulnerability

Please **do not open public GitHub issues** for security vulnerabilities.

- Report vulnerabilities privately via GitHub Private Vulnerability Reporting on the repository **Security** tab (final security contact address will be published with the public release).
- Please include exact reproduction steps, policy/config snippet, affected version, and impact assessment.
- Initial acknowledgment target: within 72 hours.

## Trust Model & Honest Security Boundaries

DW Core provides deterministic gateway-level controls within the host OS account running `dwcore`:

1. **Audit Ledger Integrity**: The `events` table in SQLite is strictly append-only (`prev_hash -> entry_hash` SHA-256 chain) and verifies against an external anchor (`dwcore audit verify --anchor-seq ... --anchor-hash ...`). `verify_chain()` cross-checks `requests.status`, `requests.decided_by`, and missing/deleted `requests` rows against chained events. *Honest limits*: `requests.binding` and `requests.expires_at` are enforced at runtime on `consume()`, but are **not** recorded in `events` — even with external anchoring of `events`, `dwcore audit verify` does not detect direct local SQLite modifications to `requests.binding` or `requests.expires_at`. Additionally, without periodic external anchoring or OS/WORM log shipping, an attacker with root or write access as the same OS UID can rewrite local `events` history and recompute hashes.
2. **HITL Cryptographic Binding & Rollback (`A → B → A`)**: Approvals bind `(client, call_fingerprint, definition_hash, rule, policy_hash)` for single-use execution; self-approval is forbidden by default; payloads > 32 KiB require explicit UI confirmation. If a policy temporarily moves from `H_A` to `H_B` and strictly reverts to `H_A` within the approval TTL (default 10 minutes), an unexpired approval under `H_A` becomes valid again (no `policy_epoch` in V0.1).
3. **Post-Dispatch Ledger Failures & Indeterminate Execution**: If local audit logging fails after an approved call has already been sent upstream, or if the upstream crashes/times out mid-execution, DW Core halts with `AUDIT FAILURE AFTER DISPATCH` / `upstream_indeterminate` and never auto-retries.
4. **Registry Pinning & Startup Scope**: Tool definitions are pinned at `Gateway.start()` (TOFU on first discovery; no mid-session revalidation in persistent HTTP mode in V0.1). Pinning verifies declared metadata/schemas, not runtime behavior under an unchanged schema.
5. **CaMeL-lite Fail-Closed Taint**: Untrusted/injected reads taint the client session in memory (per `client_id` with TTL) and block tainted sinks strictly without HITL override in V0.1.
6. **Trusted Proxies (`--trusted-proxies`)**: Accepts exact IPs and CIDR ranges (for example `10.0.0.0/8`), explicitly rejecting `/0` catch-all networks (`0.0.0.0/0`, `::/0`), and fails closed when `X-Forwarded-For` hops are malformed. Assumes the configured reverse proxy overwrites client-supplied forwarding headers reliably.
7. **Upstream Isolation**: Stdio upstreams inherit only an explicit allowlist plus policy `env` references (`env:NAME` or `0600` `file:/path`), never arbitrary host credentials. Strong container/VM OS sandboxing for untrusted upstream binaries remains the deployer's responsibility.
