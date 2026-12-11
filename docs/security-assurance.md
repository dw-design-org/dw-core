# Security Assurance & Threat Model

This document details DW Core's trust boundaries, verified guarantees mapped directly to automated tests, engineering validation methodology, and the exact boundaries of V0.1 Alpha (`dw-mcp-core` `0.1.2`).

> **Back to overview**: [README](../README.md) · **Policy**: [SECURITY.md](../SECURITY.md)

---

## Threat Model & Trust Boundaries

DW Core operates as a deterministic mediation boundary inside the host OS account running `dwcore`.

| In Scope (Mitigated by DW Core) | Out of Scope (Deployer Responsibility) |
|---|---|
| Untrusted AI agent proposing unauthorized, destructive, or out-of-policy tool calls | Host compromise (`root` or same OS UID attacker altering local SQLite or binaries without external anchoring) |
| Prompt injection embedded in external tool outputs (`OutputGuard` + `CaMeL-lite`) | OS-level sandboxing (containers, seccomp, cgroups, network namespaces) around untrusted stdio upstream binaries |
| Silent upstream tool-definition drift / schema poisoning at startup (`Registry` pinning) | Hidden behavioral changes inside an upstream binary whose declared JSON schema remains unchanged |
| Self-approval or argument tampering between human approval and execution (5-tuple binding + 1-shot consume) | Compromised operator credentials or TLS CA infrastructure |
| Credential exposure via environment inheritance or literal secrets in TOML configs | Security vulnerabilities inside third-party upstream MCP servers themselves |
| Slowloris, malformed `X-Forwarded-For`, `/0` trusted-proxy catch-alls, brute-force on `DW Approve` | DDoS volumetric mitigation upstream of the reverse proxy |

---

## Verified Guarantees Matrix

Every claim below maps to deterministic automated tests shipped in this repository (`66` unit & integration tests in `dw-core`, backed by `96` tests in `dw-mcp-guard`):

| Security Property | Enforcing Module | Automated Verification (`tests/`) |
|---|---|---|
| Stdlib + `dw-mcp-guard` only (`ADR-02`) | `dw_core.*` | `test_adr02_stdlib.py::test_isolated_stdlib_plus_guard_only` |
| `destructive` / `egress` / `unknown` never `allow`; unknown defaults to `approval` + untrusted | `dw_core.policy` | `test_policy.py::test_destructive_egress_unknown_cannot_allow`, `test_unknown_tool_defaults_to_approval_and_untrusted` |
| Most restrictive matching rule always wins; corrupted reload fails closed | `dw_core.policy`, `PolicyReloader` | `test_policy.py::test_exact_vs_glob_most_restrictive_always_wins`, `test_policy_reloader_fails_closed_on_corrupted_edit`, `test_proxy.py::test_policy_reload_corruption_fails_closed_mid_session` |
| Literal upstream credentials rejected (`env:` / `file:` required) | `dw_core.policy`, `dw_core.onboarding` | `test_policy.py::test_literal_credential_rejected`, `test_onboarding_and_server.py::test_init_converts_mcp_json_without_literal_secrets` |
| 5-tuple HITL binding (`policy_epoch`), single-use `consume()`, self-approval blocked, >32 KiB WYSIWYS check | `dw_core.ledger`, `dw_core.approve_ui`, `dw_core.proxy` | `test_ledger_and_registry.py::test_self_approval_forbidden_and_consume_is_single_use`, `test_v011_p0_adversarial.py`, `test_proxy.py::test_allow_deny_hitl_lifecycle_and_single_use` |
| Append-only SHA-256 `events` chain, `[req_mac=...]` integrity, external anchor verify & `requests`/`definitions` cross-check | `dw_core.ledger` | `test_ledger_and_registry.py::test_hash_chain_detects_tampering_and_anchor_mismatch`, `test_v011_p0_adversarial.py` |
| Read-only ledger fails closed before calling upstream | `dw_core.proxy`, `dw_core.ledger` | `test_onboarding_and_server.py::test_q5_readonly_ledger_fails_closed_without_calling_upstream` |
| Non-`read` upstream crash marks `upstream_indeterminate`, zero auto-retry | `dw_core.proxy` | `test_proxy.py::test_non_read_upstream_crash_marks_indeterminate_outcome` |
| Post-dispatch ledger failure emits `AUDIT FAILURE AFTER DISPATCH` | `dw_core.proxy` | `test_proxy.py::test_s3_observability_expired_note_and_post_dispatch_ledger_failure` |
| Anti-rug-pull pinning, mid-session generation/listChanged revalidation, `--hash` >=12 hex + chained `registry_approved` | `dw_core.registry`, `dw_core.proxy` | `test_ledger_and_registry.py::test_registry_rugpull_deep_schema_and_hash_toctou`, `test_v011_p0_adversarial.py` |
| `CaMeL-lite` chunked scan defeats long-argument padding; banner spoofing blocked | `dw_core.proxy`, `dw_mcp_guard` | `test_proxy.py::test_camel_lite_padding_bypass_prevented_by_chunking`, `test_banner_spoof_blocked_unless_upstream_guarded_true` |
| Shadow mode bounds (`<= 30d`), auto-expiry, `DESTRUCTIVE` always enforced | `dw_core.policy`, `dw_core.proxy` | `test_policy.py::test_shadow_requires_valid_bounded_date_and_auto_expires`, `test_proxy.py::test_shadow_mode_executes_without_blocking_until_expiry` |
| `--trusted-proxies` CIDR validation & per-real-IP rate limiting | `dw_core.approve_ui`, `dw_mcp_guard` | `test_approve_ui.py::test_trusted_proxies_rate_limit_by_real_client_ip` |
| Webhook HTTPS enforcement, HMAC-SHA256 signing & zero business args leaked | `dw_core.notify` | `test_notify.py` |

> [!NOTE]
> **Not a Certification**: Automated tests and build provenance attestations demonstrate deterministic behavior on the tested scenarios and CI build environment (Python `3.11`, `3.12`, `3.13`, `3.14`). They do **not** constitute a formal third-party security audit or certification.

---

## Adversarial Validation & Dogfooding Approach

Before publishing `0.1.1`, DW Core underwent **eleven iterative dogfooding campaigns** plus the **V0.1.1 Trust First adversarial hardening pass** exercising `stdio` and Streamable HTTPS MCP setups, reverse-proxy forwarding, HITL approval workflows, `req_mac`/`policy_epoch` tampering drills, mid-session upstream drift, and policy replay audits.

Key adversarial checks incorporated directly into the regression suite include:
- **Padding & confusable bypass attempts** against `CaMeL-lite` taint tracking and `OutputGuard` (`> 1 KB` overlapping chunk scan + NFKC confusable folding).
- **Spoofed security filter banners** returned by malicious upstreams (`strip_outer_banner` disallowed unless `upstream_guarded = true` is explicitly trusted in policy).
- **Mid-session policy corruption** and **post-dispatch SQLite read-only faults** to verify fail-closed error paths without silent retries or partial state corruption.
- **Ledger row tampering drills** covering deleted `requests`, forged `requests.status`, and mismatched `decided_by` columns.

---

## Reproducible Local Verification

```bash
# Run the complete DW Core unit & integration suite
python3 -W error::SyntaxWarning -m unittest discover -s tests -v

# Verify ADR-02 stdlib + dw-mcp-guard isolation
python3 -m unittest tests.test_adr02_stdlib -v

# Pre-flight check on example policy
dwcore policy check examples/policy-example.toml
```
