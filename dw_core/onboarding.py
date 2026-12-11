"""Developer onboarding, token management, policy replay, and deployment health checks."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
import tomllib
from pathlib import Path
from typing import Any

from dw_core.guard import GuardUnavailableError, guard_version, load_guard
from dw_core.ledger import Ledger
from dw_core.policy import MAX_SHADOW_DAYS, Policy, PolicyError, load_policy, parse_policy
from dw_core.registry import PINNED, QUARANTINED, Registry

_g = load_guard()
rotate_client_entry = _g.rotate_client_entry

_SAFE_SERVER = re.compile(r"[^a-z0-9_-]+")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


def _shadow_fields(mode: str, shadow_days: int) -> tuple[str, str | None]:
    if mode not in ("shadow", "enforce"):
        raise ValueError("mode must be 'shadow' or 'enforce'")
    if mode == "enforce":
        return "enforce", None
    if shadow_days < 1 or shadow_days > MAX_SHADOW_DAYS:
        raise ValueError(f"shadow_days must be between 1 and {MAX_SHADOW_DAYS}")
    until = (_dt.date.today() + _dt.timedelta(days=shadow_days)).isoformat()
    return "shadow", until


def build_wrap_policy(
    command: list[str] | tuple[str, ...],
    *,
    name: str = "wrapped",
    mode: str = "shadow",
    shadow_days: int = 7,
) -> Policy:
    """Build an in-memory Policy wrapping a single stdio MCP server command."""
    cmd = [str(c) for c in command if str(c)]
    if not cmd:
        raise ValueError("wrapped upstream command cannot be empty")
    eff_mode, until = _shadow_fields(mode, shadow_days)
    srv: dict[str, Any] = {
        "transport": "stdio",
        "command": cmd,
        "mode": eff_mode,
        "tools": {
            "default": {"class": "unknown", "decision": "approval", "untrusted_output": True},
        },
    }
    if until is not None:
        srv["shadow_until"] = until
    data = {
        "policy": {"mode": eff_mode, **({"shadow_until": until} if until else {})},
        "server": {name: srv},
    }
    return parse_policy(data, source="<wrap>")


def default_client_config_path(kind: str) -> Path:
    home = Path.home()
    if kind == "claude":
        for candidate in (
            home / ".claude.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        ):
            if candidate.exists():
                return candidate
        return home / ".claude.json"
    if kind == "cursor":
        return home / ".cursor" / "mcp.json"
    raise ValueError(f"unknown client config kind: {kind}")


def import_legacy_definitions(legacy_db_path: str | Path, target_ledger_path: str | Path) -> dict[str, Any]:
    """Migrate pinned/quarantined tool definitions from a v0.0.1 FR `journal.sqlite3` (read-only) to V0.1 `Ledger`."""
    src = Path(legacy_db_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"legacy SQLite database not found: {src}")
    uri = f"file:{src}?mode=ro"
    src_conn = sqlite3.connect(uri, uri=True)
    try:
        cols = {r[1] for r in src_conn.execute("PRAGMA table_info(definitions)").fetchall()}
        required = {"serveur", "outil", "statut", "motif", "empreinte_vue", "definition_vue", "vue"}
        if not required.issubset(cols):
            raise ValueError(f"{src}: unexpected `definitions` schema")
        rows = src_conn.execute(
            "SELECT serveur, outil, statut, motif, empreinte_epinglee, definition_epinglee, "
            "epinglee, par, empreinte_vue, definition_vue, vue FROM definitions ORDER BY serveur, outil"
        ).fetchall()
        pending_count = 0
        approved_unconsumed_count = 0
        if src_conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='demandes'").fetchone():
            now = time.time()
            pending_count = int(
                src_conn.execute(
                    "SELECT COUNT(*) FROM demandes WHERE statut IN ('en_attente', 'attente') AND expire > ?",
                    (now,),
                ).fetchone()[0]
            )
            approved_unconsumed_count = int(
                src_conn.execute(
                    "SELECT COUNT(*) FROM demandes WHERE statut = 'approuvee' AND expire > ?",
                    (now,),
                ).fetchone()[0]
            )
    finally:
        src_conn.close()

    ledger = Ledger(target_ledger_path)
    reg = Registry(ledger)
    pinned_n = 0
    quarantined_n = 0
    try:
        with ledger.lock:
            ledger.connection.execute("BEGIN IMMEDIATE")
            try:
                for (srv, tool, statut, motif, p_hash, p_def, p_at, by, s_hash, s_def, s_at) in rows:
                    status = PINNED if statut in ("epingle", "epinglee") else QUARANTINED
                    reason = "migrated pinned definition" if status == PINNED else (motif or "migrated quarantine")
                    if status == PINNED:
                        pinned_n += 1
                    else:
                        quarantined_n += 1
                    ledger.connection.execute(
                        "INSERT INTO definitions VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(server, tool) DO NOTHING",
                        (srv, tool, status, reason, p_hash, p_def, p_at, by, s_hash, s_def, s_at),
                    )
                ledger.connection.execute("COMMIT")
            except BaseException:
                ledger.connection.execute("ROLLBACK")
                raise
    finally:
        ledger.close()
    return {
        "imported": pinned_n + quarantined_n,
        "pinned": pinned_n,
        "quarantined": quarantined_n,
        "legacy_unexpired_pending_requests": pending_count,
        "legacy_unexpired_approved_unconsumed_requests": approved_unconsumed_count,
    }


def _toml_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def _normalize_server_name(raw: str, used: set[str]) -> str:
    cleaned = _SAFE_SERVER.sub("-", raw.lower()).strip("-_") or "server"
    if not cleaned[0].isalnum():
        cleaned = "s-" + cleaned
    base = cleaned[:58]
    name = base
    idx = 2
    while name in used:
        name = f"{base}-{idx}"
        idx += 1
    used.add(name)
    return name


def import_mcp_config(
    config_path: str | Path,
    *,
    mode: str = "shadow",
    shadow_days: int = 7,
) -> str:
    """Convert Claude/Cursor `mcpServers` JSON into a safe TOML policy (no literal secrets)."""
    p = Path(config_path).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"MCP client config not found: {p}")
    raw = json.loads(p.read_text(encoding="utf-8"))
    servers_obj = raw.get("mcpServers") if isinstance(raw, dict) else None
    if not isinstance(servers_obj, dict) or not servers_obj:
        raise ValueError(f"{p}: missing or empty `mcpServers` mapping")

    eff_mode, until = _shadow_fields(mode, shadow_days)
    lines: list[str] = [
        f"# Generated by `dwcore init` from {p.name}",
        "# Review server rules and ensure all referenced environment variables are set before running.",
        "",
        "[policy]",
        f"mode = {_toml_quote(eff_mode)}",
    ]
    if until is not None:
        lines.append(f"shadow_until = {_toml_quote(until)}")
    lines.extend([
        'input_validation = "log"',
        "enable_pii_redaction = false",
        "allow_self_approval = false",
        "",
    ])

    used: set[str] = set()
    imported = 0
    for raw_name, spec in sorted(servers_obj.items()):
        if not isinstance(spec, dict) or spec.get("disabled"):
            continue
        name = _normalize_server_name(str(raw_name), used)
        cmd = spec.get("command")
        url = spec.get("url")
        if isinstance(cmd, str) and cmd.strip():
            args = [str(a) for a in (spec.get("args") or [])]
            full_cmd = [cmd, *args]
            lines.append(f"[server.{name}]")
            lines.append('transport = "stdio"')
            lines.append("command = [" + ", ".join(_toml_quote(c) for c in full_cmd) + "]")
            env_obj = spec.get("env")
            if isinstance(env_obj, dict) and env_obj:
                refs: list[str] = []
                for k in sorted(env_obj):
                    ks = str(k)
                    if _ENV_NAME.fullmatch(ks):
                        refs.append(f'{ks} = {_toml_quote("env:" + ks)}')
                if refs:
                    lines.append("env = { " + ", ".join(refs) + " }")
            imported += 1
        elif isinstance(url, str) and url.strip():
            lines.append(f"[server.{name}]")
            lines.append('transport = "http"')
            lines.append(f"url = {_toml_quote(url.strip())}")
            imported += 1
        else:
            continue

        lines.extend([
            f"[server.{name}.tools]",
            'default = { class = "unknown", decision = "approval", untrusted_output = true }',
            "",
        ])

    if imported == 0:
        raise ValueError(f"{p}: no supported stdio/http MCP servers found in `mcpServers`")

    toml_text = "\n".join(lines)
    parse_policy(tomllib.loads(toml_text), source=str(p))
    return toml_text


def replay_policy(policy: Policy, ledger: Ledger) -> dict[str, Any]:
    """Offline replay of ledger calls against a candidate policy (without touching upstreams)."""
    rows = ledger.iter_started_calls()
    shadow_call_ids = {
        str(r["call_id"])
        for r in rows
        if r.get("event_type") == "call_shadow" and r.get("call_id")
    }
    filtered = [
        r for r in rows
        if not (
            r.get("event_type") == "call_started"
            and r.get("call_id")
            and str(r["call_id"]) in shadow_call_ids
        )
    ]
    counts = {"allow": 0, "approval": 0, "deny": 0}
    deltas: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for row in filtered:
        srv_name, tool_name = str(row["server"]), str(row["tool"])
        seen_pairs.add((srv_name, tool_name))
        verdict = policy.decide(srv_name, tool_name)
        new_dec = verdict.decision.value
        counts[new_dec] = counts.get(new_dec, 0) + 1
        old_dec = row["decision"]
        if old_dec != new_dec:
            deltas.append({
                "seq": row["seq"],
                "server": srv_name,
                "tool": tool_name,
                "old_decision": old_dec,
                "old_status": row["status"],
                "new_decision": new_dec,
                "reason": verdict.reason,
            })
    explicit_pairs = sorted(
        (srv.name, rule.pattern)
        for srv in policy.servers.values()
        for rule in srv.rules
        if not rule.is_glob
    )
    unseen_rules = [f"{s}/{t}" for s, t in explicit_pairs if (s, t) not in seen_pairs]
    return {
        "total_calls": len(filtered),
        "distinct_tools_replayed": len(seen_pairs),
        "explicit_policy_rules": len(explicit_pairs),
        "unseen_policy_rules": unseen_rules,
        "new_decisions": counts,
        "delta_count": len(deltas),
        "deltas": deltas,
    }


def _read_token_store(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    if path.stat().st_mode & 0o077:
        raise PermissionError(f"{path} is too permissive (chmod 600 required)")
    raw = json.loads(path.read_text(encoding="utf-8"))
    clients = raw.get("clients") if isinstance(raw, dict) else None
    if not isinstance(clients, list):
        raise ValueError(f"{path}: invalid token store (expected 'clients' list)")
    return [dict(c) for c in clients if isinstance(c, dict)]


def _write_token_store(path: Path, clients: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"clients": clients}, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)


def create_token(
    tokens_path: str | Path,
    client_id: str,
    *,
    scopes: list[str] | None = None,
    grace_s: int = 0,
    response_mode: str = "text-only",
) -> str:
    """Create or rotate a client Bearer token and return the plaintext secret once."""
    if response_mode not in ("text-only", "dual"):
        raise ValueError("response_mode must be 'text-only' or 'dual'")
    cid = client_id.strip()
    if not cid or len(cid) > 64:
        raise ValueError("client_id must be 1..64 non-whitespace chars")
    p = Path(tokens_path).expanduser()
    clients = _read_token_store(p)
    secret = "dwc_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    scope_list = scopes or ["mcp"]

    updated = False
    for idx, entry in enumerate(clients):
        if entry.get("client_id") == cid:
            new_entry = rotate_client_entry(entry, digest, grace_s=grace_s)
            new_entry["scopes"] = scope_list
            new_entry["response_mode"] = response_mode
            clients[idx] = new_entry
            updated = True
            break
    if not updated:
        clients.append({
            "client_id": cid,
            "sha256": digest,
            "scopes": scope_list,
            "response_mode": response_mode,
            "rate_limit_rpm": 120,
        })
    _write_token_store(p, clients)
    return secret


def list_tokens(tokens_path: str | Path) -> list[dict[str, Any]]:
    p = Path(tokens_path).expanduser()
    clients = _read_token_store(p)
    return [
        {
            "client_id": str(c.get("client_id", "?")),
            "scopes": list(c.get("scopes") or []),
            "sha256_prefix": str(c.get("sha256", ""))[:12],
        }
        for c in clients
    ]


def revoke_token(tokens_path: str | Path, client_id: str) -> bool:
    p = Path(tokens_path).expanduser()
    clients = _read_token_store(p)
    kept = [c for c in clients if c.get("client_id") != client_id]
    if len(kept) == len(clients):
        return False
    _write_token_store(p, kept)
    return True


def check_deployment(
    policy_path: str | Path,
    *,
    ledger_path: str | Path | None = None,
    tokens_path: str | Path | None = None,
    accounts_path: str | Path | None = None,
    mode: str | None = None,
    behind_https: bool = False,
    trusted_proxies: str = "",
) -> tuple[list[str], list[str]]:
    """Run offline pre-flight security & integrity checks (P-1/P-2/P-5 + ledger chain)."""
    issues: list[str] = []
    notes: list[str] = []

    if os.geteuid() == 0:
        issues.append("P-2: gateway/check should not run as root (use a dedicated non-privileged user)")

    if mode == "wrap":
        notes.append(
            "P-2 notice: `dwcore wrap` runs under the same UID as the local agent (developer guardrail only; "
            "use `dwcore server` with separate UID for Zero-Trust isolation)"
        )

    if trusted_proxies.strip() and not behind_https:
        issues.append("P-5: --trusted-proxies specified without --behind-https")
    elif behind_https and not trusted_proxies.strip():
        issues.append("P-5: --behind-https requires explicit --trusted-proxies CIDR(s)")
    elif behind_https and trusted_proxies.strip():
        notes.append(f"P-5 reverse-proxy TLS header trust configured ({trusted_proxies.strip()})")

    try:
        gv = guard_version()
        if not gv:
            issues.append("dw-mcp-guard is missing or outdated (>= 1.3.6 required)")
        else:
            notes.append(f"dw-mcp-guard {gv} loaded")
    except GuardUnavailableError as exc:
        issues.append(str(exc))

    pol = None
    try:
        pol = load_policy(policy_path)
        notes.append(f"policy valid ({len(pol.servers)} server(s), hash={pol.policy_hash[:12]})")
        for w in pol.overlaps():
            notes.append(f"overlap notice: {w}")
        for srv in pol.servers.values():
            if srv.shadow_expired():
                notes.append(f"[{srv.name}] shadow window expired ({srv.shadow_until}) -> enforce")
            # P-1: verify file:-referenced credentials/env secrets are 0600
            refs: list[tuple[str, str]] = []
            if srv.credentials and srv.credentials.startswith("file:"):
                refs.append((f"{srv.name}.credentials", srv.credentials[5:]))
            for env_name, env_val in srv.env:
                if isinstance(env_val, str) and env_val.startswith("file:"):
                    refs.append((f"{srv.name}.env.{env_name}", env_val[5:]))
            for label, ref_path in refs:
                rp = Path(ref_path).expanduser()
                if not rp.exists():
                    issues.append(f"P-1: {label} secret file not found: {rp}")
                elif rp.stat().st_mode & 0o077:
                    issues.append(f"P-1: {label} file {rp} has overly open permissions (chmod 600 required)")
                else:
                    notes.append(f"P-1 secret file permissions 0600 OK ({rp})")
    except PolicyError as exc:
        issues.append(str(exc))

    for label, target in (("tokens", tokens_path), ("accounts", accounts_path)):
        if target:
            tp = Path(target).expanduser()
            if not tp.exists():
                issues.append(f"{label} file not found: {tp}")
            elif tp.stat().st_mode & 0o077:
                issues.append(f"{label} file {tp} has overly open permissions (chmod 600 required)")
            else:
                notes.append(f"{label} file permissions 0600 OK ({tp})")

    if ledger_path:
        lp = Path(ledger_path).expanduser()
        if lp.exists():
            if lp.stat().st_mode & 0o077:
                issues.append(f"ledger {lp} has overly open permissions (chmod 600 required)")
            ledger = Ledger(lp)
            try:
                ok, msg = ledger.verify_chain()
                if ok:
                    notes.append(f"ledger hash-chain OK ({msg})")
                else:
                    issues.append(f"ledger integrity error: {msg}")
            finally:
                ledger.close()
        else:
            notes.append(f"ledger does not exist yet ({lp}): will be created on startup")

    return issues, notes
