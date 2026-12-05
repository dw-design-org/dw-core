"""Declarative TOML policy for DW Core (ADR-22, ADR-23, ADR-30, ADR-31).

Invariants enforced by code:
- `destructive`, `egress`, and `unknown` tools can NEVER be `allow`;
- unknown tools default to `unknown` -> `approval` AND `untrusted_output = true`;
- when multiple rules (exact or glob) match a tool, the most restrictive decision ALWAYS wins;
- upstream credentials must be references (`env:NAME` or `file:/path`), never literals;
- `shadow` mode requires a valid `shadow_until` ISO date (max 30 days ahead) and auto-reverts to `enforce`.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import threading
import tomllib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class Decision(str, Enum):
    ALLOW = "allow"
    APPROVAL = "approval"
    DENY = "deny"


class ToolClass(str, Enum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    EGRESS = "egress"
    UNKNOWN = "unknown"


DEFAULT_DECISION: dict[ToolClass, Decision] = {
    ToolClass.READ: Decision.ALLOW,
    ToolClass.WRITE: Decision.APPROVAL,
    ToolClass.DESTRUCTIVE: Decision.APPROVAL,
    ToolClass.EGRESS: Decision.APPROVAL,
    ToolClass.UNKNOWN: Decision.APPROVAL,
}

NEVER_ALLOW = frozenset({ToolClass.DESTRUCTIVE, ToolClass.EGRESS, ToolClass.UNKNOWN})
_RESTRICTIVENESS = {Decision.ALLOW: 0, Decision.APPROVAL: 1, Decision.DENY: 2}

_SERVER_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_ENV_REF = re.compile(r"env:[A-Za-z_][A-Za-z0-9_]*")
_TRANSPORTS = ("stdio", "http")
_MODES = ("enforce", "shadow")
_VALIDATION_MODES = ("strict", "log", "off")
_RULE_KEYS = frozenset({"class", "decision", "approval", "untrusted_output"})
_POLICY_KEYS = frozenset({
    "mode", "shadow_until", "shadow_include_deny", "input_validation",
    "enable_pii_redaction", "allow_self_approval",
})
_SERVER_KEYS = frozenset({
    "transport", "command", "url", "credentials", "env", "ca_file",
    "tls_server_name", "timeout_s", "upstream_guarded", "mode",
    "shadow_until", "shadow_include_deny", "input_validation",
    "enable_pii_redaction", "tools",
})
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_TLS_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:]{2,39}")
SEPARATOR = "__"
MAX_SHADOW_DAYS = 30


class PolicyError(ValueError):
    """Invalid policy. `errors` lists every validation error found."""

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("invalid policy:\n- " + "\n- ".join(self.errors))


@dataclass(frozen=True)
class ToolRule:
    pattern: str
    tool_class: ToolClass
    decision: Decision
    approval: str | None = None
    untrusted_output: bool = False

    @property
    def is_glob(self) -> bool:
        return any(c in self.pattern for c in "*?[")


@dataclass(frozen=True)
class Verdict:
    server: str
    tool: str
    decision: Decision
    tool_class: ToolClass
    approval: str | None
    untrusted_output: bool
    matched: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class ServerPolicy:
    name: str
    transport: str
    command: tuple[str, ...] = ()
    url: str | None = None
    credentials: str | None = None
    env: tuple[tuple[str, str], ...] = ()
    ca_file: str | None = None
    tls_server_name: str | None = None
    timeout_s: float = 60.0
    upstream_guarded: bool = False
    mode: str = "enforce"
    shadow_until: str | None = None
    shadow_include_deny: bool = False
    input_validation: str = "log"
    enable_pii_redaction: bool = False
    rules: tuple[ToolRule, ...] = ()
    default: ToolRule | None = None

    def effective_mode(self, today: _dt.date | None = None) -> str:
        if self.mode != "shadow":
            return "enforce"
        if not self.shadow_until:
            return "enforce"
        ref = today or _dt.date.today()
        try:
            limit = _dt.date.fromisoformat(self.shadow_until)
        except ValueError:
            return "enforce"
        return "shadow" if ref <= limit else "enforce"

    def shadow_expired(self, today: _dt.date | None = None) -> bool:
        return self.mode == "shadow" and self.effective_mode(today) == "enforce"


@dataclass(frozen=True)
class Policy:
    servers: dict[str, ServerPolicy] = field(default_factory=dict)
    source: str = "<memory>"
    policy_hash: str = ""
    allow_self_approval: bool = False

    def decide(self, server: str, tool: str) -> Verdict:
        """Before-call verdict. Unknown server -> DENY; unknown tool -> APPROVAL + untrusted."""
        srv = self.servers.get(server)
        if srv is None:
            return Verdict(
                server, tool, Decision.DENY, ToolClass.UNKNOWN, None, True, (),
                f"upstream server '{server}' is absent from policy: denied",
            )

        exact = [r for r in srv.rules if not r.is_glob and r.pattern == tool]
        globs = [r for r in srv.rules if r.is_glob and fnmatch.fnmatchcase(tool, r.pattern)]
        candidates = exact + globs
        if not candidates:
            rule = srv.default or ToolRule("default", ToolClass.UNKNOWN, DEFAULT_DECISION[ToolClass.UNKNOWN], None, True)
            origin = "`default` rule" if srv.default else "no matching rule: implicit `unknown` class"
            return Verdict(
                server, tool, rule.decision, rule.tool_class, rule.approval,
                True if rule.tool_class is ToolClass.UNKNOWN else rule.untrusted_output,
                (rule.pattern,), f"{origin} -> {rule.decision.value}",
            )

        # Most restrictive decision ALWAYS wins across exact and glob rules.
        # On equal restrictiveness, exact match beats glob.
        chosen = max(
            candidates,
            key=lambda r: (_RESTRICTIVENESS[r.decision], 0 if r.is_glob else 1, r.untrusted_output),
        )
        reason = f"rule '{chosen.pattern}' (class {chosen.tool_class.value}) -> {chosen.decision.value}"
        decisions = {r.decision for r in candidates}
        if len(decisions) > 1:
            reason += "; overlapping rules: most restrictive decision wins"
        return Verdict(
            server, tool, chosen.decision, chosen.tool_class, chosen.approval,
            any(r.untrusted_output for r in candidates) or (chosen.tool_class is ToolClass.UNKNOWN),
            tuple(r.pattern for r in candidates), reason,
        )

    def overlaps(self) -> list[str]:
        warnings: list[str] = []
        for srv in self.servers.values():
            exacts = [r for r in srv.rules if not r.is_glob]
            globs = [r for r in srv.rules if r.is_glob]
            for i, a in enumerate(globs):
                for b in globs[i + 1:]:
                    if a.decision != b.decision and _may_overlap(a.pattern, b.pattern):
                        warnings.append(
                            f"[{srv.name}] '{a.pattern}' ({a.decision.value}) and '{b.pattern}' ({b.decision.value}) "
                            "may match the same tool: the most restrictive decision will apply"
                        )
            for ex in exacts:
                for gl in globs:
                    if ex.decision != gl.decision and fnmatch.fnmatchcase(ex.pattern, gl.pattern):
                        warnings.append(
                            f"[{srv.name}] exact rule '{ex.pattern}' ({ex.decision.value}) overlaps glob "
                            f"'{gl.pattern}' ({gl.decision.value}): the most restrictive decision will apply"
                        )
        return warnings


def _may_overlap(a: str, b: str) -> bool:
    def prefix(p: str) -> str:
        return re.split(r"[*?\[]", p, maxsplit=1)[0]

    pa, pb = prefix(a), prefix(b)
    return pa.startswith(pb) or pb.startswith(pa)


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _url_acceptable(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        parts.port
    except ValueError:
        return False
    if not parts.hostname or parts.username or parts.password:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS


def _validate_shadow(
    where: str, mode: Any, shadow_until: Any, errors: list[str], *, today: _dt.date | None = None,
) -> tuple[str, str | None]:
    if mode not in _MODES:
        errors.append(f"{where} : `mode` must be 'enforce' or 'shadow'")
        return "enforce", None
    if mode == "shadow":
        if not isinstance(shadow_until, str) or not shadow_until:
            errors.append(f"{where} : `shadow_until` ('YYYY-MM-DD') is required when mode = 'shadow'")
            return "shadow", None
        try:
            d = _dt.date.fromisoformat(shadow_until)
        except ValueError:
            errors.append(f"{where} : `shadow_until` must be a valid ISO date YYYY-MM-DD")
            return "shadow", None
        ref = today or _dt.date.today()
        if d > ref + _dt.timedelta(days=MAX_SHADOW_DAYS):
            errors.append(f"{where} : `shadow_until` cannot exceed {MAX_SHADOW_DAYS} days from today")
        return "shadow", shadow_until
    if shadow_until is not None and not isinstance(shadow_until, str):
        errors.append(f"{where} : `shadow_until` must be a YYYY-MM-DD string")
        return "enforce", None
    return "enforce", shadow_until


def load_policy(path: str | Path, *, today: _dt.date | None = None) -> Policy:
    path = Path(path)
    try:
        raw_bytes = path.read_bytes()
    except FileNotFoundError:
        raise PolicyError([f"policy file not found: {path}"]) from None
    except OSError as exc:
        raise PolicyError([f"cannot read policy file {path}: {exc.strerror}"]) from None
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError([f"invalid TOML: {exc}"]) from None
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return parse_policy(data, source=str(path), policy_hash=digest, today=today)


def parse_policy(
    data: dict[str, Any],
    source: str = "<memory>",
    *,
    policy_hash: str | None = None,
    today: _dt.date | None = None,
) -> Policy:
    errors: list[str] = []
    unknown_top = set(data) - {"server", "policy"}
    if unknown_top:
        errors.append(f"unknown top-level sections: {', '.join(sorted(unknown_top))} (expected: [policy], [server.<name>])")

    raw_global = data.get("policy", {})
    if not isinstance(raw_global, dict):
        errors.append("[policy] must be a table")
        raw_global = {}
    else:
        extra_g = set(raw_global) - _POLICY_KEYS
        if extra_g:
            errors.append(f"[policy] : unknown keys {', '.join(sorted(extra_g))}")

    g_mode, g_shadow_until = _validate_shadow(
        "[policy]", raw_global.get("mode", "enforce"), raw_global.get("shadow_until"), errors, today=today,
    )
    g_shadow_deny = raw_global.get("shadow_include_deny", False)
    if not isinstance(g_shadow_deny, bool):
        errors.append("[policy] : `shadow_include_deny` must be boolean")
        g_shadow_deny = False
    g_input_val = raw_global.get("input_validation", "log")
    if g_input_val not in _VALIDATION_MODES:
        errors.append(f"[policy] : `input_validation` must be one of {_VALIDATION_MODES}")
        g_input_val = "log"
    g_pii = raw_global.get("enable_pii_redaction", False)
    if not isinstance(g_pii, bool):
        errors.append("[policy] : `enable_pii_redaction` must be boolean")
        g_pii = False
    allow_self_approval = raw_global.get("allow_self_approval", False)
    if not isinstance(allow_self_approval, bool):
        errors.append("[policy] : `allow_self_approval` must be boolean")
        allow_self_approval = False

    raw_servers = data.get("server")
    if not isinstance(raw_servers, dict) or not raw_servers:
        errors.append("no upstream server declared ([server.<name>])")
        raise PolicyError(errors)

    servers: dict[str, ServerPolicy] = {}
    for name, raw in raw_servers.items():
        where = f"[server.{name}]"
        if not _SERVER_NAME.fullmatch(name) or SEPARATOR in name:
            errors.append(f"{where} : invalid server name (lowercase, digits, -, _, max 63 chars, no '{SEPARATOR}')")
        if not isinstance(raw, dict):
            errors.append(f"{where} : must be a table")
            continue
        extra = set(raw) - _SERVER_KEYS
        if extra:
            errors.append(f"{where} : unknown keys {', '.join(sorted(extra))}")

        transport = raw.get("transport")
        command: tuple[str, ...] = ()
        url = None
        if transport not in _TRANSPORTS:
            errors.append(f"{where} : transport must be {' or '.join(_TRANSPORTS)}")
        elif transport == "stdio":
            cmd = raw.get("command")
            if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) and c for c in cmd)):
                errors.append(f"{where} : stdio transport requires non-empty string list `command`")
            else:
                command = tuple(cmd)
            if "url" in raw:
                errors.append(f"{where} : `url` is invalid for stdio transport")
        else:
            url = raw.get("url")
            if not _url_acceptable(url):
                errors.append(f"{where} : http transport requires https:// (or http:// on loopback only)")
            if "command" in raw:
                errors.append(f"{where} : `command` is invalid for http transport")

        credentials = raw.get("credentials")
        if credentials is not None:
            if transport == "stdio":
                errors.append(f"{where} : `credentials` applies to http; use `env` for stdio")
            elif not _is_ref(credentials):
                errors.append(f"{where} : `credentials` must be env:NAME or file:/path, never a literal secret")

        env: list[tuple[str, str]] = []
        raw_env = raw.get("env", {})
        if raw_env and transport != "stdio":
            errors.append(f"{where} : `env` applies to stdio transport only")
        elif not isinstance(raw_env, dict):
            errors.append(f"{where}.env : must be a table NAME = \"env:...\" or \"file:/...\"")
        else:
            for var, ref in raw_env.items():
                if not _ENV_NAME.fullmatch(var):
                    errors.append(f"{where}.env : invalid variable name '{var}'")
                elif not _is_ref(ref):
                    errors.append(f"{where}.env.{var} : must be env:NAME or file:/path, never a literal secret")
                else:
                    env.append((var, ref))

        ca_file = raw.get("ca_file")
        if ca_file is not None and (transport != "http" or not isinstance(ca_file, str) or not ca_file.startswith("/")):
            errors.append(f"{where} : `ca_file` must be an absolute path (http transport only)")
            ca_file = None

        tls_server_name = raw.get("tls_server_name")
        if tls_server_name is not None and (
            not (isinstance(url, str) and url.startswith("https://"))
            or not isinstance(tls_server_name, str)
            or not _TLS_NAME.fullmatch(tls_server_name)
        ):
            errors.append(f"{where} : `tls_server_name` must be a valid hostname/IP (https URL only)")
            tls_server_name = None

        timeout_s = raw.get("timeout_s", 60)
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not 1 <= timeout_s <= 600:
            errors.append(f"{where} : `timeout_s` must be between 1 and 600 seconds")
            timeout_s = 60

        upstream_guarded = raw.get("upstream_guarded", False)
        if not isinstance(upstream_guarded, bool):
            errors.append(f"{where} : `upstream_guarded` must be boolean")
            upstream_guarded = False

        s_mode, s_shadow_until = _validate_shadow(
            where,
            raw.get("mode", g_mode),
            raw.get("shadow_until", g_shadow_until),
            errors,
            today=today,
        )
        s_shadow_deny = raw.get("shadow_include_deny", g_shadow_deny)
        if not isinstance(s_shadow_deny, bool):
            errors.append(f"{where} : `shadow_include_deny` must be boolean")
            s_shadow_deny = False
        s_input_val = raw.get("input_validation", g_input_val)
        if s_input_val not in _VALIDATION_MODES:
            errors.append(f"{where} : `input_validation` must be one of {_VALIDATION_MODES}")
            s_input_val = "log"
        s_pii = raw.get("enable_pii_redaction", g_pii)
        if not isinstance(s_pii, bool):
            errors.append(f"{where} : `enable_pii_redaction` must be boolean")
            s_pii = False

        rules: list[ToolRule] = []
        default: ToolRule | None = None
        tools = raw.get("tools", {})
        if not isinstance(tools, dict):
            errors.append(f"{where}.tools : must be a table")
            tools = {}
        for pattern, spec in tools.items():
            rule = _parse_rule(f"{where}.tools.\"{pattern}\"", pattern, spec, errors)
            if rule is None:
                continue
            if pattern == "default":
                if rule.tool_class is not ToolClass.UNKNOWN:
                    errors.append(f"{where}.tools.default : class must be `unknown`")
                default = rule
            else:
                rules.append(rule)

        servers[name] = ServerPolicy(
            name=name, transport=transport or "", command=command, url=url,
            credentials=credentials, env=tuple(env), ca_file=ca_file,
            tls_server_name=tls_server_name, timeout_s=float(timeout_s),
            upstream_guarded=upstream_guarded, mode=s_mode, shadow_until=s_shadow_until,
            shadow_include_deny=s_shadow_deny, input_validation=s_input_val,
            enable_pii_redaction=s_pii, rules=tuple(rules), default=default,
        )

    if errors:
        raise PolicyError(errors)
    if policy_hash is None:
        canon = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        policy_hash = hashlib.sha256(canon).hexdigest()
    return Policy(servers=servers, source=source, policy_hash=policy_hash, allow_self_approval=allow_self_approval)


def _is_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(
        _ENV_REF.fullmatch(value) or (value.startswith("file:/") and len(value) > 6)
    )


def _parse_rule(where: str, pattern: str, spec: Any, errors: list[str]) -> ToolRule | None:
    if not isinstance(spec, dict):
        errors.append(f"{where} : must be an inline table, e.g. {{ class = \"read\" }}")
        return None
    extra = set(spec) - _RULE_KEYS
    if extra:
        errors.append(f"{where} : unknown keys {', '.join(sorted(extra))}")
    try:
        tool_class = ToolClass(spec.get("class", "unknown" if pattern == "default" else None))
    except ValueError:
        errors.append(f"{where} : `class` must be one of {', '.join(c.value for c in ToolClass)}")
        return None
    decision = DEFAULT_DECISION[tool_class]
    if "decision" in spec:
        try:
            decision = Decision(spec["decision"])
        except ValueError:
            errors.append(f"{where} : `decision` must be one of {', '.join(d.value for d in Decision)}")
            return None
        if decision is Decision.ALLOW and tool_class in NEVER_ALLOW:
            errors.append(f"{where} : `allow` is forbidden for class {tool_class.value}")
            return None
    approval = spec.get("approval")
    if approval is not None and not (isinstance(approval, str) and approval):
        errors.append(f"{where} : `approval` must be a role name")
        approval = None
    default_untrusted = tool_class is ToolClass.UNKNOWN
    if "untrusted_output" in spec:
        untrusted = spec["untrusted_output"]
        if not isinstance(untrusted, bool):
            errors.append(f"{where} : `untrusted_output` must be true or false")
            untrusted = True
        elif tool_class is ToolClass.UNKNOWN and not untrusted:
            errors.append(f"{where} : `untrusted_output` cannot be false for class `unknown`")
            untrusted = True
    else:
        untrusted = default_untrusted
    if not pattern or len(pattern) > 128:
        errors.append(f"{where} : empty or overly long pattern")
        return None
    return ToolRule(pattern, tool_class, decision, approval, untrusted)


class PolicyReloader:
    """Thread-safe policy accessor that reloads on disk changes (mtime/size) and fails closed on errors."""

    def __init__(self, initial: Policy) -> None:
        self._lock = threading.Lock()
        self._policy = initial
        self._path = Path(initial.source) if initial.source not in ("<memory>", "<wrap>") else None
        self._sig: tuple[int, int] | None = self._stat_sig()
        self._error: str | None = None

    def _stat_sig(self) -> tuple[int, int] | None:
        if self._path is None:
            return None
        try:
            st = os.stat(self._path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (-1, -1)

    def current(self) -> tuple[Policy, str | None]:
        with self._lock:
            if self._path is None:
                return self._policy, None
            sig = self._stat_sig()
            if sig != self._sig:
                try:
                    loaded = load_policy(self._path)
                    self._policy = loaded
                    self._error = None
                    self._sig = sig
                except PolicyError as exc:
                    self._error = str(exc)
                    self._sig = sig
            return self._policy, self._error
