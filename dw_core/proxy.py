"""DW Core Gateway (C1): mediates MCP tool calls with declarative policy, HITL approval,
pinned definitions, output guarding, taint provenance, and an append-only audit ledger.

Call path:
    identity -> PolicyReloader + Registry -> BEFORE policy (+ HookRegistry) -> Ledger ->
    upstream MCP -> OutputGuard (+ AfterCallHook) -> provenance & taint
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from typing import Any, Callable

from dw_core import __version__
from dw_core.guard import guard_version, load_guard
from dw_core.ledger import APPROVED, PENDING, Ledger, binding, fingerprint
from dw_core.plugins import HookRegistry
from dw_core.policy import SEPARATOR, Decision, Policy, PolicyReloader, ServerPolicy, ToolClass
from dw_core.registry import Registry, ToolState
from dw_core.upstream import UpstreamError, create_upstream

_g = load_guard()
import dw_mcp_guard.schema as _guard_schema  # noqa: E402
import dw_mcp_guard.taint as _guard_taint  # noqa: E402
from dw_mcp_guard.output_guard import strip_outer_banner  # noqa: E402
from dw_mcp_guard.policy import MESSAGES_EN  # noqa: E402

GuardedMcpApp = _g.GuardedMcpApp
GuardEvent = _g.GuardEvent
GuardPolicy = _g.GuardPolicy
GuardTelemetry = _g.GuardTelemetry
OutputGuard = _g.OutputGuard
ToolDef = _g.ToolDef
ToolOutcome = _g.ToolOutcome

SCOPE = "mcp"
PUBLIC_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_DESCRIPTION = 1024
_MAX_ARG_BYTES = 16_384
_MAX_ARG_DEPTH = 8
_CHUNK_LEN = 1024
_CHUNK_STEP = 960
_ID_TOKEN = re.compile(r"[0-9._:/-]")
MIN_TRACKED_WORD = 10

INSTRUCTIONS = (
    "DW Core proxies tools from upstream MCP servers, prefixed with `<server>__<tool>`. "
    "Read operations execute directly. Sensitive actions return 'human approval required' "
    "with a request reference `R-...`: they have NOT been executed yet; inform the user and "
    "do not retry automatically. Once the user confirms approval, replay the exact same call "
    "with identical arguments to execute once. Changing any argument creates a new request."
)


@dataclass(frozen=True)
class RelayedTool:
    public: str
    server: str
    tool: str


def _make_public_name(server: str, tool: str, used: set[str]) -> tuple[str, bool]:
    """Return a client-safe `[A-Za-z0-9_-]{1,64}` name, aliasing deterministically when needed."""
    candidate = f"{server}{SEPARATOR}{tool}"
    if PUBLIC_NAME_RE.fullmatch(candidate) and candidate not in used:
        return candidate, False
    safe_tool = re.sub(r"[^A-Za-z0-9_-]", "_", tool).strip("_") or "tool"
    digest = hashlib.sha256(f"{server}\0{tool}".encode("utf-8")).hexdigest()[:8]
    base_prefix = f"{server}{SEPARATOR}{safe_tool}"[: 64 - 9]
    alias = f"{base_prefix}_{digest}"
    counter = 1
    while alias in used:
        suffix = f"_{digest[:5]}{counter}"
        alias = f"{f'{server}{SEPARATOR}{safe_tool}'[: 64 - len(suffix)]}{suffix}"
        counter += 1
    return alias, True


def _unwrap_upstream_envelope(structured: Any) -> tuple[dict[str, Any] | None, int, int, bool, bool]:
    """Unwrap a dw-mcp-guard structuredContent envelope from an `upstream_guarded` server."""
    if not isinstance(structured, dict):
        return None, 0, 0, False, False
    guard = structured.get("guard")
    data = structured.get("data")
    if (
        isinstance(guard, dict)
        and isinstance(data, dict)
        and "ok" in structured
        and "verb" in structured
    ):
        return (
            data,
            int(guard.get("secrets_redacted") or 0),
            int(guard.get("injections_masked") or 0),
            bool(structured.get("truncated")),
            bool(guard.get("raw_untrusted")),
        )
    return structured, 0, 0, False, False


def _extract_text_result(result: dict[str, Any]) -> str:
    """Convert MCP result content list to text, signaling non-text parts without silent loss."""
    parts: list[str] = []
    content = result.get("content")
    for item in content if isinstance(content, list) else []:
        if not isinstance(item, dict):
            continue
        kind = item.get("type")
        if kind == "text" and isinstance(item.get("text"), str):
            parts.append(item["text"])
        elif kind == "resource" and isinstance(item.get("resource"), dict):
            res = item["resource"]
            if isinstance(res.get("text"), str):
                parts.append(res["text"])
            else:
                parts.append(f"[binary resource not relayed: {str(res.get('uri', '?'))[:200]}]")
        elif kind == "resource_link":
            parts.append(f"[resource link: {str(item.get('uri', '?'))[:200]}]")
        else:
            parts.append(f"[content of type '{str(kind)[:32]}' not relayed by DW Core]")
    return "\n".join(parts) if parts else "(empty result)"


def _values(arguments: Any, depth: int = 0, budget: list[int] | None = None) -> list[str]:
    """Extract bounded string/numeric values up to 16 KB across nested containers."""
    if budget is None:
        budget = [_MAX_ARG_BYTES]
    if depth > _MAX_ARG_DEPTH or budget[0] <= 0:
        return []
    if isinstance(arguments, dict):
        out: list[str] = []
        for v in arguments.values():
            if budget[0] <= 0:
                break
            out.extend(_values(v, depth + 1, budget))
        return out
    if isinstance(arguments, (list, tuple)):
        out = []
        for item in arguments:
            if budget[0] <= 0:
                break
            out.extend(_values(item, depth + 1, budget))
        return out
    if isinstance(arguments, (str, int, float)) and not isinstance(arguments, bool):
        text = str(arguments)
        take = min(len(text), budget[0])
        budget[0] -= take
        return [text[:take]]
    return []


def _identifiers(values: list[str]) -> list[str]:
    """Extract identifying tokens (paths, hosts, IDs, numbers, long words) across overlapping 1 KB chunks."""
    seen: dict[str, None] = {}
    joined = " ".join(values)
    if len(joined) <= _CHUNK_LEN:
        chunks = [joined]
    else:
        chunks = [joined[i: i + _CHUNK_LEN] for i in range(0, len(joined), _CHUNK_STEP)]
    for chunk in chunks:
        for tok in sorted(_guard_taint.tokens(chunk)):
            if _ID_TOKEN.search(tok) or len(tok) >= MIN_TRACKED_WORD:
                seen.setdefault(tok, None)
    return list(seen)


def _target_key_fn(tool: str) -> Callable[[dict[str, Any]], tuple[str, str]]:
    def key(arguments: dict[str, Any]) -> tuple[str, str]:
        ids = " ".join(_identifiers(_values(arguments)))[:2000]
        return tool, f"{tool}:{ids}"
    return key


def _description(server: str, decision: Decision, raw: Any, clean_fn: Callable[[str], str]) -> str:
    text = raw if isinstance(raw, str) else ""
    cleaned = "\n".join(clean_fn(line) for line in text.splitlines()).strip()[:MAX_DESCRIPTION]
    tag = {
        Decision.ALLOW: "",
        Decision.APPROVAL: " - human approval required",
        Decision.DENY: " - denied by policy",
    }[decision]
    return f"[{server}{tag}] {cleaned}".rstrip()


class _PerServerOutputGuard(OutputGuard):
    """Applies per-server `enable_pii_redaction` while sharing one GuardedMcpApp."""

    def __init__(self, base_policy: GuardPolicy, pii_verbs: frozenset[str]) -> None:
        super().__init__(base_policy)
        self._pii_verbs = pii_verbs
        self._pii_guard = (
            OutputGuard(replace(base_policy, enable_pii_redaction=True))
            if pii_verbs
            else self
        )

    def _for(self, verb: str) -> OutputGuard:
        return self._pii_guard if verb in self._pii_verbs else self

    def filter_text(self, verb: str, raw_text: str):  # type: ignore[override]
        if verb in self._pii_verbs:
            return self._pii_guard.filter_text(verb, raw_text)
        return super().filter_text(verb, raw_text)

    def sanitize_data(self, verb: str, data: dict[str, Any] | None, samples: list[str] | None = None):  # type: ignore[override]
        if verb in self._pii_verbs:
            return self._pii_guard.sanitize_data(verb, data, samples=samples)
        return super().sanitize_data(verb, data, samples=samples)


class Gateway:
    """DW Core MCP gateway coordinating policy, registry, upstream servers, ledger, and hooks."""

    def __init__(
        self,
        policy: Policy,
        ledger: Ledger,
        *,
        upstream_factory: Callable[[ServerPolicy], Any] = create_upstream,
        telemetry: Any = None,
        operator: str = "the administrator",
        registry: Registry | None = None,
        write_registry: bool = True,
        hooks: HookRegistry | None = None,
    ) -> None:
        self._reloader = PolicyReloader(policy)
        self.policy = policy
        self.ledger = ledger
        self.upstream_factory = upstream_factory
        self.telemetry = telemetry or GuardTelemetry(server_name="dw-core", journal_tag="dw-core")
        self.operator = operator
        self.registry = registry if registry is not None else Registry(ledger)
        self.write_registry = write_registry
        self.hooks = hooks or HookRegistry()
        self.states: dict[str, ToolState] = {}
        self.upstreams: dict[str, Any] = {}
        self.tools: dict[str, RelayedTool] = {}
        self.raw_schemas: dict[str, dict[str, Any]] = {}
        self.warnings: list[str] = []
        self.app: Any = None
        self.guard: Any = None
        self._arg_redactor: Any = None
        self._call_ctx = threading.local()
        self._policy_epoch: int = 1
        self._last_policy_hash: str = policy.policy_hash
        self._upstream_gen: dict[str, int] = {}
        self._client_locks: dict[str, threading.Lock] = {}
        self._client_locks_guard = threading.Lock()
        self._registry_lock = threading.Lock()
        self.instance_id = secrets.token_hex(4)

    def _client_lock(self, client: str) -> threading.Lock:
        with self._client_locks_guard:
            lk = self._client_locks.get(client)
            if lk is None:
                lk = threading.Lock()
                self._client_locks[client] = lk
            return lk

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "Gateway":
        cleaner = OutputGuard(GuardPolicy(operator_label=self.operator, messages=MESSAGES_EN, locale="en"))
        policy, err = self._reloader.current()
        if err:
            raise UpstreamError(err)
        self.policy = policy

        catalog: list[tuple[RelayedTool, dict[str, Any]]] = []
        used_public: set[str] = set()

        for server in policy.servers.values():
            if server.shadow_expired():
                self.warnings.append(
                    f"[{server.name}] shadow_until ({server.shadow_until}) has expired: running in enforce mode"
                )
            elif server.effective_mode() == "shadow":
                self.warnings.append(
                    f"[{server.name}] running in SHADOW mode until {server.shadow_until}: "
                    "policy-gated actions execute without blocking"
                )
            try:
                upstream = self.upstream_factory(server)
                upstream.start()
                raw_tools = upstream.list_tools()
            except UpstreamError as exc:
                self.warnings.append(f"{exc} -> no tools exposed for '{server.name}'")
                continue
            self.upstreams[server.name] = upstream
            self._upstream_gen[server.name] = getattr(upstream, "generation", 0)
            states = self.registry.inspect_catalog(server.name, raw_tools, write=self.write_registry)
            for raw in raw_tools:
                name = raw["name"]
                public, aliased = _make_public_name(server.name, name, used_public)
                if aliased:
                    self.warnings.append(
                        f"[{server.name}] tool '{name[:64]}' aliased as '{public}' (MCP public name constraints)"
                    )
                if public in self.tools:
                    self.warnings.append(f"[{server.name}] duplicate tool '{name}' skipped")
                    continue
                used_public.add(public)
                relayed = RelayedTool(public, server.name, name)
                self.tools[public] = relayed
                self.states[public] = states[name]
                if not states[name].usable:
                    self.warnings.append(
                        f"[{server.name}] tool '{name}' QUARANTINED: {states[name].reason} "
                        f"-> dwcore registry show {server.name} {name}"
                    )
                catalog.append((relayed, raw))

        if not self.upstreams:
            raise UpstreamError("no upstream server started: " + "; ".join(self.warnings))

        untrusted_verbs = frozenset(
            o.public for o, _ in catalog if policy.decide(o.server, o.tool).untrusted_output
        )
        pii_verbs = frozenset(
            o.public
            for o, _ in catalog
            if (srv := policy.servers.get(o.server)) is not None and srv.enable_pii_redaction
        )
        base_gp = GuardPolicy(
            raw_verbs=untrusted_verbs,
            operator_label=self.operator,
            enable_pii_redaction=False,
            messages=MESSAGES_EN,
            locale="en",
        )
        self.guard = _PerServerOutputGuard(base_gp, pii_verbs)
        self._arg_redactor = OutputGuard(
            GuardPolicy(operator_label=self.operator, enable_pii_redaction=True, messages=MESSAGES_EN, locale="en")
        )

        # Configure GuardedMcpApp input validation based on policy settings.
        modes = {s.input_validation for s in policy.servers.values()}
        app_input_val = "log" if ("log" in modes or "strict" in modes) else "off"

        definitions = []
        for relayed, raw in catalog:
            verdict = policy.decide(relayed.server, relayed.tool)
            if not self.states[relayed.public].usable:
                definitions.append(ToolDef(
                    name=relayed.public,
                    description=(
                        f"[{relayed.server} - quarantined] Tool suspended by DW Core: definition requires "
                        "administrator review and approval before use."
                    ),
                    input_schema={"type": "object"},
                    scopes=frozenset({SCOPE}),
                    handler=self._make_handler(relayed),
                    wants_context=True,
                    annotations={"title": f"{relayed.server} - {relayed.tool} (quarantined)"[:128]},
                ))
                continue
            schema = raw.get("inputSchema")
            if not isinstance(schema, dict) or schema.get("type") != "object":
                schema = {"type": "object"}
            raw_out = raw.get("outputSchema") if isinstance(raw.get("outputSchema"), dict) else None
            self.raw_schemas[relayed.public] = schema
            srv = policy.servers[relayed.server]
            # In shadow mode, taint_sink still tracks provenance cleanly unless strict block would hide shadow eval;
            # here CaMeL-lite taint stays active as runtime injection protection regardless of advisory policy shadow.
            definitions.append(ToolDef(
                name=relayed.public,
                description=_description(relayed.server, verdict.decision, raw.get("description"), cleaner.clean),
                input_schema=schema,
                output_schema=raw_out,
                scopes=frozenset({SCOPE}),
                handler=self._make_handler(relayed),
                wants_context=True,
                annotations={
                    "title": f"{relayed.server} - {relayed.tool}"[:128],
                    "readOnlyHint": verdict.tool_class is ToolClass.READ,
                    "destructiveHint": verdict.tool_class is ToolClass.DESTRUCTIVE,
                    "openWorldHint": verdict.tool_class is ToolClass.EGRESS,
                },
                taint_sink=verdict.tool_class is not ToolClass.READ,
                target_key=self._remembered_key(relayed),
            ))

        gv = guard_version() or "unknown"
        self.app = GuardedMcpApp(
            server_name="dw-core",
            server_version=f"{__version__}+guard.{gv}",
            tools=definitions,
            output_guard=self.guard,
            telemetry=self.telemetry,
            route_scopes={"/mcp": SCOPE},
            input_validation=app_input_val,
            output_validation="off",
            instructions=INSTRUCTIONS,
            on_guard_event=self._on_guard_event,
            schema_unknown_keywords="ignore",
            emit_empty_structured=False,
        )
        self.ledger.append_event(
            event_type="gateway_started",
            client=f"pid:{os.getpid()}",
            server="dw-core",
            tool=self.instance_id,
            tool_class="system",
            decision="allow",
            status="started",
            reason=f"dw_core={__version__} dw_mcp_guard={gv} instance={self.instance_id} pid={os.getpid()}",
            fingerprint="",
            arg_keys=[],
            policy_hash=self.policy.policy_hash,
        )
        print(
            f"dwcore started: dw_core={__version__} dw_mcp_guard={gv} "
            f"instance={self.instance_id} pid={os.getpid()} policy={self.policy.policy_hash[:12]}",
            file=sys.stderr,
        )
        return self

    def close(self) -> None:
        for upstream in self.upstreams.values():
            try:
                upstream.close()
            except Exception:  # noqa: BLE001
                pass
        self.upstreams.clear()

    # ------------------------------------------------------------------ guard callbacks
    def _remembered_key(self, relayed: RelayedTool) -> Callable[[dict[str, Any]], tuple[str, str]]:
        base = _target_key_fn(relayed.tool)

        def key(arguments: dict[str, Any]) -> tuple[str, str]:
            self._call_ctx.last = (relayed.public, arguments)
            return base(arguments)

        return key

    def _on_guard_event(self, event: GuardEvent) -> None:
        if event.kind == "policy_refusal":
            return  # already recorded by Gateway._handle
        tool_ref = self.tools.get(event.tool)
        if tool_ref is None:
            return
        policy, _ = self._reloader.current()
        verdict = policy.decide(tool_ref.server, tool_ref.tool)
        args = event.arguments
        if args is None:
            memo = getattr(self._call_ctx, "last", None)
            if memo is not None and memo[0] == event.tool:
                args = memo[1]
        self._call_ctx.last = None

        status_map = {
            "taint_blocked": "taint_blocked",
            "circuit_open": "circuit_open",
            "invalid_input": "invalid_input",
        }
        status = status_map.get(event.kind, f"guard_{event.kind}")
        if event.kind == "taint_blocked":
            summary = event.taint_summary or (
                self.app.taint.state(event.client_id).summary()
                if self.app is not None and self.app.taint is not None
                else "?"
            )
            detail = f"CaMeL-lite blocked tainted action (policy={verdict.decision.value}): {summary}"
        elif event.kind == "circuit_open":
            detail = f"circuit breaker open (policy={verdict.decision.value}): repeated failures"
        else:
            detail = f"input schema rejected (policy={verdict.decision.value}): {event.reason[:200]}"

        fp = fingerprint(tool_ref.server, tool_ref.tool, args) if args is not None else "-"
        arg_keys = list(args) if isinstance(args, dict) else []
        try:
            self.ledger.append_event(
                event_type="call_denied",
                client=event.client_id,
                server=tool_ref.server,
                tool=tool_ref.tool,
                tool_class=verdict.tool_class.value,
                decision=Decision.DENY.value,
                status=status,
                reason=detail,
                fingerprint=fp,
                arg_keys=arg_keys,
                policy_hash=policy.policy_hash,
            )
        finally:
            self.hooks.emit_event({
                "event_type": "call_denied",
                "status": status,
                "client": event.client_id,
                "server": tool_ref.server,
                "tool": tool_ref.tool,
                "reason": detail,
            })

    # ------------------------------------------------------------------ call handling
    def _make_handler(self, relayed: RelayedTool) -> Callable[[dict[str, Any], Any, Any], Any]:
        def handler(arguments: dict[str, Any], identity: Any, ctx: Any = None) -> Any:
            return self._handle(relayed, arguments, identity.client_id, ctx)

        return handler

    def _handle(self, o: RelayedTool, arguments: dict[str, Any], client: str, ctx: Any = None) -> Any:
        with self._client_lock(client):
            return self._handle_locked(o, arguments, client, ctx)

    def _refresh_upstream_if_needed(self, server_name: str) -> str | None:
        up = self.upstreams.get(server_name)
        if up is None:
            return None
        cur_gen = getattr(up, "generation", 0)
        dirty = getattr(up, "tools_dirty", False)
        if not dirty and cur_gen == self._upstream_gen.get(server_name, cur_gen):
            return None
        with self._registry_lock:
            cur_gen = getattr(up, "generation", 0)
            dirty = getattr(up, "tools_dirty", False)
            if not dirty and cur_gen == self._upstream_gen.get(server_name, cur_gen):
                return None
            try:
                raw_tools = up.list_tools()
            except UpstreamError as exc:
                return f"registry revalidation failed (fail-closed): {exc}"
            up.tools_dirty = False
            self._upstream_gen[server_name] = getattr(up, "generation", cur_gen)
            new_states = self.registry.inspect_catalog(server_name, raw_tools, write=self.write_registry)
            for pub, rel in self.tools.items():
                if rel.server == server_name:
                    if rel.tool in new_states:
                        self.states[pub] = new_states[rel.tool]
                    else:
                        self.states[pub] = ToolState(
                            server_name, rel.tool, "quarantined", "tool disappeared after upstream reload", ""
                        )
        return None

    def _handle_locked(self, o: RelayedTool, arguments: dict[str, Any], client: str, ctx: Any = None) -> Any:
        policy, policy_err = self._reloader.current()
        summary = "keys=" + ",".join(sorted(arguments))[:120]

        if policy_err is not None:
            self.ledger.append_event(
                event_type="call_denied",
                client=client,
                server=o.server,
                tool=o.tool,
                tool_class=ToolClass.UNKNOWN.value,
                decision=Decision.DENY.value,
                status="policy_error",
                reason=f"policy reload failed (fail-closed): {policy_err[:300]}",
                fingerprint=fingerprint(o.server, o.tool, arguments),
                arg_keys=list(arguments),
                policy_hash=policy.policy_hash,
            )
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                policy_refusal=True,
                raw_text=(
                    "DENIED (fail-closed): policy file could not be reloaded cleanly. "
                    f"Notify {self.operator} to fix {policy.source}."
                ),
            )

        if policy.policy_hash != self._last_policy_hash:
            self._policy_epoch += 1
            self._last_policy_hash = policy.policy_hash
            self.ledger.invalidate_pending_on_policy_change(policy.policy_hash, epoch=self._policy_epoch)

        verdict = policy.decide(o.server, o.tool)
        srv = policy.servers.get(o.server)
        fp = fingerprint(o.server, o.tool, arguments)
        common = dict(
            client=client,
            server=o.server,
            tool=o.tool,
            tool_class=verdict.tool_class.value,
            decision=verdict.decision.value,
            reason=verdict.reason,
            fingerprint=fp,
            arg_keys=list(arguments),
            policy_hash=policy.policy_hash,
        )

        reval_err = self._refresh_upstream_if_needed(o.server)
        if reval_err is not None:
            self.ledger.append_event(
                event_type="call_quarantined",
                **{**common, "decision": Decision.DENY.value, "reason": reval_err},
                status="quarantined",
            )
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                policy_refusal=True,
                raw_text=f"TOOL QUARANTINED ({reval_err}). Nothing was executed.",
            )

        # Fail-closed quarantine check
        state = self.states[o.public]
        if not state.usable:
            self.ledger.append_event(
                event_type="call_quarantined",
                **{**common, "decision": Decision.DENY.value, "reason": f"registry: {state.reason}"},
                status="quarantined",
            )
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                policy_refusal=True,
                raw_text=(
                    f"TOOL QUARANTINED ({state.reason}). Nothing was executed. "
                    f"Ask {self.operator} to review and approve the updated tool definition."
                ),
            )

        # Per-server strict schema enforcement when GuardedMcpApp ran in 'log' across mixed servers
        if srv is not None and srv.input_validation == "strict":
            schema = self.raw_schemas.get(o.public)
            if schema is not None:
                violations = _guard_schema.validate(arguments, schema)
                if violations:
                    details = "; ".join(self.guard.clean(v)[:120] for v in violations[:4])
                    self.ledger.append_event(
                        event_type="call_denied",
                        **{**common, "decision": Decision.DENY.value, "reason": f"strict schema: {details}"},
                        status="invalid_input",
                    )
                    return ToolOutcome(
                        verb=o.public,
                        args_summary=summary,
                        exit_code=1,
                        is_error=True,
                        policy_refusal=False,
                        raw_text=f"Invalid arguments for {o.public}: {details}.",
                    )

        # C3 BeforeCallHook
        hook_ctx = {
            "client": client,
            "server": o.server,
            "tool": o.tool,
            "public_tool": o.public,
            "tool_class": verdict.tool_class.value,
            "decision": verdict.decision.value,
            "arguments": arguments,
            "policy_hash": policy.policy_hash,
        }
        for hk in self.hooks.before_hooks:
            try:
                hook_res = hk.before_call(hook_ctx)
            except Exception as exc:  # noqa: BLE001 — fail closed on before_call exception
                self.ledger.append_event(
                    event_type="call_denied",
                    **{**common, "decision": Decision.DENY.value, "reason": f"hook error: {exc}"},
                    status="hook_denied",
                )
                return ToolOutcome(
                    verb=o.public,
                    args_summary=summary,
                    exit_code=1,
                    is_error=True,
                    policy_refusal=True,
                    raw_text="DENIED: security hook error (fail-closed).",
                )
            if isinstance(hook_res, dict) and (
                hook_res.get("allow") is False or hook_res.get("decision") == "deny"
            ):
                hook_reason = str(hook_res.get("reason") or "denied by policy hook")
                self.ledger.append_event(
                    event_type="call_denied",
                    **{**common, "decision": Decision.DENY.value, "reason": f"hook: {hook_reason}"},
                    status="hook_denied",
                )
                return ToolOutcome(
                    verb=o.public,
                    args_summary=summary,
                    exit_code=1,
                    is_error=True,
                    policy_refusal=True,
                    raw_text=f"DENIED by DW Core hook: {hook_reason}. Nothing was executed.",
                )

        shadow_active = srv is not None and srv.effective_mode() == "shadow"

        if verdict.decision is Decision.DENY:
            if shadow_active and srv.shadow_include_deny and verdict.tool_class is not ToolClass.DESTRUCTIVE:
                shadow_call_id = uuid.uuid4().hex[:16]
                self.ledger.append_event(
                    event_type="call_shadow",
                    **{**common, "reason": f"SHADOW would deny: {verdict.reason}"},
                    status="shadow_would_deny",
                    call_id=shadow_call_id,
                )
                return self._execute(o, arguments, verdict, srv, common, summary, hook_ctx, call_id=shadow_call_id)
            self.ledger.append_event(event_type="call_denied", **common, status="denied")
            self.hooks.emit_event({"event_type": "call_denied", "status": "denied", **common})
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                policy_refusal=True,
                raw_text=f"DENIED by DW Core policy: {verdict.reason}. Nothing was executed.",
            )

        if verdict.decision is Decision.APPROVAL:
            if shadow_active and verdict.tool_class is not ToolClass.DESTRUCTIVE:
                shadow_call_id = uuid.uuid4().hex[:16]
                self.ledger.append_event(
                    event_type="call_shadow",
                    **{**common, "reason": f"SHADOW would require approval: {verdict.reason}"},
                    status="shadow_would_approve",
                    call_id=shadow_call_id,
                )
                return self._execute(o, arguments, verdict, srv, common, summary, hook_ctx, call_id=shadow_call_id)
            return self._validate_or_request(
                o, arguments, client, verdict, srv, state, policy, common, summary, ctx, hook_ctx,
            )

        return self._execute(o, arguments, verdict, srv, common, summary, hook_ctx)

    # ------------------------------------------------------------------ HITL (A1, ADR-19)
    def _validate_or_request(
        self,
        o: RelayedTool,
        arguments: dict[str, Any],
        client: str,
        verdict: Any,
        srv: ServerPolicy | None,
        state: ToolState,
        policy: Policy,
        common: dict[str, Any],
        summary: str,
        ctx: Any,
        hook_ctx: dict[str, Any],
    ) -> Any:
        bind_hash = binding(
            client=client,
            call_fingerprint=common["fingerprint"],
            definition_hash=state.fingerprint,
            rule={
                "decision": verdict.decision.value,
                "class": verdict.tool_class.value,
                "approval": verdict.approval,
                "matched": list(verdict.matched),
                "policy_epoch": self._policy_epoch,
            },
            policy_hash=policy.policy_hash,
        )
        req = self.ledger.bound_request(bind_hash)
        role_hint = f" ({verdict.approval})" if verdict.approval else ""

        if req is not None and req["status"] == APPROVED:
            approved_common = {**common, "reason": f"{verdict.reason}; approved by {req['decided_by']}"}
            exec_call_id = uuid.uuid4().hex[:16]
            if self.ledger.consume_and_record(
                req["id"],
                bind_hash,
                client=approved_common["client"],
                server=approved_common["server"],
                tool=approved_common["tool"],
                tool_class=approved_common["tool_class"],
                decision=approved_common["decision"],
                reason=approved_common["reason"],
                fingerprint=approved_common["fingerprint"],
                arg_keys=approved_common["arg_keys"],
                policy_hash=approved_common["policy_hash"],
                call_id=exec_call_id,
            ):
                return self._execute(
                    o, arguments, verdict, srv, approved_common, summary, hook_ctx,
                    request_id=req["id"], call_id=exec_call_id, skip_call_started=True,
                )

        if req is not None and req["status"] == PENDING:
            self.ledger.append_event(
                event_type="call_pending", **common, status="pending", request_id=req["id"],
            )
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=0,
                is_error=False,
                policy_refusal=True,
                hitl_ref=req["id"],
                raw_text=(
                    f"APPROVAL PENDING: request {req['id']} still awaits human approval{role_hint}. "
                    "The action has NOT been executed. Do not retry until the user confirms approval."
                ),
            )

        if req is not None and req["status"] != APPROVED:  # DENIED and unexpired
            self.ledger.append_event(
                event_type="call_denied",
                **{**common, "decision": Decision.DENY.value, "reason": f"denied by {req['decided_by']}"},
                status="denied",
                request_id=req["id"],
            )
            detail = f": {req['decision_reason']}" if req["decision_reason"] else ""
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                policy_refusal=True,
                hitl_ref=req["id"],
                raw_text=(
                    f"DENIED: request {req['id']} was denied by {req['decided_by']}{detail}. "
                    "Nothing was executed. Do not retry; inform the user."
                ),
            )

        # Mask arguments (always redact PII & secrets for WYSIWYS approval storage).
        masked_args, _, _ = self._arg_redactor.sanitize_data(o.public, arguments)
        provenance = None
        if ctx is not None and getattr(ctx, "taint", None) is not None and not ctx.taint.is_clean:
            provenance = {
                "level": ctx.taint.level,
                "summary": ctx.taint.summary(),
                "sources": [
                    {"tool": s.verb, "verb": s.verb, "level": s.level, "reason": s.reason, "target": s.target}
                    for s in ctx.taint.sources
                ],
            }
        expired_prev = self.ledger.last_expired_approval(bind_hash)
        rid = self.ledger.create_pending_request(
            client=client,
            server=o.server,
            tool=o.tool,
            tool_class=verdict.tool_class.value,
            required_role=verdict.approval,
            fingerprint=common["fingerprint"],
            masked_arguments=masked_args,
            reason=verdict.reason,
            binding_hash=bind_hash,
            arg_keys=common["arg_keys"],
            policy_hash=policy.policy_hash,
            provenance=provenance,
        )
        self.hooks.emit_event({
            "event_type": "call_pending",
            "status": "pending",
            "request_id": rid,
            **common,
        })
        expired_note = (
            f" Previous approval {expired_prev['id']} expired."
            if expired_prev is not None
            else ""
        )
        return ToolOutcome(
            verb=o.public,
            args_summary=summary,
            exit_code=0,
            is_error=False,
            policy_refusal=True,
            hitl_ref=rid,
            raw_text=(
                f"HUMAN APPROVAL REQUIRED{role_hint} for {o.server}/{o.tool} "
                f"(class {verdict.tool_class.value}): request {rid}. The action has NOT been executed.{expired_note} "
                "Inform the user and, once approved, replay this exact call with identical arguments."
            ),
        )

    # ------------------------------------------------------------------ upstream execution
    def _execute(
        self,
        o: RelayedTool,
        arguments: dict[str, Any],
        verdict: Any,
        srv: ServerPolicy | None,
        common: dict[str, Any],
        summary: str,
        hook_ctx: dict[str, Any],
        request_id: str | None = None,
        call_id: str | None = None,
        skip_call_started: bool = False,
    ) -> Any:
        call_id = call_id or uuid.uuid4().hex[:16]
        if not skip_call_started:
            self.ledger.append_event(
                event_type="call_started",
                **common,
                status="started",
                call_id=call_id,
                request_id=request_id,
            )
        t0 = time.monotonic()
        try:
            result = self.upstreams[o.server].call_tool(o.tool, arguments)
        except UpstreamError as exc:
            dur = int((time.monotonic() - t0) * 1000)
            indeterminate = verdict.tool_class is not ToolClass.READ
            err_status = "upstream_indeterminate" if indeterminate else "upstream_error"
            self.ledger.append_event(
                event_type="call_finished",
                **common,
                status=err_status,
                call_id=call_id,
                duration_ms=dur,
                request_id=request_id,
            )
            self.hooks.emit_event({
                "event_type": "call_finished",
                "status": err_status,
                "call_id": call_id,
                "duration_ms": dur,
                **common,
            })
            msg = (
                f"INDETERMINATE EXECUTION: call was dispatched to {o.server}/{o.tool} before failure ({exc}). "
                "Verify target state before retrying."
                if indeterminate
                else f"Upstream server unavailable: {exc}"
            )
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                raw_text=msg,
            )

        dur = int((time.monotonic() - t0) * 1000)
        is_err = bool(result.get("isError"))
        structured = result.get("structuredContent")
        status = "error" if is_err else "ok"
        try:
            self.ledger.append_event(
                event_type="call_finished",
                **common,
                status=status,
                call_id=call_id,
                duration_ms=dur,
                request_id=request_id,
            )
        except sqlite3.OperationalError as exc:
            print(f"dwcore: post-dispatch ledger write failed ({o.public} call_id={call_id}): {exc}", file=sys.stderr)
            return ToolOutcome(
                verb=o.public,
                args_summary=summary,
                exit_code=1,
                is_error=True,
                raw_text=(
                    f"AUDIT FAILURE AFTER DISPATCH: {o.server}/{o.tool} was already executed upstream "
                    f"(call_id={call_id}), but the ledger could not record completion ({exc}). "
                    "Verify target state and ledger writability before continuing."
                ),
            )

        text = _extract_text_result(result)
        u_secrets, u_injections, u_truncated, u_raw = 0, 0, False, False
        if isinstance(structured, dict):
            if srv is not None and srv.upstream_guarded:
                structured, u_secrets, u_injections, u_truncated, u_raw = _unwrap_upstream_envelope(structured)
        else:
            structured = None

        if verdict.untrusted_output and srv is not None and srv.upstream_guarded:
            text = strip_outer_banner(text) or "(empty result)"

        # C3 AfterCallHook
        after_payload = {
            "text": text,
            "is_error": is_err,
            "structured_data": structured,
        }
        for hk in self.hooks.after_hooks:
            try:
                res = hk.after_call(hook_ctx, after_payload)
            except Exception:  # noqa: BLE001 — fail closed on after_call exception
                return ToolOutcome(
                    verb=o.public,
                    args_summary=summary,
                    exit_code=1,
                    is_error=True,
                    raw_text="BLOCKED: post-call security hook error (fail-closed).",
                )
            if isinstance(res, dict) and res.get("block") is True:
                return ToolOutcome(
                    verb=o.public,
                    args_summary=summary,
                    exit_code=1,
                    is_error=True,
                    raw_text=f"BLOCKED by post-call hook: {res.get('reason', 'blocked')}.",
                )

        self.hooks.emit_event({
            "event_type": "call_finished",
            "status": status,
            "call_id": call_id,
            "duration_ms": dur,
            "request_id": request_id,
            **common,
        })
        return ToolOutcome(
            verb=o.public,
            args_summary=summary,
            raw_text=text,
            exit_code=1 if is_err else 0,
            is_error=is_err,
            structured_data=structured,
            upstream_secrets_redacted=u_secrets,
            upstream_injections_masked=u_injections,
            upstream_truncated=u_truncated,
            upstream_raw_untrusted=u_raw,
        )
