"""Command-line interface for DW Core (`dwcore`)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import shlex
import signal
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from dw_core import __version__
from dw_core.approve_ui import create_server, write_account
from dw_core.guard import GuardUnavailableError, guard_version, load_guard
from dw_core.ledger import APPROVED, PENDING, Ledger, RequestError
from dw_core.notify import NotificationError, NotifyLoop, WebhookNotifier
from dw_core.plugins import load_hooks
from dw_core.policy import Decision, PolicyError, load_policy
from dw_core.proxy import SCOPE, Gateway
from dw_core.registry import PINNED, QUARANTINED, Registry
from dw_core.upstream import UpstreamError


# `dwcore server` sizing (V0.1.2): the Q4 contract is 20 concurrent tool calls, possibly from one agent host or
# from behind one reverse proxy. dw-mcp-guard's own defaults (8 executions, 16 connections per IP) answered
# 4 of 20 such calls with HTTP 503; they stay unchanged for other dw-mcp-guard servers.
SERVER_MAX_CONCURRENCY = 20
SERVER_MAX_CONNECTIONS_PER_IP = 32


def _default_ledger() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "dw-core" / "ledger.sqlite3"


def _default_accounts() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "dw-core" / "accounts.txt"


def _default_tokens() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "dw-core" / "tokens.json"


def _open_ledger(path: str) -> Ledger:
    return Ledger(path)


def _read_secret_file(path: str, *, label: str) -> str:
    p = Path(path).expanduser()
    st = p.stat()
    if st.st_mode & 0o077:
        raise ValueError(f"{label} file {p} is too permissive (chmod 600 required)")
    return p.read_text(encoding="utf-8").strip()


# ------------------------------------------------------------------ handlers
def _cmd_version(_args: argparse.Namespace) -> int:
    gv = guard_version() or "MISSING"
    print(f"dw-core {__version__} (dw-mcp-guard {gv})")
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    overlaps = policy.overlaps()
    if overlaps:
        print("Warnings:")
        for w in overlaps:
            print(f"  - {w}")
    for srv in policy.servers.values():
        if srv.shadow_expired():
            print(f"Warning: [{srv.name}] shadow_until={srv.shadow_until} has expired -> running enforce")
    print(f"OK: {len(policy.servers)} server(s), policy hash {policy.policy_hash[:12]}")
    return 0


def _cmd_policy_explain(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    v = policy.decide(args.server, args.tool)
    print(f"{v.server}/{v.tool}:")
    print(f"  decision         : {v.decision.value}")
    print(f"  class            : {v.tool_class.value}")
    print(f"  untrusted_output : {v.untrusted_output}")
    if v.approval:
        print(f"  required_role    : {v.approval}")
    print(f"  matched          : {', '.join(v.matched) or '(none)'}")
    print(f"  reason           : {v.reason}")
    return 0


def _cmd_policy_replay(args: argparse.Namespace) -> int:
    from dw_core.onboarding import replay_policy

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    ledger = _open_ledger(args.ledger)
    try:
        report = replay_policy(policy, ledger)
    finally:
        ledger.close()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"Replayed {report['total_calls']} recorded call(s) against {args.policy}")
        print(
            f"  coverage  : {report['distinct_tools_replayed']} distinct tool(s) replayed; "
            f"{len(report['unseen_policy_rules'])}/{report['explicit_policy_rules']} explicit rule(s) unseen in ledger"
        )
        print(f"  decisions : {report['new_decisions']}")
        print(f"  deltas    : {report['delta_count']} call(s) changed decision")
        if report["total_calls"] == 0:
            print("  note      : ledger contains 0 recorded calls; no historical evidence available")
        elif report["unseen_policy_rules"]:
            print(f"  unseen    : {', '.join(report['unseen_policy_rules'][:15])}")
        for d in report["deltas"][:20]:
            print(f"    - seq={d['seq']} {d['server']}/{d['tool']}: {d['old_decision']} -> {d['new_decision']}")
    return 0


def _cmd_tools(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    ledger = _open_ledger(args.ledger)
    gw = Gateway(policy, ledger, write_registry=False)
    try:
        gw.start()
        for w in gw.warnings:
            print(f"Warning: {w}", file=sys.stderr)
        for pub, t in sorted(gw.tools.items()):
            v = policy.decide(t.server, t.tool)
            st = gw.states[pub]
            status = "PINNED" if st.usable else "QUARANTINED"
            print(f"{pub:40s} class={v.tool_class.value:11s} decision={v.decision.value:8s} {status}")
    except (GuardUnavailableError, UpstreamError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        gw.close()
        ledger.close()
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        g = load_guard()
        policy = load_policy(args.policy)
        ledger = _open_ledger(args.ledger)
    except (GuardUnavailableError, PolicyError, sqlite3.OperationalError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    hooks = load_hooks()
    try:
        gw = Gateway(policy, ledger, operator=args.operator, hooks=hooks)
        gw.start()
    except (UpstreamError, sqlite3.OperationalError) as exc:
        ledger.close()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, sqlite3.OperationalError) else 1
    for w in gw.warnings:
        print(f"dwcore: {w}", file=sys.stderr)
    try:
        return int(
            g.serve_stdio(
                gw.app,
                client_id=args.client,
                route_scope=SCOPE,
                response_mode=args.response_mode,
                max_workers=args.workers,
            )
        )
    finally:
        gw.close()
        ledger.close()


def _cmd_server(args: argparse.Namespace) -> int:
    try:
        g = load_guard()
        policy = load_policy(args.policy)
        tokens_p = Path(args.tokens).expanduser()
        if not tokens_p.exists():
            print(f"ERROR: token store not found: {tokens_p}", file=sys.stderr)
            return 2
        if tokens_p.stat().st_mode & 0o077:
            print(f"ERROR: token store {tokens_p} must have 0600 permissions", file=sys.stderr)
            return 2
        auth = g.ScopedBearerAuth(tokens_p)
        ssl_ctx = (
            g.build_tls_context(args.certfile, args.keyfile)
            if args.certfile and args.keyfile
            else None
        )
    except (GuardUnavailableError, PolicyError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if (args.certfile is None) != (args.keyfile is None):
        print("ERROR: --certfile and --keyfile must be provided together", file=sys.stderr)
        return 2
    max_concurrency = getattr(args, "max_concurrency", None)
    max_connections_per_ip = getattr(args, "max_connections_per_ip", None)
    if max_concurrency is not None and max_concurrency < 1:
        print("ERROR: --max-concurrency must be >= 1", file=sys.stderr)
        return 2
    if max_connections_per_ip is not None and max_connections_per_ip < 1:
        print("ERROR: --max-connections-per-ip must be >= 1", file=sys.stderr)
        return 2
    if args.host not in ("127.0.0.1", "::1", "localhost") and ssl_ctx is None and not args.behind_https:
        print("ERROR: non-loopback bind requires --certfile/--keyfile or --behind-https", file=sys.stderr)
        return 2

    try:
        ledger = _open_ledger(args.ledger)
    except (sqlite3.OperationalError, OSError) as exc:
        print(f"ERROR: ledger unavailable: {exc}", file=sys.stderr)
        return 2
    hooks = load_hooks()
    try:
        gw = Gateway(policy, ledger, operator=args.operator, hooks=hooks)
        gw.start()
    except (UpstreamError, sqlite3.OperationalError) as exc:
        ledger.close()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, sqlite3.OperationalError) else 1
    for w in gw.warnings:
        print(f"dwcore: {w}", file=sys.stderr)

    proxies = [p.strip() for p in args.trusted_proxies.split(",") if p.strip()]
    metrics_port = args.metrics_port if args.metrics_port > 0 else None
    srv_kwargs: dict[str, Any] = {}
    if max_concurrency is not None:
        srv_kwargs["max_concurrency"] = max_concurrency
    if max_connections_per_ip is not None:
        srv_kwargs["max_connections_per_ip"] = max_connections_per_ip
    try:
        mcp_srv, metrics_srv = g.create_http_servers(
            gw.app,
            auth=auth,
            host=args.host,
            port=args.port,
            metrics_host=args.metrics_host if metrics_port else None,
            metrics_port=metrics_port,
            ssl_context=ssl_ctx,
            trusted_proxies=proxies,
            **srv_kwargs,
        )
    except ValueError as exc:
        gw.close()
        ledger.close()
        print(f"ERROR: invalid --trusted-proxies: {exc}", file=sys.stderr)
        return 2
    scheme = "https" if ssl_ctx else "http"
    print(f"dwcore HTTP MCP listening on {scheme}://{args.host}:{mcp_srv.server_port}/mcp", file=sys.stderr)
    stop_ev = threading.Event()
    if metrics_srv is not None:
        threading.Thread(target=metrics_srv.serve_forever, daemon=True, name="dw-metrics").start()

    def _sig(_signum: int, _frame: Any) -> None:
        stop_ev.set()
        threading.Thread(target=mcp_srv.shutdown, daemon=True).start()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
    try:
        mcp_srv.serve_forever()
    finally:
        mcp_srv.server_close()
        if metrics_srv is not None:
            metrics_srv.shutdown()
            metrics_srv.server_close()
        gw.close()
        ledger.close()
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    from dw_core.onboarding import build_wrap_policy

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("ERROR: missing upstream command after `--`", file=sys.stderr)
        return 2
    try:
        g = load_guard()
        policy = build_wrap_policy(
            cmd,
            name=args.name,
            mode=args.mode,
            shadow_days=args.shadow_days,
        )
    except (GuardUnavailableError, PolicyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        ledger = _open_ledger(args.ledger)
    except (sqlite3.OperationalError, OSError) as exc:
        print(f"ERROR: ledger unavailable: {exc}", file=sys.stderr)
        return 2
    hooks = load_hooks()
    try:
        gw = Gateway(policy, ledger, operator=args.operator, hooks=hooks)
        gw.start()
    except (UpstreamError, sqlite3.OperationalError) as exc:
        ledger.close()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, sqlite3.OperationalError) else 1
    for w in gw.warnings:
        print(f"dwcore wrap: {w}", file=sys.stderr)
    try:
        return int(
            g.serve_stdio(
                gw.app,
                client_id=args.client,
                route_scope=SCOPE,
                response_mode=args.response_mode,
                max_workers=args.workers,
            )
        )
    finally:
        gw.close()
        ledger.close()


def _cmd_init(args: argparse.Namespace) -> int:
    from dw_core.onboarding import default_client_config_path, import_mcp_config

    if args.from_file:
        cfg_path = Path(args.from_file).expanduser()
    elif args.from_claude:
        cfg_path = default_client_config_path("claude")
    elif args.from_cursor:
        cfg_path = default_client_config_path("cursor")
    else:
        print("ERROR: specify --from-claude, --from-cursor, or --from-file <path>", file=sys.stderr)
        return 2
    try:
        toml_text = import_mcp_config(cfg_path, mode=args.mode, shadow_days=args.shadow_days)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.out == "-":
        sys.stdout.write(toml_text)
    else:
        out_p = Path(args.out).expanduser()
        out_p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        out_p.write_text(toml_text, encoding="utf-8")
        print(f"Wrote policy to {out_p}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    from dw_core.onboarding import check_deployment

    issues, notes = check_deployment(
        args.policy,
        ledger_path=args.ledger,
        tokens_path=args.tokens,
        accounts_path=args.accounts,
        mode=args.mode,
        behind_https=args.behind_https,
        trusted_proxies=args.trusted_proxies,
    )
    for n in notes:
        print(f"OK   : {n}")
    for i in issues:
        print(f"FAIL : {i}", file=sys.stderr)
    return 2 if issues else 0


def _cmd_token(args: argparse.Namespace) -> int:
    from dw_core.onboarding import create_token, list_tokens, revoke_token

    try:
        if args.token_cmd == "create":
            scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
            token = create_token(args.tokens, args.client_id, scopes=scopes, response_mode=args.response_mode)
            print(token)
            return 0
        if args.token_cmd == "list":
            rows = list_tokens(args.tokens)
            for r in rows:
                print(f"{r['client_id']:24s} scopes={','.join(r['scopes'])} hash={r['sha256_prefix']}")
            return 0
        if args.token_cmd == "revoke":
            removed = revoke_token(args.tokens, args.client_id)
            print("Revoked" if removed else "Not found")
            return 0 if removed else 1
    except (ValueError, OSError, GuardUnavailableError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


def _cmd_registry(args: argparse.Namespace) -> int:
    ledger = _open_ledger(args.ledger)
    reg = Registry(ledger)
    try:
        if args.reg_cmd == "list":
            rows = reg.list_tools(args.server)
            for r in rows:
                flag = "PINNED     " if r["status"] == PINNED else "QUARANTINED"
                h = (r["seen_hash"] or "")[:12]
                print(f"{r['server']}/{r['tool']:30s} {flag} {h}  {r['reason']}")
            return 0
        if args.reg_cmd == "show":
            row = reg.get_tool(args.server, args.tool)
            if not row:
                print(f"Tool not found in registry: {args.server}/{args.tool}", file=sys.stderr)
                return 1
            print(json.dumps(row, indent=2, default=str))
            return 0
        if args.reg_cmd == "approve":
            by = args.by or getpass.getuser()
            names = reg.approve(args.server, args.tool, by, expected_hash=args.hash)
            if not names:
                print("No quarantined tools matched.")
                return 1
            print(f"Pinned {len(names)} tool(s): {', '.join(names)}")
            return 0
        if args.reg_cmd == "import-legacy":
            from dw_core.onboarding import import_legacy_definitions

            ledger.close()
            summary = import_legacy_definitions(args.legacy_db, args.ledger)
            print(
                f"Imported {summary['imported']} definition(s) "
                f"({summary['pinned']} pinned, {summary['quarantined']} quarantined)"
            )
            if summary["legacy_unexpired_pending_requests"] or summary["legacy_unexpired_approved_unconsumed_requests"]:
                print(
                    f"Warning: {summary['legacy_unexpired_pending_requests']} pending and "
                    f"{summary['legacy_unexpired_approved_unconsumed_requests']} approved-unconsumed request(s) remain "
                    f"unexpired in {args.legacy_db}; drain or deny them before deactivating v0.0.1.",
                    file=sys.stderr,
                )
            return 0
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    finally:
        ledger.close()
    return 2


def _cmd_requests(args: argparse.Namespace) -> int:
    ledger = _open_ledger(args.ledger)
    try:
        if args.req_cmd == "list":
            rows = ledger.pending_requests() if args.pending else ledger.recent_requests(args.limit)
            for r in rows:
                print(
                    f"{r['id']}  {r['status']:8s}  {r['server']}/{r['tool']}  "
                    f"client={r['client']}  class={r['tool_class']}"
                )
            return 0
        if args.req_cmd == "show":
            r = ledger.get_request(args.id)
            if not r:
                print(f"Unknown request: {args.id}", file=sys.stderr)
                return 1
            print(json.dumps(r, indent=2, default=str))
            return 0
        if args.req_cmd in ("approve", "deny"):
            by = args.by or getpass.getuser()
            policy_allow = False
            if getattr(args, "policy", None):
                try:
                    policy_allow = load_policy(args.policy).allow_self_approval
                except PolicyError as exc:
                    print(f"ERROR: {exc}", file=sys.stderr)
                    return 2
            d = ledger.decide(
                args.id,
                approved=(args.req_cmd == "approve"),
                by=by,
                reason=args.reason,
                allow_self_approval=bool(args.allow_self_approval or policy_allow),
            )
            print(f"{d['id']} -> {d['status']} by {d['decided_by']}")
            return 0
    except RequestError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    finally:
        ledger.close()
    return 2


def _cmd_approve_ui(args: argparse.Namespace) -> int:
    if args.ui_cmd == "account":
        roles = [r.strip() for r in args.roles.split(",") if r.strip()]
        pw = os.environ.get("DW_APPROVE_PASSWORD") or getpass.getpass("Password (min 12 chars): ")
        if not os.environ.get("DW_APPROVE_PASSWORD"):
            pw2 = getpass.getpass("Confirm password: ")
            if pw != pw2:
                print("ERROR: passwords do not match", file=sys.stderr)
                return 2
        try:
            write_account(args.accounts, args.name, roles, pw)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"Account '{args.name}' saved in {args.accounts}")
        return 0

    if args.ui_cmd == "run":
        if (args.certfile is None) != (args.keyfile is None):
            print("ERROR: --certfile and --keyfile must be provided together", file=sys.stderr)
            return 2
        if args.host not in ("127.0.0.1", "::1", "localhost") and not (args.certfile or args.behind_https):
            print("ERROR: non-loopback bind requires --certfile/--keyfile or --behind-https", file=sys.stderr)
            return 2
        try:
            ledger = _open_ledger(args.ledger)
        except (sqlite3.OperationalError, OSError) as exc:
            print(f"ERROR: ledger unavailable: {exc}", file=sys.stderr)
            return 2
        proxies = [p.strip() for p in args.trusted_proxies.split(",") if p.strip()]
        policy_allow = False
        if getattr(args, "policy", None):
            try:
                policy_allow = load_policy(args.policy).allow_self_approval
            except PolicyError as exc:
                ledger.close()
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
        try:
            srv = create_server(
                ledger,
                args.accounts,
                host=args.host,
                port=args.port,
                behind_https=args.behind_https,
                certfile=args.certfile,
                keyfile=args.keyfile,
                trusted_proxies=proxies,
                allow_self_approval=bool(args.allow_self_approval or policy_allow),
            )
        except ValueError as exc:
            ledger.close()
            print(f"ERROR: invalid --trusted-proxies: {exc}", file=sys.stderr)
            return 2
        notifier_loop: NotifyLoop | None = None
        if args.webhook_url:
            secret = (
                _read_secret_file(args.webhook_secret_file, label="webhook secret")
                if args.webhook_secret_file
                else None
            )
            notifier = WebhookNotifier(args.webhook_url, hmac_secret=secret)
            pub = args.public_url or f"https://{args.host}:{srv.server_port}"
            notifier_loop = NotifyLoop(ledger, notifier.send, pub).start()
        scheme = "https" if args.certfile else "http"
        gv = guard_version() or "unknown"
        ui_inst = secrets.token_hex(4)
        try:
            ledger.append_event(
                event_type="approve_ui_started",
                client=f"pid:{os.getpid()}",
                server="dw-approve-ui",
                tool=ui_inst,
                tool_class="system",
                decision="allow",
                status="started",
                reason=f"dw_core={__version__} dw_mcp_guard={gv} instance={ui_inst} pid={os.getpid()}",
                fingerprint="",
                arg_keys=[],
                policy_hash="",
            )
        except sqlite3.OperationalError as exc:
            if notifier_loop:
                notifier_loop.stop()
            srv.server_close()
            ledger.close()
            print(f"ERROR: ledger unavailable: {exc}", file=sys.stderr)
            return 2
        print(
            f"dw-approve-ui started: dw_core={__version__} dw_mcp_guard={gv} instance={ui_inst} "
            f"pid={os.getpid()} listening={scheme}://{args.host}:{srv.server_port}/",
            file=sys.stderr,
        )
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if notifier_loop is not None:
                notifier_loop.stop()
            srv.server_close()
            ledger.close()
        return 0
    return 2


def _cmd_audit(args: argparse.Namespace) -> int:
    ledger = _open_ledger(args.ledger)
    try:
        if args.audit_cmd == "list":
            for r in ledger.recent_events(args.limit):
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
                print(
                    f"#{r['seq']:<5d} {ts} {r['event_type']:16s} {r['status']:14s} "
                    f"{r['server']}/{r['tool']} client={r['client']}"
                )
            return 0
        if args.audit_cmd == "summary":
            print(json.dumps(ledger.summary(), indent=2))
            return 0
        if args.audit_cmd == "export":
            sys.stdout.write(ledger.export_jsonl())
            return 0
        if args.audit_cmd == "verify":
            ok, msg = ledger.verify_chain(anchor_seq=args.anchor_seq, anchor_hash=args.anchor_hash)
            print(f"{'OK' if ok else 'CORRUPTED'}: {msg}")
            return 0 if ok else 2
    finally:
        ledger.close()
    return 2


def _cmd_notify_test(args: argparse.Namespace) -> int:
    try:
        secret = (
            _read_secret_file(args.webhook_secret_file, label="webhook secret")
            if args.webhook_secret_file
            else None
        )
        notifier = WebhookNotifier(
            args.webhook_url, hmac_secret=secret, allow_insecure_loopback=args.allow_insecure_loopback,
        )
        notifier.send({
            "event": "test",
            "url": args.public_url or "https://127.0.0.1:8770/",
            "text": "DW Core webhook test",
        })
    except (NotificationError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print("OK: webhook accepted test notification")
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dwcore", description="DW Core security gateway for MCP")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("version", help="Print DW Core and dw-mcp-guard versions").set_defaults(fn=_cmd_version)

    pol = sub.add_parser("policy", help="Validate, explain, or replay policies")
    psub = pol.add_subparsers(dest="policy_cmd", required=True)
    pc = psub.add_parser("check", help="Validate a TOML policy")
    pc.add_argument("policy")
    pc.set_defaults(fn=_cmd_policy_check)

    pe = psub.add_parser("explain", help="Explain the verdict for <server> <tool>")
    pe.add_argument("policy")
    pe.add_argument("server")
    pe.add_argument("tool")
    pe.set_defaults(fn=_cmd_policy_explain)

    pr = psub.add_parser("replay", help="Offline replay of recorded calls against a candidate policy")
    pr.add_argument("policy")
    pr.add_argument("--ledger", default=str(_default_ledger()))
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(fn=_cmd_policy_replay)

    tl = sub.add_parser("tools", help="Connect to upstream servers and list catalog verdicts")
    tl.add_argument("policy")
    tl.add_argument("--ledger", default=str(_default_ledger()))
    tl.set_defaults(fn=_cmd_tools)

    sv = sub.add_parser("serve", help="Run the stdio MCP gateway")
    sv.add_argument("policy")
    sv.add_argument("--ledger", default=str(_default_ledger()))
    sv.add_argument("--client", default="stdio-local")
    sv.add_argument("--operator", default="the administrator")
    sv.add_argument("--response-mode", choices=["text-only", "dual"], default="text-only")
    sv.add_argument("--workers", type=int, default=4)
    sv.set_defaults(fn=_cmd_serve)

    hs = sub.add_parser("server", help="Run the authenticated Streamable HTTP/HTTPS MCP gateway")
    hs.add_argument("policy")
    hs.add_argument("--tokens", required=True)
    hs.add_argument("--host", default="127.0.0.1")
    hs.add_argument("--port", type=int, default=8765)
    hs.add_argument("--metrics-host", default="127.0.0.1")
    hs.add_argument("--metrics-port", type=int, default=0)
    hs.add_argument("--certfile")
    hs.add_argument("--keyfile")
    hs.add_argument("--behind-https", action="store_true")
    hs.add_argument("--trusted-proxies", default="")
    hs.add_argument("--ledger", default=str(_default_ledger()))
    hs.add_argument("--operator", default="the administrator")
    hs.add_argument("--max-concurrency", type=int, default=SERVER_MAX_CONCURRENCY,
                    help=f"Max concurrent in-flight HTTP MCP executions (default {SERVER_MAX_CONCURRENCY})")
    hs.add_argument("--max-connections-per-ip", type=int, default=SERVER_MAX_CONNECTIONS_PER_IP,
                    help=f"Max simultaneous HTTP connections per client IP (default {SERVER_MAX_CONNECTIONS_PER_IP})")
    hs.set_defaults(fn=_cmd_server)

    wr = sub.add_parser("wrap", help="Zero-config stdio wrapper around a single MCP command")
    wr.add_argument("--name", default="wrapped")
    wr.add_argument("--mode", choices=["shadow", "enforce"], default="shadow")
    wr.add_argument("--shadow-days", type=int, default=7)
    wr.add_argument("--ledger", default=str(_default_ledger()))
    wr.add_argument("--client", default="stdio-local")
    wr.add_argument("--operator", default="the administrator")
    wr.add_argument("--response-mode", choices=["text-only", "dual"], default="text-only")
    wr.add_argument("--workers", type=int, default=4)
    wr.add_argument("command", nargs=argparse.REMAINDER)
    wr.set_defaults(fn=_cmd_wrap)

    ini = sub.add_parser("init", help="Generate a TOML policy from Claude or Cursor MCP JSON config")
    ini.add_argument("--from-claude", action="store_true")
    ini.add_argument("--from-cursor", action="store_true")
    ini.add_argument("--from-file")
    ini.add_argument("--out", default="policy.toml")
    ini.add_argument("--mode", choices=["shadow", "enforce"], default="shadow")
    ini.add_argument("--shadow-days", type=int, default=7)
    ini.set_defaults(fn=_cmd_init)

    chk = sub.add_parser("check", help="Run pre-flight deployment, security, and integrity checks")
    chk.add_argument("policy")
    chk.add_argument("--ledger", default=str(_default_ledger()))
    chk.add_argument("--tokens")
    chk.add_argument("--accounts")
    chk.add_argument("--mode", choices=["wrap", "serve", "server"])
    chk.add_argument("--behind-https", action="store_true")
    chk.add_argument("--trusted-proxies", default="")
    chk.set_defaults(fn=_cmd_check)

    tok = sub.add_parser("token", help="Manage Bearer client tokens")
    tsub = tok.add_subparsers(dest="token_cmd", required=True)
    tc = tsub.add_parser("create")
    tc.add_argument("client_id")
    tc.add_argument("--tokens", default=str(_default_tokens()))
    tc.add_argument("--scopes", default="mcp")
    tc.add_argument("--response-mode", choices=["text-only", "dual"], default="text-only")
    tc.set_defaults(fn=_cmd_token)
    tlst = tsub.add_parser("list")
    tlst.add_argument("--tokens", default=str(_default_tokens()))
    tlst.set_defaults(fn=_cmd_token)
    trv = tsub.add_parser("revoke")
    trv.add_argument("client_id")
    trv.add_argument("--tokens", default=str(_default_tokens()))
    trv.set_defaults(fn=_cmd_token)

    reg = sub.add_parser("registry", help="Inspect or approve pinned upstream tool definitions")
    rsub = reg.add_subparsers(dest="reg_cmd", required=True)
    rl = rsub.add_parser("list")
    rl.add_argument("server", nargs="?")
    rl.add_argument("--ledger", default=str(_default_ledger()))
    rl.set_defaults(fn=_cmd_registry)
    rs = rsub.add_parser("show")
    rs.add_argument("server")
    rs.add_argument("tool")
    rs.add_argument("--ledger", default=str(_default_ledger()))
    rs.set_defaults(fn=_cmd_registry)
    ra = rsub.add_parser("approve")
    ra.add_argument("server")
    ra.add_argument("tool", nargs="?")
    ra.add_argument("--hash")
    ra.add_argument("--by")
    ra.add_argument("--ledger", default=str(_default_ledger()))
    ra.set_defaults(fn=_cmd_registry)
    ri = rsub.add_parser("import-legacy", help="Import pinned definitions from legacy v0.0.1 journal.sqlite3")
    ri.add_argument("legacy_db")
    ri.add_argument("--ledger", default=str(_default_ledger()))
    ri.set_defaults(fn=_cmd_registry)

    req = sub.add_parser("requests", help="Inspect or decide HITL approval requests")
    qsub = req.add_subparsers(dest="req_cmd", required=True)
    ql = qsub.add_parser("list")
    ql.add_argument("--pending", action="store_true")
    ql.add_argument("--limit", type=int, default=20)
    ql.add_argument("--ledger", default=str(_default_ledger()))
    ql.set_defaults(fn=_cmd_requests)
    qs = qsub.add_parser("show")
    qs.add_argument("id")
    qs.add_argument("--ledger", default=str(_default_ledger()))
    qs.set_defaults(fn=_cmd_requests)
    for verb in ("approve", "deny"):
        qa = qsub.add_parser(verb)
        qa.add_argument("id")
        qa.add_argument("--by")
        qa.add_argument("--reason", default="")
        qa.add_argument("--allow-self-approval", action="store_true")
        qa.add_argument("--policy")
        qa.add_argument("--ledger", default=str(_default_ledger()))
        qa.set_defaults(fn=_cmd_requests)

    ui = sub.add_parser("approve-ui", help="DW Approve web UI and local account management")
    usub = ui.add_subparsers(dest="ui_cmd", required=True)
    ua = usub.add_parser("account")
    ua.add_argument("name")
    ua.add_argument("--roles", default="admin")
    ua.add_argument("--accounts", default=str(_default_accounts()))
    ua.set_defaults(fn=_cmd_approve_ui)
    ur = usub.add_parser("run")
    ur.add_argument("--ledger", default=str(_default_ledger()))
    ur.add_argument("--accounts", default=str(_default_accounts()))
    ur.add_argument("--host", default="127.0.0.1")
    ur.add_argument("--port", type=int, default=8770)
    ur.add_argument("--certfile")
    ur.add_argument("--keyfile")
    ur.add_argument("--behind-https", action="store_true")
    ur.add_argument("--trusted-proxies", default="")
    ur.add_argument("--allow-self-approval", action="store_true")
    ur.add_argument("--policy")
    ur.add_argument("--webhook-url")
    ur.add_argument("--webhook-secret-file")
    ur.add_argument("--public-url")
    ur.set_defaults(fn=_cmd_approve_ui)

    au = sub.add_parser("audit", help="Inspect, verify, or export the hash-chained audit ledger")
    asub = au.add_subparsers(dest="audit_cmd", required=True)
    al = asub.add_parser("list")
    al.add_argument("--limit", type=int, default=20)
    al.add_argument("--ledger", default=str(_default_ledger()))
    al.set_defaults(fn=_cmd_audit)
    asum = asub.add_parser("summary")
    asum.add_argument("--ledger", default=str(_default_ledger()))
    asum.set_defaults(fn=_cmd_audit)
    aex = asub.add_parser("export")
    aex.add_argument("--ledger", default=str(_default_ledger()))
    aex.set_defaults(fn=_cmd_audit)
    aver = asub.add_parser("verify")
    aver.add_argument("--anchor-seq", type=int)
    aver.add_argument("--anchor-hash")
    aver.add_argument("--ledger", default=str(_default_ledger()))
    aver.set_defaults(fn=_cmd_audit)

    nt = sub.add_parser("notify", help="Webhook notification utilities")
    nsub = nt.add_subparsers(dest="notify_cmd", required=True)
    ntest = nsub.add_parser("test")
    ntest.add_argument("--webhook-url", required=True)
    ntest.add_argument("--webhook-secret-file")
    ntest.add_argument("--public-url")
    ntest.add_argument("--allow-insecure-loopback", action="store_true")
    ntest.set_defaults(fn=_cmd_notify_test)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.fn(args))
