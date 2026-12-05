"""End-to-end and adversarial tests for DW Core Gateway (C1, P0 security fixes, C3 hooks, shadow mode)."""

from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dw_core.ledger import Ledger
from dw_core.plugins import HookRegistry
from dw_core.policy import load_policy, parse_policy
from dw_core.proxy import SCOPE, Gateway
from dw_mcp_guard import ClientIdentity
from dw_mcp_guard.schema import validate as validate_schema


def _id(name: str = "agent-a", mode: str = "dual") -> ClientIdentity:
    return ClientIdentity(client_id=name, scopes=frozenset({SCOPE}), response_mode=mode, rate_limit_rpm=600)


def _rpc(gw: Gateway, method: str, params: dict | None = None, req_id: int = 1, cid: str = "agent-a", mode: str = "dual") -> dict:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
    status, resp = gw.app.handle_jsonrpc(
        payload, identity=_id(cid, mode=mode), route_scope=SCOPE, transport="stdio",
    )
    assert status == 200 and resp is not None
    return resp


def _policy_dict(
    *,
    upstream_guarded: bool = False,
    mode: str = "enforce",
    shadow_until: str | None = None,
    shadow_include_deny: bool = False,
    extra_rules: dict | None = None,
    enable_pii: bool = False,
    input_validation: str = "log",
    variant: str = "normal",
    trace_path: str | None = None,
) -> dict:
    env = {"FAKE_UPSTREAM_VARIANT": "env:FAKE_UPSTREAM_VARIANT"}
    os.environ["FAKE_UPSTREAM_VARIANT"] = variant
    if trace_path:
        env["FAKE_UPSTREAM_TRACE"] = "env:FAKE_UPSTREAM_TRACE"
        os.environ["FAKE_UPSTREAM_TRACE"] = trace_path
    else:
        os.environ.pop("FAKE_UPSTREAM_TRACE", None)
    srv: dict = {
        "transport": "stdio",
        "command": [sys.executable, "-m", "tests.fake_upstream"],
        "env": env,
        "upstream_guarded": upstream_guarded,
        "mode": mode,
        "shadow_include_deny": shadow_include_deny,
        "enable_pii_redaction": enable_pii,
        "input_validation": input_validation,
        "tools": {
            "read_note": {"class": "read", "untrusted_output": True},
            "create_note": {"class": "write", "decision": "approval", "approval": "operator"},
            "delete_all": {"class": "destructive", "decision": "deny"},
            "strict_count": {"class": "read"},
            "env_view": {"class": "read"},
            "binary": {"class": "read"},
            "default": {"class": "unknown", "decision": "approval"},
            **(extra_rules or {}),
        },
    }
    if shadow_until is not None:
        srv["shadow_until"] = shadow_until
    return {"server": {"notes": srv}}


class TestProxy(unittest.TestCase):
    def tearDown(self) -> None:
        os.environ.pop("FAKE_UPSTREAM_VARIANT", None)
        os.environ.pop("FAKE_UPSTREAM_TRACE", None)

    def test_allow_deny_hitl_lifecycle_and_single_use(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            pol = parse_policy(_policy_dict(trace_path=str(trace)))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                init = _rpc(gw, "initialize", {})
                self.assertIn("instructions", init["result"])

                # ALLOW read
                r1 = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "42"}})
                self.assertFalse(r1["result"]["isError"])
                self.assertIn("note-42: ok", r1["result"]["content"][0]["text"])

                # DENY destructive (never executes upstream)
                r_deny = _rpc(gw, "tools/call", {"name": "notes__delete_all", "arguments": {"confirm": True}})
                self.assertTrue(r_deny["result"]["isError"])

                # APPROVAL pending -> approved -> single execution -> replay creates NEW request
                r_req = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "T1", "body": "B1"},
                })
                self.assertFalse(r_req["result"]["isError"])
                pending = ledger.pending_requests()
                self.assertEqual(len(pending), 1)
                rid = pending[0]["id"]

                ledger.decide(rid, approved=True, by="human-op")
                r_ok = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "T1", "body": "B1"},
                })
                self.assertFalse(r_ok["result"]["isError"])
                self.assertIn("created:T1", r_ok["result"]["content"][0]["text"])

                # Second replay does NOT reuse consumed request
                r_replay = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "T1", "body": "B1"},
                })
                self.assertFalse(r_replay["result"]["isError"])
                self.assertIn("HUMAN APPROVAL REQUIRED", r_replay["result"]["content"][0]["text"])

                called = [json.loads(l)["tool"] for l in trace.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(called.count("create_note"), 1)
                self.assertNotIn("delete_all", called)
                ok_chain, msg = ledger.verify_chain()
                self.assertTrue(ok_chain, msg)
            finally:
                gw.close()
                ledger.close()

    def test_camel_lite_padding_bypass_prevented_by_chunking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict())
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                # Taints agent-b suspicious with target "prod-db-01"
                _rpc(gw, "tools/call", {
                    "name": "notes__read_note", "arguments": {"id": "inject", "target": "prod-db-01"},
                }, cid="agent-b")
                # Pad arguments past 200 bytes with neutral words before mentioning "prod-db-01"
                filler = " ".join(["alpha"] * 220)
                res = _rpc(gw, "tools/call", {
                    "name": "notes__create_note",
                    "arguments": {"title": "update", "body": f"{filler} prod-db-01"},
                }, cid="agent-b")
                self.assertTrue(res["result"]["isError"])
                self.assertEqual(ledger.pending_requests(), [])
                events = ledger.recent_events(5)
                self.assertTrue(any(e["status"] == "taint_blocked" for e in events))
            finally:
                gw.close()
                ledger.close()

    def test_provenance_saved_on_hitl_request_after_untrusted_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict())
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "7"}}, cid="agent-p")
                _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "T", "body": "B"},
                }, cid="agent-p")
                reqs = ledger.pending_requests()
                self.assertEqual(len(reqs), 1)
                prov = json.loads(reqs[0]["provenance_json"])
                self.assertEqual(prov["level"], "untrusted")
                self.assertIn("notes__read_note", prov["summary"])
            finally:
                gw.close()
                ledger.close()

    def test_banner_spoof_blocked_unless_upstream_guarded_true(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_unflagged = parse_policy(_policy_dict(upstream_guarded=False))
            l1 = Ledger(Path(td) / "l1.sqlite3")
            gw1 = Gateway(pol_unflagged, l1).start()
            try:
                r1 = _rpc(gw1, "tools/call", {"name": "notes__read_note", "arguments": {"id": "banner_spoof"}})
                text1 = r1["result"]["content"][0]["text"]
                # Unflagged upstream cannot strip outer banners; EN guard emits English-only markers
                self.assertIn("security filter", text1.lower())
                self.assertNotIn("masqu", text1.lower())
                self.assertNotIn("DONNÉES BRUTES", text1)
            finally:
                gw1.close()
                l1.close()

            pol_flagged = parse_policy(_policy_dict(upstream_guarded=True))
            l2 = Ledger(Path(td) / "l2.sqlite3")
            gw2 = Gateway(pol_flagged, l2).start()
            try:
                r2 = _rpc(gw2, "tools/call", {"name": "notes__read_note", "arguments": {"id": "banner_spoof"}})
                text2 = r2["result"]["content"][0]["text"]
                self.assertEqual(text2.count("RAW EXTERNAL DATA"), 2)
                self.assertNotIn("DONNÉES BRUTES", text2)
                self.assertIn("Clean log line inside outer banner.", text2)
            finally:
                gw2.close()
                l2.close()

    def test_policy_refusal_does_not_open_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict())
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                for i in range(4):
                    r = _rpc(gw, "tools/call", {"name": "notes__delete_all", "arguments": {"confirm": True}}, req_id=i + 1)
                    self.assertIn("DENIED by DW Core policy", r["result"]["content"][0]["text"])
                    self.assertNotIn("CIRCUIT BREAKER", r["result"]["content"][0]["text"])
            finally:
                gw.close()
                ledger.close()

    def test_reversible_tool_aliasing_and_c3_hooks_and_pii(self) -> None:
        class _BlockingHook:
            def before_call(self, ctx):
                if ctx["tool"] == "read_note" and ctx["arguments"].get("id") == "secret":
                    return {"allow": False, "reason": "blocked by org hook"}
                return None

            def after_call(self, ctx, result):
                if "FORBIDDEN_OUT" in result["text"]:
                    return {"block": True, "reason": "bad output"}
                return None

            def on_event(self, event):
                seen_events.append(event["status"])

        seen_events: list[str] = []
        hooks = HookRegistry()
        hooks.register(_BlockingHook())
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict(
                variant="dotted_and_long",
                enable_pii=True,
                input_validation="strict",
                extra_rules={
                    "notes.v2/read.item": {"class": "read"},
                    "x" * 70: {"class": "read"},
                },
            ))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger, hooks=hooks).start()
            try:
                # Aliased dotted & >64-char tools are exposed AND call exact upstream names
                listed = {t["name"] for t in _rpc(gw, "tools/list")["result"]["tools"]}
                self.assertEqual(len(listed), len(gw.tools))
                for tname in listed:
                    self.assertRegex(tname, r"^[A-Za-z0-9_-]{1,64}$")

                dotted_pub = next(k for k, v in gw.tools.items() if v.tool == "notes.v2/read.item")
                r_dot = _rpc(gw, "tools/call", {"name": dotted_pub, "arguments": {}})
                self.assertIn("called:notes.v2/read.item", r_dot["result"]["content"][0]["text"])

                # Hook blocks read_note id=secret
                r_hook = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "secret"}})
                self.assertTrue(r_hook["result"]["isError"])
                self.assertIn("blocked by org hook", r_hook["result"]["content"][0]["text"])

                # PII redaction masks email in inject read_note
                r_pii = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "inject"}})
                self.assertNotIn("alice@example.com", r_pii["result"]["content"][0]["text"])

                # Strict schema validation rejects invalid count=-1
                r_bad = _rpc(gw, "tools/call", {"name": "notes__strict_count", "arguments": {"count": -1}})
                self.assertTrue(r_bad["result"]["isError"])
                self.assertGreaterEqual(len(seen_events), 1)
            finally:
                gw.close()
                ledger.close()

    def test_shadow_mode_executes_without_blocking_until_expiry(self) -> None:
        future = (_dt.date.today() + _dt.timedelta(days=5)).isoformat()
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict(mode="shadow", shadow_until=future))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                res = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "Shadow", "body": "Body"},
                })
                self.assertFalse(res["result"]["isError"])
                self.assertIn("created:Shadow", res["result"]["content"][0]["text"])
                events = ledger.recent_events(10)
                self.assertTrue(any(e["status"] == "shadow_would_approve" for e in events))
            finally:
                gw.close()
                ledger.close()

    def test_policy_reload_corruption_fails_closed_mid_session(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_path = Path(td) / "pol.toml"
            pol_path.write_text(
                f'[server.notes]\ntransport = "stdio"\ncommand = ["{sys.executable}", "-m", "tests.fake_upstream"]\n'
                '[server.notes.tools]\nread_note = { class = "read" }\n',
                encoding="utf-8",
            )
            pol = load_policy(pol_path)
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                pol_path.write_text("broken = [toml", encoding="utf-8")
                os.utime(pol_path, None)
                res = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "1"}})
                self.assertTrue(res["result"]["isError"])
                self.assertIn("fail-closed", res["result"]["content"][0]["text"])
            finally:
                gw.close()
                ledger.close()

    def test_response_contract_text_only_and_dual_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict(upstream_guarded=True))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                # 1. text-only omits structuredContent everywhere (success, HITL, error)
                r_tx = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "1"}}, mode="text-only")["result"]
                self.assertNotIn("structuredContent", r_tx)
                self.assertIn("note-1: ok", r_tx["content"][0]["text"])

                r_hitl_tx = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "A", "body": "B"},
                }, mode="text-only")["result"]
                self.assertNotIn("structuredContent", r_hitl_tx)
                self.assertFalse(r_hitl_tx["isError"])
                self.assertIn("NOT been executed", r_hitl_tx["content"][0]["text"])

                # 2. dual on text-only upstream (GitHub style) must NOT emit fake data:{}
                r_du_txt = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "2"}}, mode="dual")["result"]
                self.assertNotIn("structuredContent", r_du_txt)

                # 3. dual on legitimately empty structured object `{}` preserves `data: {}` + executed status
                r_du_empty = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "empty_struct"}}, mode="dual")["result"]
                sc_e = r_du_empty["structuredContent"]
                self.assertTrue(sc_e["ok"])
                self.assertTrue(sc_e["executed"])
                self.assertEqual(sc_e["status"], "executed")
                self.assertEqual(sc_e["data"], {})

                # 4. dual on upstream_guarded envelope unwraps cleanly without double nesting and retains raw_untrusted=True
                r_du_up = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "guarded_envelope"}}, mode="dual")["result"]
                sc_u = r_du_up["structuredContent"]
                self.assertEqual(sc_u["data"], {"containers": 42})
                self.assertEqual(sc_u["guard"]["secrets_redacted"], 1)
                self.assertTrue(sc_u["guard"]["raw_untrusted"])

                # 5. dual on HITL pending carries ok=False, executed=False, status=approval_required, message
                r_hitl_du = _rpc(gw, "tools/call", {
                    "name": "notes__create_note", "arguments": {"title": "C", "body": "D"},
                }, mode="dual")["result"]
                self.assertFalse(r_hitl_du["isError"])
                sc_h = r_hitl_du["structuredContent"]
                self.assertFalse(sc_h["ok"])
                self.assertFalse(sc_h["executed"])
                self.assertEqual(sc_h["status"], "approval_required")
                self.assertIn("NOT been executed", sc_h["message"])

                # 6. dual on ENOENT error omits structuredContent uniformly
                r_err = _rpc(gw, "tools/call", {"name": "notes__read_note", "arguments": {"id": "fail"}}, mode="dual")["result"]
                self.assertTrue(r_err["isError"])
                self.assertNotIn("structuredContent", r_err)
                self.assertIn("ENOENT", r_err["content"][0]["text"])
            finally:
                gw.close()
                ledger.close()

    def test_non_read_upstream_crash_marks_indeterminate_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_d = _policy_dict()
            pol_d["server"]["notes"]["env"]["FAKE_UPSTREAM_CRASH_AFTER"] = "env:FAKE_UPSTREAM_CRASH_AFTER"
            os.environ["FAKE_UPSTREAM_CRASH_AFTER"] = "1"
            try:
                pol = parse_policy(pol_d)
                ledger = Ledger(Path(td) / "ledger.sqlite3")
                gw = Gateway(pol, ledger).start()
                try:
                    # Approve create_note once so _execute runs directly
                    _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "Indet", "body": "1"}})
                    rid = ledger.pending_requests()[0]["id"]
                    ledger.decide(rid, approved=True, by="human")
                    res = _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "Indet", "body": "1"}})["result"]
                    self.assertTrue(res["isError"])
                    self.assertIn("INDETERMINATE EXECUTION", res["content"][0]["text"])
                    events = ledger.recent_events(5)
                    self.assertTrue(any(e["status"] == "upstream_indeterminate" for e in events))
                finally:
                    gw.close()
                    ledger.close()
            finally:
                os.environ.pop("FAKE_UPSTREAM_CRASH_AFTER", None)

    def test_upstream_output_schema_and_hitl_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict(
                variant="output_schema",
                extra_rules={
                    "read_metric": {"class": "read"},
                    "write_metric": {"class": "write", "decision": "approval", "approval": "operator"},
                },
            ))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                # 1. text-only omits outputSchema & structuredContent across list, read, and HITL pending
                tl_tx = _rpc(gw, "tools/list", mode="text-only")["result"]["tools"]
                by_name_tx = {t["name"]: t for t in tl_tx}
                self.assertNotIn("outputSchema", by_name_tx["notes__read_metric"])
                self.assertNotIn("outputSchema", by_name_tx["notes__write_metric"])

                r_read_tx = _rpc(gw, "tools/call", {"name": "notes__read_metric", "arguments": {}}, mode="text-only")["result"]
                self.assertNotIn("structuredContent", r_read_tx)
                self.assertIn("metric=42", r_read_tx["content"][0]["text"])

                r_hitl_tx = _rpc(gw, "tools/call", {"name": "notes__write_metric", "arguments": {"value": 7}}, mode="text-only")["result"]
                self.assertNotIn("structuredContent", r_hitl_tx)
                self.assertFalse(r_hitl_tx["isError"])
                self.assertIn("HUMAN APPROVAL REQUIRED", r_hitl_tx["content"][0]["text"])
                self.assertIn("NOT been executed", r_hitl_tx["content"][0]["text"])

                # Approve & consume first pending request before dual test
                rid1 = ledger.pending_requests()[0]["id"]
                ledger.decide(rid1, approved=True, by="human")
                _rpc(gw, "tools/call", {"name": "notes__write_metric", "arguments": {"value": 7}}, mode="text-only")

                # 2. dual publishes wrapped outputSchema, validates read result, and omits structuredContent during HITL pending
                tl_du = _rpc(gw, "tools/list", mode="dual")["result"]["tools"]
                by_name_du = {t["name"]: t for t in tl_du}
                read_schema = by_name_du["notes__read_metric"]["outputSchema"]
                write_schema = by_name_du["notes__write_metric"]["outputSchema"]
                self.assertEqual(read_schema["type"], "object")
                self.assertEqual(read_schema["oneOf"][0]["properties"]["data"]["required"], ["id", "label"])
                self.assertEqual(write_schema["oneOf"][0]["properties"]["data"]["required"], ["saved"])
                self.assertEqual(write_schema["oneOf"][1]["properties"]["status"], {"const": "approval_required"})

                r_read_du = _rpc(gw, "tools/call", {"name": "notes__read_metric", "arguments": {}}, mode="dual")["result"]
                self.assertEqual(validate_schema(r_read_du["structuredContent"], read_schema), [])
                self.assertEqual(r_read_du["structuredContent"]["data"], {"id": 42, "label": "ok"})

                # Pending HITL on write_metric with outputSchema: conforms to oneOf[1] (approval_required) with isError=False
                r_hitl_du = _rpc(gw, "tools/call", {"name": "notes__write_metric", "arguments": {"value": 8}}, mode="dual")["result"]
                self.assertFalse(r_hitl_du["isError"])
                sc_hitl_du = r_hitl_du["structuredContent"]
                self.assertEqual(validate_schema(sc_hitl_du, write_schema), [])
                self.assertFalse(sc_hitl_du["ok"])
                self.assertFalse(sc_hitl_du["executed"])
                self.assertEqual(sc_hitl_du["status"], "approval_required")
                self.assertIn("HUMAN APPROVAL REQUIRED", r_hitl_du["content"][0]["text"])

                # Once approved & replayed in dual mode, structuredContent validates against oneOf[0] (executed)
                rid2 = ledger.pending_requests()[0]["id"]
                ledger.decide(rid2, approved=True, by="human")
                r_exec_du = _rpc(gw, "tools/call", {"name": "notes__write_metric", "arguments": {"value": 8}}, mode="dual")["result"]
                self.assertFalse(r_exec_du["isError"])
                self.assertEqual(validate_schema(r_exec_du["structuredContent"], write_schema), [])
                self.assertEqual(r_exec_du["structuredContent"]["data"], {"saved": True})
                self.assertTrue(r_exec_du["structuredContent"]["executed"])
            finally:
                gw.close()
                ledger.close()

    def test_s3_observability_expired_note_and_post_dispatch_ledger_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy(_policy_dict())
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                # 1. serverInfo.version includes +guard. & gateway_started event carries instance_id
                init_res = _rpc(gw, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
                self.assertIn("+guard.", init_res["serverInfo"]["version"])
                events = ledger.recent_events(5)
                self.assertTrue(any(e["event_type"] == "gateway_started" and gw.instance_id in e["reason"] for e in events))

                # 2. Expired approval triggers explicit note in next pending message
                _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "Exp", "body": "1"}})
                rid_exp = ledger.pending_requests()[0]["id"]
                ledger.decide(rid_exp, approved=True, by="human")
                ledger.connection.execute("UPDATE requests SET expires_at = 1.0 WHERE id = ?", (rid_exp,))
                ledger.connection.commit()
                r_re = _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "Exp", "body": "1"}})["result"]
                self.assertIn(f"Previous approval {rid_exp} expired", r_re["content"][0]["text"])

                # 3. Post-dispatch ledger failure (ledger goes query_only after upstream mutation executes)
                rid_pd = ledger.pending_requests()[0]["id"]
                ledger.decide(rid_pd, approved=True, by="human")
                orig_call_tool = gw.upstreams["notes"].call_tool

                def _fail_ledger_after_upstream(tool_name: str, arguments: dict):
                    out = orig_call_tool(tool_name, arguments)
                    ledger.connection.execute("PRAGMA query_only = ON")
                    return out

                with patch.object(gw.upstreams["notes"], "call_tool", side_effect=_fail_ledger_after_upstream):
                    r_pd = _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "Exp", "body": "1"}})["result"]
                ledger.connection.execute("PRAGMA query_only = OFF")
                self.assertTrue(r_pd["isError"])
                self.assertIn("AUDIT FAILURE AFTER DISPATCH", r_pd["content"][0]["text"])
            finally:
                gw.close()
                ledger.close()

    def test_s4_destructive_protected_in_shadow_and_replay_dedup(self) -> None:
        from dw_core.onboarding import replay_policy

        future = (_dt.date.today() + _dt.timedelta(days=5)).isoformat()
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            pol = parse_policy(_policy_dict(
                mode="shadow",
                shadow_until=future,
                shadow_include_deny=True,
                trace_path=str(trace),
                extra_rules={
                    "delete_all": {"class": "destructive", "decision": "deny"},
                    "binary": {"class": "destructive", "decision": "approval", "approval": "operator"},
                },
            ))
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                # 1. DESTRUCTIVE + deny stays blocked even with shadow_include_deny=True
                r_den = _rpc(gw, "tools/call", {"name": "notes__delete_all", "arguments": {"confirm": True}})["result"]
                self.assertTrue(r_den["isError"])
                self.assertIn("DENIED by DW Core policy", r_den["content"][0]["text"])

                # 2. DESTRUCTIVE + approval stays gated by HITL even in shadow mode
                r_app = _rpc(gw, "tools/call", {"name": "notes__binary", "arguments": {}})["result"]
                self.assertFalse(r_app["isError"])
                self.assertIn("HUMAN APPROVAL REQUIRED", r_app["content"][0]["text"])

                # 3. WRITE + approval runs in shadow mode and links call_shadow & call_started by identical call_id
                r_sh = _rpc(gw, "tools/call", {"name": "notes__create_note", "arguments": {"title": "S4", "body": "1"}})["result"]
                self.assertFalse(r_sh["isError"])
                self.assertIn("created:S4", r_sh["content"][0]["text"])
                trace_lines = trace.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(trace_lines), 1)

                evs = ledger.recent_events(20)
                shadow_ev = [e for e in evs if e["event_type"] == "call_shadow"][0]
                started_ev = [e for e in evs if e["event_type"] == "call_started"][0]
                self.assertIsNotNone(shadow_ev["call_id"])
                self.assertEqual(shadow_ev["call_id"], started_ev["call_id"])

                # 4. Replay deduplicates create_note (1 call, not 2) and reports factual coverage
                cand = parse_policy(_policy_dict(extra_rules={
                    "binary": {"class": "destructive", "decision": "approval", "approval": "operator"},
                    "create_note": {"class": "write", "decision": "deny"},
                    "unseen_tool": {"class": "read"},
                }))
                rep = replay_policy(cand, ledger)
                self.assertEqual(rep["total_calls"], 3)  # delete_all, binary, create_note (counted once)
                self.assertEqual(rep["distinct_tools_replayed"], 3)
                self.assertEqual(rep["delta_count"], 1)
                self.assertEqual(rep["deltas"][0]["tool"], "create_note")
                self.assertEqual(rep["deltas"][0]["old_status"], "shadow_would_approve")
                self.assertIn("notes/unseen_tool", rep["unseen_policy_rules"])
            finally:
                gw.close()
                ledger.close()


if __name__ == "__main__":
    unittest.main()
