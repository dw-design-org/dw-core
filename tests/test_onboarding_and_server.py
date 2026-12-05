"""Tests for Lot 3: onboarding (wrap, init, replay, token, check), HTTP server e2e, Q5 degraded modes, and Q4 concurrency."""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from dw_core.guard import load_guard
from dw_core.ledger import Ledger
from dw_core.onboarding import (
    build_wrap_policy,
    check_deployment,
    create_token,
    import_legacy_definitions,
    import_mcp_config,
    list_tokens,
    replay_policy,
    revoke_token,
)
from dw_core.policy import load_policy, parse_policy
from dw_core.proxy import SCOPE, Gateway
from dw_core.registry import PINNED, QUARANTINED, Registry
from dw_core.upstream import UpstreamError, UpstreamHttp, UpstreamStdio

_g = load_guard()


class TestOnboardingAndServer(unittest.TestCase):
    def tearDown(self) -> None:
        for k in ("FAKE_UPSTREAM_CRASH_AFTER", "FAKE_UPSTREAM_CRASH_MARKER", "FAKE_UPSTREAM_TRACE", "FAKE_UPSTREAM_MODE"):
            os.environ.pop(k, None)

    def test_wrap_policy_shadow_default_and_tools_strict(self) -> None:
        from dw_core.cli import build_parser

        parser = build_parser()
        self.assertEqual(parser.parse_args(["serve", "p.toml"]).response_mode, "text-only")
        self.assertEqual(parser.parse_args(["wrap", "--", "cmd"]).response_mode, "text-only")
        self.assertEqual(parser.parse_args(["serve", "p.toml", "--response-mode", "dual"]).response_mode, "dual")

        pol = build_wrap_policy([sys.executable, "-m", "tests.fake_upstream"], name="wraptest", mode="shadow", shadow_days=5)
        self.assertIn("wraptest", pol.servers)
        self.assertEqual(pol.servers["wraptest"].effective_mode(), "shadow")
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                self.assertIn("wraptest__read_note", gw.tools)
            finally:
                gw.close()
                ledger.close()

    def test_init_converts_mcp_json_without_literal_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "claude.json"
            cfg.write_text(json.dumps({
                "mcpServers": {
                    "My Files!": {
                        "command": "npx",
                        "args": ["-y", "mcp-files"],
                        "env": {"API_TOKEN": "super-secret-value-123456"},
                    },
                    "remote-api": {
                        "url": "https://mcp.internal.example/mcp",
                    },
                }
            }), encoding="utf-8")
            toml_text = import_mcp_config(cfg, mode="shadow", shadow_days=7)
            self.assertNotIn("super-secret-value-123456", toml_text)
            self.assertIn('API_TOKEN = "env:API_TOKEN"', toml_text)
            parsed = parse_policy(tomllib.loads(toml_text), source=str(cfg))
            self.assertIn("my-files", parsed.servers)
            self.assertIn("remote-api", parsed.servers)

    def test_token_lifecycle_permissions_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_path = Path(td) / "tokens.json"
            t1 = create_token(tok_path, "ci-agent", scopes=["mcp"])
            self.assertTrue(t1.startswith("dwc_"))
            # Default token response_mode must be text-only
            stored = json.loads(tok_path.read_text(encoding="utf-8"))["clients"][0]
            self.assertEqual(stored["response_mode"], "text-only")
            self.assertEqual(stat.S_IMODE(tok_path.stat().st_mode) & 0o077, 0)
            self.assertEqual(len(list_tokens(tok_path)), 1)

            t2 = create_token(tok_path, "ci-agent", scopes=["mcp"], grace_s=60, response_mode="dual")
            self.assertEqual(json.loads(tok_path.read_text(encoding="utf-8"))["clients"][0]["response_mode"], "dual")
            self.assertNotEqual(t1, t2)
            auth = _g.ScopedBearerAuth(tok_path)
            self.assertIsNotNone(auth.authenticate_header(f"Bearer {t1}"))
            self.assertIsNotNone(auth.authenticate_header(f"Bearer {t2}"))

            self.assertTrue(revoke_token(tok_path, "ci-agent"))
            self.assertFalse(revoke_token(tok_path, "ci-agent"))
            self.assertEqual(list_tokens(tok_path), [])

    def test_policy_replay_and_deployment_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_path = Path(td) / "policy.toml"
            pol_path.write_text(
                f'[server.notes]\ntransport = "stdio"\ncommand = ["{sys.executable}", "-m", "tests.fake_upstream"]\n'
                '[server.notes.tools]\nread_note = { class = "read" }\n'
                'create_note = { class = "write", decision = "approval" }\n',
                encoding="utf-8",
            )
            pol = load_policy(pol_path)
            ledger_path = Path(td) / "ledger.sqlite3"
            ledger = Ledger(ledger_path)
            ledger.append_event(
                event_type="call_started", client="a", server="notes", tool="read_note",
                tool_class="read", decision="allow", status="started", reason="old",
                fingerprint="f1", arg_keys=["id"], policy_hash="p0",
            )
            ledger.append_event(
                event_type="call_pending", client="a", server="notes", tool="create_note",
                tool_class="write", decision="approval", status="pending", reason="old",
                fingerprint="f2", arg_keys=["title"], policy_hash="p0",
            )

            cand = parse_policy({
                "server": {
                    "notes": {
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "tests.fake_upstream"],
                        "tools": {
                            "read_note": {"class": "read", "decision": "deny"},
                            "create_note": {"class": "write", "decision": "approval"},
                        },
                    }
                }
            })
            rep = replay_policy(cand, ledger)
            self.assertEqual(rep["total_calls"], 2)
            self.assertEqual(rep["distinct_tools_replayed"], 2)
            self.assertEqual(rep["explicit_policy_rules"], 2)
            self.assertEqual(rep["unseen_policy_rules"], [])
            self.assertEqual(rep["delta_count"], 1)
            self.assertEqual(rep["deltas"][0]["new_decision"], "deny")

            empty_ledger = Ledger(Path(td) / "empty.sqlite3")
            try:
                rep_empty = replay_policy(cand, empty_ledger)
                self.assertEqual(rep_empty["total_calls"], 0)
                self.assertEqual(rep_empty["distinct_tools_replayed"], 0)
                self.assertEqual(rep_empty["unseen_policy_rules"], ["notes/create_note", "notes/read_note"])
            finally:
                empty_ledger.close()

            tok_path = Path(td) / "tokens.json"
            create_token(tok_path, "agent1")
            ledger.close()

            issues, notes = check_deployment(pol_path, ledger_path=ledger_path, tokens_path=tok_path)
            self.assertEqual(issues, [], f"unexpected issues: {issues}")
            self.assertTrue(any("hash-chain OK" in n for n in notes))

    def test_http_server_multi_client_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_path = Path(td) / "tokens.json"
            tok_a = create_token(tok_path, "client-a", scopes=["mcp"], response_mode="dual")
            tok_b = create_token(tok_path, "client-b", scopes=["mcp"])
            auth = _g.ScopedBearerAuth(tok_path)
            pol = parse_policy({
                "server": {
                    "notes": {
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "tests.fake_upstream"],
                        "tools": {
                            "read_note": {"class": "read"},
                            "create_note": {"class": "write", "decision": "approval"},
                        },
                    }
                }
            })
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            mcp_srv, _ = _g.create_http_servers(
                gw.app, auth=auth, host="127.0.0.1", port=0, metrics_host=None, metrics_port=None,
            )
            th = threading.Thread(target=mcp_srv.serve_forever, daemon=True)
            th.start()
            url = f"http://127.0.0.1:{mcp_srv.server_port}/mcp"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def post(token: str | None, payload: dict) -> tuple[int, dict]:
                hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
                if token:
                    hdrs["Authorization"] = f"Bearer {token}"
                req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
                try:
                    with opener.open(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            try:
                st401, _ = post(None, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertEqual(st401, 401)

                st_init, r_init = post(tok_a, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertEqual(st_init, 200)
                self.assertIn("instructions", r_init["result"])

                st_a, r_a = post(tok_a, {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "notes__read_note", "arguments": {"id": "10"}},
                })
                st_b, r_b = post(tok_b, {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "notes__read_note", "arguments": {"id": "20"}},
                })
                self.assertEqual(st_a, 200)
                self.assertEqual(st_b, 200)
                self.assertIn("note-10: ok", r_a["result"]["content"][0]["text"])
                self.assertIn("note-20: ok", r_b["result"]["content"][0]["text"])
            finally:
                mcp_srv.shutdown()
                mcp_srv.server_close()
                gw.close()
                ledger.close()

    def test_q5_readonly_ledger_fails_closed_without_calling_upstream(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            os.environ["FAKE_UPSTREAM_TRACE"] = str(trace)
            pol = parse_policy({
                "server": {
                    "notes": {
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "tests.fake_upstream"],
                        "env": {"FAKE_UPSTREAM_TRACE": "env:FAKE_UPSTREAM_TRACE"},
                        "tools": {"read_note": {"class": "read"}},
                    }
                }
            })
            db_path = Path(td) / "ledger.sqlite3"
            ledger = Ledger(db_path)
            gw = Gateway(pol, ledger).start()
            try:
                os.chmod(db_path, 0o444)
                # Force SQLite query_only on the connection to simulate un-writable media deterministically
                ledger.connection.execute("PRAGMA query_only = ON")
                _, resp = gw.app.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "notes__read_note", "arguments": {"id": "1"}}},
                    identity=_g.ClientIdentity(client_id="c1", scopes=frozenset({SCOPE}), rate_limit_rpm=60),
                    route_scope=SCOPE, transport="stdio",
                )
                self.assertTrue(resp["result"]["isError"])
                self.assertFalse(trace.exists(), "upstream MUST NOT run if ledger cannot write")
            finally:
                ledger.connection.execute("PRAGMA query_only = OFF")
                os.chmod(db_path, 0o600)
                gw.close()
                ledger.close()

    def test_q5_stdio_crash_recovery_bounded_and_http_404_session_recovery(self) -> None:
        # 1) Stdio crash recovery (recovers on next call, bounded to max 2 restarts in 60s)
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "crashed.once"
            up = UpstreamStdio(
                "notes",
                [sys.executable, "-m", "tests.fake_upstream"],
                env={
                    **{k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ},
                    "FAKE_UPSTREAM_CRASH_AFTER": "1",
                    "FAKE_UPSTREAM_CRASH_MARKER": str(marker),
                },
                timeout_s=5.0,
            )
            up.start()
            try:
                with self.assertRaises(UpstreamError):
                    up.call_tool("read_note", {"id": "first"})
                res = up.call_tool("read_note", {"id": "recovered"})
                self.assertIn("note-recovered: ok", res["content"][0]["text"])
            finally:
                up.close()

        # Crash cap exceeded -> fails closed
        up_always = UpstreamStdio(
            "notes",
            [sys.executable, "-m", "tests.fake_upstream"],
            env={
                **{k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ},
                "FAKE_UPSTREAM_CRASH_AFTER": "1",
            },
            timeout_s=5.0,
        )
        up_always.start()
        try:
            with self.assertRaises(UpstreamError):
                up_always.call_tool("read_note", {"id": "1"})
            with self.assertRaises(UpstreamError):
                up_always.call_tool("read_note", {"id": "2"})
            with self.assertRaises(UpstreamError):
                up_always.call_tool("read_note", {"id": "3"})
            with self.assertRaises(UpstreamError) as cap_exc:
                up_always.call_tool("read_note", {"id": "4"})
            self.assertIn("restart limit reached", str(cap_exc.exception))
        finally:
            up_always.close()

        # 2) HTTP 404 session expiration recovers automatically once
        session_state = {"id": "sess-1", "expired": False}

        class _MockMcp(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                msg = json.loads(raw)
                method = msg.get("method")
                if method == "initialize":
                    sid = "sess-2" if session_state["expired"] else "sess-1"
                    session_state["id"] = sid
                    body = json.dumps({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}},
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Mcp-Session-Id", sid)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                    return
                if self.headers.get("Mcp-Session-Id") == "sess-1":
                    session_state["expired"] = True
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps({
                    "jsonrpc": "2.0", "id": msg["id"],
                    "result": {"content": [{"type": "text", "text": "ok-after-404"}]},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockMcp)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            hu = UpstreamHttp("remote", f"http://127.0.0.1:{srv.server_port}/mcp", timeout_s=5.0)
            hu.start()
            res = hu.call_tool("ping", {})
            self.assertEqual(res["content"][0]["text"], "ok-after-404")
            self.assertEqual(hu.session, "sess-2")
        finally:
            srv.shutdown()
            srv.server_close()

        # 3) Missing ca_file raises UpstreamError cleanly
        with self.assertRaises(UpstreamError):
            UpstreamHttp("badca", "https://127.0.0.1:9999/mcp", ca_file="/nonexistent/ca.pem").start()

    def test_q4_parallel_stdio_workers_and_gateway_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol = parse_policy({
                "server": {
                    "notes": {
                        "transport": "stdio",
                        "command": [sys.executable, "-m", "tests.fake_upstream"],
                        "tools": {"slow": {"class": "read"}},
                    }
                }
            })
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            gw = Gateway(pol, ledger).start()
            try:
                t0 = time.monotonic()

                def call_slow(i: int):
                    return gw.app.handle_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                         "params": {"name": "notes__slow", "arguments": {"delay_s": 0.25}}},
                        identity=_g.ClientIdentity(client_id=f"c{i}", scopes=frozenset({SCOPE}), rate_limit_rpm=600),
                        route_scope=SCOPE, transport="stdio",
                    )

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    r1, r2 = list(pool.map(call_slow, [1, 2]))
                elapsed = time.monotonic() - t0
                self.assertEqual(r1[0], 200)
                self.assertEqual(r2[0], 200)
                self.assertIn("done", r1[1]["result"]["content"][0]["text"])
                # UpstreamStdio serializes or handles concurrent pending IDs without deadlocking
                self.assertLess(elapsed, 2.0)
            finally:
                gw.close()
                ledger.close()

    def test_import_legacy_definitions_preserves_pinned_and_warns_pending(self) -> None:
        import sqlite3

        with tempfile.TemporaryDirectory() as td:
            legacy_db = Path(td) / "journal.sqlite3"
            target_db = Path(td) / "ledger.sqlite3"
            conn = sqlite3.connect(legacy_db)
            conn.executescript("""
                CREATE TABLE definitions (
                    serveur TEXT NOT NULL, outil TEXT NOT NULL, statut TEXT NOT NULL, motif TEXT NOT NULL,
                    empreinte_epinglee TEXT, definition_epinglee TEXT, epinglee REAL, par TEXT,
                    empreinte_vue TEXT NOT NULL, definition_vue TEXT NOT NULL, vue REAL NOT NULL,
                    PRIMARY KEY (serveur, outil)
                );
                CREATE TABLE demandes (
                    id TEXT PRIMARY KEY, creee REAL NOT NULL, expire REAL NOT NULL, client TEXT NOT NULL,
                    serveur TEXT NOT NULL, outil TEXT NOT NULL, classe TEXT NOT NULL, approbateur TEXT,
                    empreinte TEXT NOT NULL, arguments TEXT NOT NULL, raison TEXT NOT NULL, statut TEXT NOT NULL
                );
            """)
            conn.execute(
                "INSERT INTO definitions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("homelab-ro", "homelab_status", "epingle", "pinned", "h1", "{}", 100.0, "first-run", "h1", "{}", 100.0),
            )
            conn.execute(
                "INSERT INTO definitions VALUES (?,?,?,?,NULL,NULL,NULL,NULL,?,?,?)",
                ("github", "dangerous_tool", "quarantaine", "suspicious", "h2", "{}", 101.0),
            )
            conn.execute(
                "INSERT INTO demandes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("R-1", 100.0, time.time() + 600, "cli", "github", "create_issue", "write", "op", "fp", "{}", "r", "en_attente"),
            )
            conn.execute(
                "INSERT INTO demandes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("R-2", 100.0, time.time() + 600, "cli", "github", "update_issue", "write", "op", "fp2", "{}", "r", "approuvee"),
            )
            conn.commit()
            conn.close()

            before_bytes = legacy_db.read_bytes()
            summary = import_legacy_definitions(legacy_db, target_db)
            self.assertEqual(legacy_db.read_bytes(), before_bytes)
            self.assertEqual(summary["imported"], 2)
            self.assertEqual(summary["pinned"], 1)
            self.assertEqual(summary["quarantined"], 1)
            self.assertEqual(summary["legacy_unexpired_pending_requests"], 1)
            self.assertEqual(summary["legacy_unexpired_approved_unconsumed_requests"], 1)

            reg = Registry(target_db)
            try:
                t1 = reg.get_tool("homelab-ro", "homelab_status")
                t2 = reg.get_tool("github", "dangerous_tool")
                self.assertEqual(t1["status"], PINNED)
                self.assertEqual(t2["status"], QUARANTINED)
            finally:
                reg.close()


if __name__ == "__main__":
    unittest.main()
