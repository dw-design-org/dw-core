"""V0.1.2 performance lot: group-commit ledger and pooled HTTP upstream keep every guarantee.

Q4 (2026-12-11): 20 concurrent calls queued on the ledger lock (2 transactions per call) and opened a new
upstream connection per call. These tests prove the faster paths keep chain order, durability, per-event
atomicity, TLS/no-redirect behaviour and fail-closed semantics.
"""

from __future__ import annotations

import http.server
import json
import socket
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from dw_core import ledger as ledger_mod
from dw_core.ledger import Ledger
from dw_core.upstream import UpstreamError, UpstreamHttp


def _event(i: int, **over: object) -> dict:
    ev = {
        "event_type": "call_started",
        "client": f"agent{i % 5}",
        "server": "notes",
        "tool": "read_note",
        "tool_class": "read",
        "decision": "allow",
        "status": "started",
        "reason": f"rule {i}",
        "fingerprint": f"fp{i}",
        "arg_keys": ["id"],
        "policy_hash": "p" * 16,
    }
    ev.update(over)
    return ev


class TestGroupCommitLedger(unittest.TestCase):
    def test_concurrent_appends_keep_a_valid_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite3"
            led = Ledger(db)
            seqs: list[int] = []
            lock = threading.Lock()

            def worker(base: int) -> None:
                for j in range(25):
                    s = led.append_event(**_event(base * 100 + j))
                    with lock:
                        seqs.append(s)

            threads = [threading.Thread(target=worker, args=(k,)) for k in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            try:
                self.assertEqual(len(seqs), 500)
                self.assertEqual(len(set(seqs)), 500, "every caller gets its own seq")
                ok, detail = led.verify_chain()
                self.assertTrue(ok, detail)
            finally:
                led.close()
            # Durable: a fresh connection sees every event once append_event has returned.
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 500)

    def test_returns_only_after_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite3"
            led = Ledger(db)
            try:
                seq = led.append_event(**_event(1))
                with sqlite3.connect(db) as other:
                    row = other.execute("SELECT seq FROM events WHERE seq = ?", (seq,)).fetchone()
                self.assertIsNotNone(row, "visible to another connection when append_event returns")
            finally:
                led.close()

    def test_failing_event_rolls_back_alone(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "ledger.sqlite3")
            real = led._append_event_locked

            def flaky(**kw: object) -> int:
                if kw.get("reason") == "boom":
                    real(**kw)  # writes a row, then fails: the savepoint must undo it
                    raise ValueError("boom")
                return real(**kw)

            try:
                with mock.patch.object(led, "_append_event_locked", side_effect=flaky):
                    results: dict[str, object] = {}
                    gate = threading.Barrier(3)

                    def call(name: str, reason: str) -> None:
                        gate.wait()
                        try:
                            results[name] = led.append_event(**_event(1, reason=reason))
                        except ValueError as exc:
                            results[name] = exc

                    ts = [threading.Thread(target=call, args=(n, r)) for n, r in
                          (("a", "ok a"), ("b", "boom"), ("c", "ok c"))]
                    for t in ts:
                        t.start()
                    for t in ts:
                        t.join()
                self.assertIsInstance(results["b"], ValueError)
                self.assertIsInstance(results["a"], int)
                self.assertIsInstance(results["c"], int)
                ok, detail = led.verify_chain()
                self.assertTrue(ok, detail)
                rows = led.connection.execute("SELECT reason FROM events ORDER BY seq").fetchall()
                self.assertEqual(sorted(r[0] for r in rows), ["ok a", "ok c"], "the failed event left no row")
            finally:
                led.close()

    def test_commit_failure_fails_every_caller_of_the_batch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "ledger.sqlite3")
            real = led._conn

            class FailCommitOnce:
                failed = False

                def execute(self, sql: str, *a: object) -> object:
                    if sql == "COMMIT" and not FailCommitOnce.failed:
                        FailCommitOnce.failed = True
                        raise sqlite3.OperationalError("disk I/O error")
                    return real.execute(sql, *a)

                def __getattr__(self, name: str) -> object:
                    return getattr(real, name)

            led._conn = FailCommitOnce()  # type: ignore[assignment]
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    led.append_event(**_event(1))
                led._conn = real
                self.assertIsInstance(led.append_event(**_event(2)), int, "the writer survives")
                rows = real.execute("SELECT reason FROM events").fetchall()
                self.assertEqual([r[0] for r in rows], ["rule 2"], "the failed batch left nothing")
                ok, detail = led.verify_chain()
                self.assertTrue(ok, detail)
            finally:
                led._conn = real
                led.close()

    def test_permission_fixup_after_commit_never_fails_the_caller(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "ledger.sqlite3")
            try:
                with mock.patch.object(ledger_mod, "_ensure_private_files", side_effect=RuntimeError("x")):
                    seq = led.append_event(**_event(1))  # committed: reporting a failure would invite a replay
                self.assertIsInstance(seq, int)
            finally:
                led.close()

    def test_group_commit_and_locked_writers_share_one_chain(self) -> None:
        """Mix group-committed events with writers that append under the ledger lock (registry, decide...)."""
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "ledger.sqlite3")

            def locked_writer(k: int) -> None:
                for j in range(20):
                    with led.lock:
                        led.connection.execute("BEGIN IMMEDIATE")
                        led._append_event_locked(**_event(10_000 + k * 100 + j, event_type="registry_pinned"))
                        led.connection.execute("COMMIT")

            def grouped(k: int) -> None:
                for j in range(20):
                    led.append_event(**_event(k * 100 + j))

            ts = [threading.Thread(target=locked_writer, args=(k,)) for k in range(5)]
            ts += [threading.Thread(target=grouped, args=(k,)) for k in range(10)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            try:
                ok, detail = led.verify_chain()
                self.assertTrue(ok, detail)
                self.assertEqual(led.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 300)
            finally:
                led.close()

    def test_close_drains_then_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite3"
            led = Ledger(db)
            led.append_event(**_event(1))
            led.close()
            with self.assertRaises(RuntimeError):
                led.append_event(**_event(2))
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_no_writer_thread_for_read_only_use(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "ledger.sqlite3")
            try:
                led.verify_chain()
                self.assertIsNone(led._writer)
            finally:
                led.close()


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connections: set[int] = set()
    sockets: list = []
    redirect = False
    status = 200

    def log_message(self, *_a: object) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        type(self).connections.add(id(self.connection))
        type(self).sockets.append(self.connection)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if type(self).redirect:
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).status != 200:
            self.send_response(type(self).status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if "id" not in body:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if body["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "t"}}
        else:
            result = {"content": [{"type": "text", "text": "ok"}]}
        raw = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Mcp-Session-Id", "s1")
        self.end_headers()
        self.wfile.write(raw)


class TestPooledHttpUpstream(unittest.TestCase):
    def setUp(self) -> None:
        _Handler.connections = set()
        _Handler.sockets = []
        _Handler.redirect = False
        _Handler.status = 200
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/mcp"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def test_sequential_calls_reuse_one_connection(self) -> None:
        up = UpstreamHttp("t", self.url, timeout_s=5)
        try:
            up.start()
            for _ in range(10):
                self.assertEqual(up.call_tool("echo", {})["content"][0]["text"], "ok")
            self.assertEqual(len(_Handler.connections), 1, "keep-alive: one TCP connection for 12 requests")
        finally:
            up.close()

    def test_redirect_is_not_followed(self) -> None:
        up = UpstreamHttp("t", self.url, timeout_s=5)
        _Handler.redirect = True
        try:
            with self.assertRaises(UpstreamError) as ctx:
                up.start()
            self.assertIn("HTTP 307", str(ctx.exception))
        finally:
            up.close()

    def test_http_errors_keep_their_messages(self) -> None:
        up = UpstreamHttp("t", self.url, timeout_s=5)
        try:
            up.start()
            _Handler.status = 403
            with self.assertRaises(UpstreamError) as ctx:
                up.call_tool("echo", {})
            self.assertIn("HTTP 403 (missing, invalid, or insufficient token)", str(ctx.exception))
        finally:
            up.close()

    def test_server_closing_idle_connections_is_handled(self) -> None:
        up = UpstreamHttp("t", self.url, timeout_s=5)
        try:
            up.start()
            up.call_tool("echo", {})
            self._restart_server()  # every idle pooled connection is now dead
            self.assertEqual(up.call_tool("echo", {})["content"][0]["text"], "ok",
                             "a dropped idle connection is detected before the call is sent")
        finally:
            up.close()

    def _restart_server(self) -> None:
        port = self.srv.server_address[1]
        self.srv.shutdown()
        self.srv.server_close()
        for s in _Handler.sockets:  # kill keep-alive connections still served by old handler threads
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        _Handler.sockets = []
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def test_tool_call_is_never_replayed_on_a_dropped_reused_connection(self) -> None:
        up = UpstreamHttp("t", self.url, timeout_s=5)
        try:
            up.start()
            up.call_tool("echo", {})
            opened: list[int] = []
            real_new = up._new_conn

            def counting_new() -> object:
                opened.append(1)
                return real_new()

            # The pooled connection dies and _dropped() cannot see it (the race it normally closes).
            self._restart_server()
            with mock.patch("dw_core.upstream._dropped", return_value=False), \
                    mock.patch.object(up, "_new_conn", side_effect=counting_new):
                with self.assertRaises(UpstreamError):
                    up.call_tool("echo", {})
                self.assertEqual(opened, [], "no second connection: a tools/call is never sent twice")
            # Same race on a replayable request: retried once on a fresh connection.
            up.call_tool("echo", {})
            self._restart_server()
            with mock.patch("dw_core.upstream._dropped", return_value=False):
                self.assertIn("tools", up._request("tools/list", {}) | {"tools": []})
        finally:
            up.close()

    def test_uppercase_scheme_and_bad_port(self) -> None:
        with self.assertRaises(UpstreamError):
            UpstreamHttp("t", "https://gw:abc/mcp")
        up = UpstreamHttp("t", "HTTPS://example.invalid/mcp", tls_server_name="x")
        self.assertIsNotNone(up._context, "TLS context built from the parsed scheme, not the raw prefix")

    def test_unreachable_is_an_upstream_error(self) -> None:
        up = UpstreamHttp("t", "http://127.0.0.1:9/mcp", timeout_s=2)
        with self.assertRaises(UpstreamError) as ctx:
            up.start()
        self.assertIn("unreachable", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
