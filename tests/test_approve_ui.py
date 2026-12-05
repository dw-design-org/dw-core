"""Tests for DW Approve UI (scrypt rotation revocation, rate-limit, trusted proxies, truncated WYSIWYS)."""

from __future__ import annotations

import http.cookiejar
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from dw_core.approve_ui import create_server, write_account
from dw_core.ledger import APPROVED, Ledger, binding, fingerprint


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class TestApproveUI(unittest.TestCase):
    def _setup_req(self, ledger: Ledger, *, client: str = "agent-1", role: str | None = "operator", truncated: bool = False) -> str:
        args = {"title": "Long" * 10000} if truncated else {"title": "Deploy"}
        fp = fingerprint("notes", "create_note", args)
        bh = binding(
            client=client, call_fingerprint=fp, definition_hash="d1", rule={"decision": "approval"}, policy_hash="p1",
        )
        return ledger.create_request(
            client=client,
            server="notes",
            tool="create_note",
            tool_class="write",
            required_role=role,
            fingerprint=fp,
            masked_arguments=args,
            reason="write approval",
            binding_hash=bh,
            provenance={"level": "untrusted", "summary": "notes__read_note"},
        )

    def _opener(self):
        cj = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj), _NoRedirect(),
        )

    def _login(self, opener, base: str, username: str, password: str, headers: dict | None = None):
        data = urllib.parse.urlencode({"account": username, "password": password}).encode()
        req = urllib.request.Request(f"{base}/login", data=data, headers=headers or {}, method="POST")
        return opener.open(req, timeout=5)

    def _csrf(self, body: str) -> str:
        marker = 'name="csrf" value="'
        i = body.index(marker) + len(marker)
        return body[i: body.index('"', i)]

    def test_login_approve_truncated_wysiwys_and_rotation_revokes_session(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            accounts = Path(td) / "accounts.txt"
            write_account(accounts, "alice", ["operator"], "correcthorsebatterystaple")
            rid_trunc = self._setup_req(ledger, truncated=True)

            srv = create_server(ledger, str(accounts), host="127.0.0.1", port=0, verbose=False)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                op = self._opener()
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    self._login(op, base, "alice", "correcthorsebatterystaple")
                self.assertEqual(ctx.exception.code, 303)

                with op.open(f"{base}/requests/{rid_trunc}", timeout=5) as resp:
                    page = resp.read().decode("utf-8")
                self.assertIn("TRUNCATED PAYLOAD", page)
                self.assertIn("Provenance", page)
                csrf = self._csrf(page)

                # Approving truncated payload without confirm_truncated=yes fails 400
                body_missing = urllib.parse.urlencode({"csrf": csrf, "choice": "approve"}).encode()
                with self.assertRaises(urllib.error.HTTPError) as c400:
                    op.open(urllib.request.Request(f"{base}/requests/{rid_trunc}/decision", data=body_missing, method="POST"))
                self.assertEqual(c400.exception.code, 400)

                # With confirm_truncated=yes it succeeds
                body_ok = urllib.parse.urlencode({
                    "csrf": csrf, "choice": "approve", "confirm_truncated": "yes", "reason": "verified",
                }).encode()
                with self.assertRaises(urllib.error.HTTPError) as c303:
                    op.open(urllib.request.Request(f"{base}/requests/{rid_trunc}/decision", data=body_ok, method="POST"))
                self.assertEqual(c303.exception.code, 303)
                self.assertEqual(ledger.get_request(rid_trunc)["status"], APPROVED)

                # Password rotation immediately invalidates existing session
                write_account(accounts, "alice", ["operator"], "newpasswordverysecure99")
                with self.assertRaises(urllib.error.HTTPError) as c_rot:
                    op.open(f"{base}/", timeout=5)
                self.assertEqual(c_rot.exception.code, 303)
                self.assertIn("/login", c_rot.exception.headers.get("Location", ""))

                # Auth events recorded in ledger
                auth_events = [e for e in ledger.recent_events(10) if e["event_type"] == "auth"]
                self.assertTrue(any(e["status"] == "login_ok" for e in auth_events))
            finally:
                srv.shutdown()
                srv.server_close()
                ledger.close()

    def test_trusted_proxies_rate_limit_by_real_client_ip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(Path(td) / "ledger.sqlite3")
            accounts = Path(td) / "accounts.txt"
            write_account(accounts, "alice", ["operator"], "correcthorsebatterystaple")

            with self.assertRaises(ValueError):
                create_server(
                    ledger,
                    str(accounts),
                    host="127.0.0.1",
                    port=0,
                    behind_https=True,
                    trusted_proxies=frozenset({"0.0.0.0/0"}),
                    verbose=False,
                )

            srv = create_server(
                ledger,
                str(accounts),
                host="127.0.0.1",
                port=0,
                behind_https=True,
                trusted_proxies=frozenset({"127.0.0.0/8"}),
                verbose=False,
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                op = self._opener()
                for _ in range(5):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        self._login(op, base, "alice", "wrong-password", headers={"X-Forwarded-For": "203.0.113.5"})
                    self.assertEqual(ctx.exception.code, 401)
                with self.assertRaises(urllib.error.HTTPError) as ctx429:
                    self._login(op, base, "alice", "wrong-password", headers={"X-Forwarded-For": "203.0.113.5"})
                self.assertEqual(ctx429.exception.code, 429)

                # Another real client IP behind same proxy is not blocked
                with self.assertRaises(urllib.error.HTTPError) as ctx_other:
                    self._login(
                        op, base, "alice", "correcthorsebatterystaple", headers={"X-Forwarded-For": "203.0.113.9"},
                    )
                self.assertEqual(ctx_other.exception.code, 303)
            finally:
                srv.shutdown()
                srv.server_close()
                ledger.close()


if __name__ == "__main__":
    unittest.main()
