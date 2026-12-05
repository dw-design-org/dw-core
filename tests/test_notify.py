"""Tests for ADR-27 out-of-band webhook notifier."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import threading
import unittest

from dw_core.ledger import Ledger
from dw_core.notify import WebhookNotifier, build_payload, notify_once, validate_https_url


class TestNotify(unittest.TestCase):
    def test_https_enforced_unless_explicit_loopback_test(self) -> None:
        with self.assertRaises(ValueError):
            validate_https_url("http://example.com/hook", what="webhook")
        self.assertEqual(
            validate_https_url("https://hooks.example.com/abc", what="webhook"),
            "https://hooks.example.com/abc",
        )
        self.assertEqual(
            validate_https_url("http://127.0.0.1:9000/hook", what="webhook", allow_insecure_loopback=True),
            "http://127.0.0.1:9000/hook",
        )

    def test_hmac_signature_and_no_business_args_leaked(self) -> None:
        received: list[tuple[dict, bytes]] = []

        class _H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                received.append(({k.lower(): v for k, v in self.headers.items()}, body))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_args):
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            secret = "super-secret-hmac-key-0123456789"
            notifier = WebhookNotifier(
                f"http://127.0.0.1:{srv.server_port}/hook",
                hmac_secret=secret,
                allow_insecure_loopback=True,
            )
            payload = build_payload(
                {"id": "R-abc", "tool_class": "write", "expires_at": 9999999, "server": "crm", "tool": "update"},
                "https://approve.internal:8770",
            )
            self.assertNotIn("server", payload)
            self.assertNotIn("tool", payload)
            notifier.send(payload)
            self.assertEqual(len(received), 1)
            hdrs, raw = received[0]
            ts = hdrs["x-dw-timestamp"]
            sig = hdrs["x-dw-signature"]
            expected = hmac.new(
                secret.encode("utf-8"),
                f"{ts}.POST./hook.".encode("utf-8") + raw,
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(sig, f"sha256={expected}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_batch_summary_above_five_pending(self) -> None:
        ledger = Ledger(":memory:")
        sent: list[dict] = []
        try:
            for i in range(7):
                ledger.create_request(
                    client="a", server="s", tool="t", tool_class="write", required_role=None,
                    fingerprint=f"fp{i}", masked_arguments={"k": "v"}, reason="r", binding_hash=f"b{i}",
                )
            count = notify_once(ledger, sent.append, "https://approve.internal")
            self.assertEqual(count, 7)
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0]["event"], "approval_summary")
        finally:
            ledger.close()


if __name__ == "__main__":
    unittest.main()
