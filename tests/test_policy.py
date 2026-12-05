"""Tests for declarative TOML policy parsing, invariants, shadow mode, and PolicyReloader."""

from __future__ import annotations

import datetime as _dt
import tempfile
import time
import unittest
from pathlib import Path

from dw_core.policy import Decision, PolicyError, PolicyReloader, ToolClass, load_policy, parse_policy


class TestPolicy(unittest.TestCase):
    def _base(self, rules: dict) -> dict:
        return {
            "server": {
                "notes": {
                    "transport": "stdio",
                    "command": ["python3", "-m", "tests.fake_upstream"],
                    "tools": rules,
                }
            }
        }

    def test_destructive_egress_unknown_cannot_allow(self) -> None:
        for cls in ("destructive", "egress", "unknown"):
            with self.subTest(tool_class=cls):
                with self.assertRaises(PolicyError):
                    parse_policy(self._base({"x": {"class": cls, "decision": "allow"}}))

    def test_unknown_cannot_disable_untrusted_output(self) -> None:
        with self.assertRaises(PolicyError):
            parse_policy(self._base({"x": {"class": "unknown", "untrusted_output": False}}))

    def test_unknown_tool_defaults_to_approval_and_untrusted(self) -> None:
        pol = parse_policy(self._base({"read_note": {"class": "read"}}))
        v = pol.decide("notes", "never_declared")
        self.assertIs(v.decision, Decision.APPROVAL)
        self.assertIs(v.tool_class, ToolClass.UNKNOWN)
        self.assertTrue(v.untrusted_output)

    def test_exact_vs_glob_most_restrictive_always_wins(self) -> None:
        pol = parse_policy(self._base({
            "delete_safe": {"class": "write", "decision": "approval"},
            "delete_*": {"class": "destructive", "decision": "deny"},
            "read_*": {"class": "read"},
            "read_secret": {"class": "read", "decision": "approval", "untrusted_output": True},
        }))
        v1 = pol.decide("notes", "delete_safe")
        self.assertIs(v1.decision, Decision.DENY)
        self.assertGreaterEqual(len(pol.overlaps()), 2)
        v2 = pol.decide("notes", "read_secret")
        self.assertIs(v2.decision, Decision.APPROVAL)
        self.assertTrue(v2.untrusted_output)

    def test_shadow_requires_valid_bounded_date_and_auto_expires(self) -> None:
        today = _dt.date(2026, 12, 4)
        with self.assertRaises(PolicyError):
            parse_policy({
                "policy": {"mode": "shadow"},
                **self._base({"read_note": {"class": "read"}}),
            }, today=today)
        with self.assertRaises(PolicyError):
            parse_policy({
                "policy": {"mode": "shadow", "shadow_until": "2027-02-01"},
                **self._base({"read_note": {"class": "read"}}),
            }, today=today)
        pol = parse_policy({
            "policy": {"mode": "shadow", "shadow_until": "2026-12-10"},
            **self._base({"read_note": {"class": "read"}}),
        }, today=today)
        srv = pol.servers["notes"]
        self.assertEqual(srv.effective_mode(today), "shadow")
        self.assertEqual(srv.effective_mode(_dt.date(2026, 12, 11)), "enforce")
        self.assertTrue(srv.shadow_expired(_dt.date(2026, 12, 11)))

    def test_literal_credential_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            parse_policy({
                "server": {
                    "api": {
                        "transport": "http",
                        "url": "https://mcp.example.com/mcp",
                        "credentials": "sk-literal-secret",
                    }
                }
            })

    def test_tls_server_name_accepted_and_validated(self) -> None:
        pol = parse_policy({
            "server": {
                "api": {
                    "transport": "http",
                    "url": "https://10.0.0.5/mcp",
                    "tls_server_name": "mcp.internal.example",
                }
            }
        })
        self.assertEqual(pol.servers["api"].tls_server_name, "mcp.internal.example")
        with self.assertRaises(PolicyError):
            parse_policy({
                "server": {
                    "api": {
                        "transport": "http",
                        "url": "https://10.0.0.5/mcp",
                        "tls_server_name": "bad host!",
                    }
                }
            })

    def test_policy_reloader_fails_closed_on_corrupted_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pol.toml"
            p.write_text(
                '[server.notes]\ntransport = "stdio"\ncommand = ["echo"]\n'
                '[server.notes.tools]\nr = { class = "read" }\n',
                encoding="utf-8",
            )
            reloader = PolicyReloader(load_policy(p))
            pol, err = reloader.current()
            self.assertIsNone(err)
            self.assertIs(pol.decide("notes", "r").decision, Decision.ALLOW)

            time.sleep(0.02)
            p.write_text("not = [valid toml\n", encoding="utf-8")
            _, err2 = reloader.current()
            self.assertIsNotNone(err2)

            time.sleep(0.02)
            p.write_text(
                '[server.notes]\ntransport = "stdio"\ncommand = ["echo"]\n'
                '[server.notes.tools]\nr = { class = "write", decision = "deny" }\n',
                encoding="utf-8",
            )
            pol3, err3 = reloader.current()
            self.assertIsNone(err3)
            self.assertIs(pol3.decide("notes", "r").decision, Decision.DENY)


if __name__ == "__main__":
    unittest.main()
