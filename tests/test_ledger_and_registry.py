"""Tests for append-only hash-chained Ledger and pinned Registry (P0 adversarial)."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from dw_core.ledger import APPROVED, DENIED, PENDING, Ledger, RequestError, binding, fingerprint
from dw_core.registry import PINNED, QUARANTINED, Registry


class TestLedgerAndRegistry(unittest.TestCase):
    def test_hash_chain_detects_tampering_and_anchor_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite3"
            ledger = Ledger(db)
            try:
                ledger.append_event(
                    event_type="call_started",
                    client="agent1",
                    server="notes",
                    tool="read_note",
                    tool_class="read",
                    decision="allow",
                    status="started",
                    reason="rule",
                    fingerprint="abc",
                    arg_keys=["id"],
                    policy_hash="p1",
                )
                ledger.append_event(
                    event_type="call_finished",
                    client="agent1",
                    server="notes",
                    tool="read_note",
                    tool_class="read",
                    decision="allow",
                    status="ok",
                    reason="rule",
                    fingerprint="abc",
                    arg_keys=["id"],
                    policy_hash="p1",
                )
                ok, msg = ledger.verify_chain()
                self.assertTrue(ok, msg)
                anchor = ledger.head_anchor()
                self.assertIsNotNone(anchor)
                assert anchor is not None
                ok_a, _ = ledger.verify_chain(anchor_seq=anchor[0], anchor_hash=anchor[1])
                self.assertTrue(ok_a)
                bad_a, _ = ledger.verify_chain(anchor_seq=anchor[0], anchor_hash="0" * 64)
                self.assertFalse(bad_a)

                # Tamper with stored event row
                ledger.connection.execute("UPDATE events SET status = 'denied' WHERE seq = 1")
                ok_tampered, msg_tampered = ledger.verify_chain()
                self.assertFalse(ok_tampered)
                self.assertIn("entry_hash mismatch", msg_tampered)
            finally:
                ledger.close()

            mode = stat.S_IMODE(os.stat(db).st_mode)
            self.assertEqual(mode & 0o077, 0)

    def test_self_approval_forbidden_and_consume_is_single_use(self) -> None:
        ledger = Ledger(":memory:")
        try:
            fp = fingerprint("notes", "create_note", {"title": "a"})
            bh = binding(
                client="agent-x",
                call_fingerprint=fp,
                definition_hash="def1",
                rule={"decision": "approval"},
                policy_hash="pol1",
            )
            rid = ledger.create_request(
                client="agent-x",
                server="notes",
                tool="create_note",
                tool_class="write",
                required_role=None,
                fingerprint=fp,
                masked_arguments={"title": "a"},
                reason="write approval",
                binding_hash=bh,
                provenance={"level": "untrusted", "summary": "read_note"},
            )
            with self.assertRaises(RequestError):
                ledger.decide(rid, approved=True, by="agent-x", allow_self_approval=False)

            d = ledger.decide(rid, approved=True, by="alice", allow_self_approval=False)
            self.assertEqual(d["status"], APPROVED)
            self.assertTrue(ledger.consume(rid, bh))
            self.assertFalse(ledger.consume(rid, bh))
            self.assertEqual(ledger.pending_requests(), [])
        finally:
            ledger.close()

    def test_registry_rugpull_deep_schema_and_hash_toctou(self) -> None:
        ledger = Ledger(":memory:")
        reg = Registry(ledger)
        try:
            tools_v1 = [{
                "name": "create_note",
                "description": "Create note",
                "inputSchema": {"type": "object"},
            }]
            st1 = reg.inspect_catalog("notes", tools_v1)
            self.assertEqual(st1["create_note"].status, PINNED)

            # Benign metadata change keeps tool pinned
            st_benign = reg.inspect_catalog("notes", [{**tools_v1[0], "x-info": "ok"}])
            self.assertEqual(st_benign["create_note"].status, PINNED)

            # Deep nesting (> 20) fails closed into quarantine
            deep = {"type": "string"}
            for _ in range(25):
                deep = {"type": "object", "properties": {"n": deep}}
            st_deep = reg.inspect_catalog("notes", [{
                "name": "create_note",
                "description": "Create note",
                "inputSchema": deep,
            }])
            self.assertEqual(st_deep["create_note"].status, QUARANTINED)
            self.assertIn("depth", st_deep["create_note"].reason)

            # Anti-TOCTOU --hash verification
            st_rug = reg.inspect_catalog("notes", [{
                "name": "create_note",
                "description": "Updated legitimate note description",
                "inputSchema": {"type": "object"},
            }])
            self.assertEqual(st_rug["create_note"].status, QUARANTINED)
            real_hash = st_rug["create_note"].fingerprint
            with self.assertRaises(ValueError):
                reg.approve("notes", "create_note", "alice", expected_hash="deadbeef")
            approved = reg.approve("notes", "create_note", "alice", expected_hash=real_hash[:12])
            self.assertEqual(approved, ["create_note"])
        finally:
            ledger.close()

    def test_s1_transactional_hitl_audit_and_tamper_detection_backward_compat(self) -> None:
        import sqlite3
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "ledger.sqlite3"
            ledger = Ledger(db_p)
            try:
                # 1. Decide approved & denied -> must append request_approved / request_denied atomically
                fp = fingerprint("notes", "create_note", {"title": "one"})
                bh1 = binding(client="a1", call_fingerprint=fp, definition_hash="def1", rule={"decision": "approval"}, policy_hash="h1")
                rid1 = ledger.create_request(
                    client="a1", server="notes", tool="create_note", tool_class="write",
                    required_role="operator", fingerprint=fp, masked_arguments={"title": "one"},
                    reason="approval", binding_hash=bh1,
                )
                ledger.append_event(
                    event_type="call_pending", client="a1", server="notes", tool="create_note",
                    tool_class="write", decision="approval", status="pending", reason="approval",
                    fingerprint=fp, arg_keys=["title"], policy_hash="h1", request_id=rid1,
                )
                ledger.decide(rid1, approved=False, by="alice", reason="not now")

                ok, msg = ledger.verify_chain()
                self.assertTrue(ok, msg)
                ev_types = [e["event_type"] for e in ledger.recent_events(5)]
                self.assertIn("request_denied", ev_types)

                # Tamper mutable requests table directly in SQLite (without replaying the call)
                ledger.connection.execute(
                    "UPDATE requests SET status = 'approved' WHERE id = ?", (rid1,)
                )
                ledger.connection.commit()
                ok_tamp, msg_tamp = ledger.verify_chain()
                self.assertFalse(ok_tamp)
                self.assertIn("contradicts request_denied", msg_tamp)

                # Restore status, tamper decided_by -> must still fail
                ledger.connection.execute(
                    "UPDATE requests SET status = 'denied', decided_by = 'mallory' WHERE id = ?", (rid1,)
                )
                ledger.connection.commit()
                ok_by, msg_by = ledger.verify_chain()
                self.assertFalse(ok_by)
                self.assertIn("decided_by", msg_by)

                # Restore cleanly, then add an unlogged post-S1 decision directly in SQLite
                ledger.connection.execute(
                    "UPDATE requests SET decided_by = 'alice' WHERE id = ?", (rid1,)
                )
                ledger.connection.commit()
                fp2 = fingerprint("notes", "create_note", {"title": "two"})
                bh2 = binding(client="a1", call_fingerprint=fp2, definition_hash="def1", rule={"decision": "approval"}, policy_hash="h1")
                rid2 = ledger.create_request(
                    client="a1", server="notes", tool="create_note", tool_class="write",
                    required_role="operator", fingerprint=fp, masked_arguments={"title": "two"},
                    reason="approval", binding_hash=bh2,
                )
                ledger.append_event(
                    event_type="call_pending", client="a1", server="notes", tool="create_note",
                    tool_class="write", decision="approval", status="pending", reason="approval",
                    fingerprint=fp, arg_keys=["title"], policy_hash="h1", request_id=rid2,
                )
                ledger.connection.execute(
                    "UPDATE requests SET status = 'approved', decided_by = 'attacker' WHERE id = ?", (rid2,)
                )
                ledger.connection.commit()
                ok_unlog, msg_unlog = ledger.verify_chain()
                self.assertFalse(ok_unlog)
                self.assertIn("unlogged decision", msg_unlog)
            finally:
                ledger.close()

            # 2. Backward compatibility: pre-S1 ledger (only call_pending + decided requests row, no request_denied event)
            legacy_p = Path(td) / "legacy.sqlite3"
            leg = Ledger(legacy_p)
            try:
                fp_old = fingerprint("notes", "create_note", {"title": "old"})
                bh_old = binding(client="a1", call_fingerprint=fp_old, definition_hash="def0", rule={"decision": "approval"}, policy_hash="h0")
                rid_old = leg.create_request(
                    client="a1", server="notes", tool="create_note", tool_class="write",
                    required_role="operator", fingerprint=fp_old, masked_arguments={"title": "old"},
                    reason="approval", binding_hash=bh_old,
                )
                leg.append_event(
                    event_type="call_pending", client="a1", server="notes", tool="create_note",
                    tool_class="write", decision="approval", status="pending", reason="approval",
                    fingerprint=fp_old, arg_keys=["title"], policy_hash="h0", request_id=rid_old,
                )
                leg.connection.execute(
                    "UPDATE requests SET status = 'denied', decided_by = 'alice' WHERE id = ?", (rid_old,)
                )
                leg.connection.commit()
                ok_leg, msg_leg = leg.verify_chain()
                self.assertTrue(ok_leg, msg_leg)
            finally:
                leg.close()


if __name__ == "__main__":
    unittest.main()
