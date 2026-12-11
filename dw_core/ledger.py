"""Append-only SHA-256 hash-chained SQLite ledger & cryptographic HITL state machine (ADR-19, ADR-21, ADR-30).

Honest guarantees:
- The `events` table is strictly append-only (no UPDATEs). Each entry chains `prev_hash -> entry_hash`.
- Detects partial edits, row deletion, or corruption; prepares external anchoring (`head_anchor()`).
- Without an external anchor, a local SQLite database alone does not resist an attacker holding root or the same UID.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import queue
import re
import secrets
import sqlite3
import stat
import threading
import time
from concurrent.futures import Future
from pathlib import Path
from typing import Any

REQUEST_TTL_S = 3600
EXECUTION_TTL_S = 600
MAX_STORED_ARGUMENTS = 32_768
GENESIS_HASH = "0" * 64
_GROUP_COMMIT_MAX = 256  # events per group-commit transaction

PENDING, APPROVED, DENIED, EXECUTED, EXPIRED = "pending", "approved", "denied", "executed", "expired"
_REQ_MAC_RE = re.compile(r"\s*\[req_mac=([0-9a-f]{24})\]$")
_LOCAL_CLIENT_ALIASES = frozenset({"local", "stdio", "cli", "stdio-local"})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    event_type   TEXT NOT NULL,
    call_id      TEXT,
    client       TEXT NOT NULL,
    server       TEXT NOT NULL,
    tool         TEXT NOT NULL,
    tool_class   TEXT NOT NULL,
    decision     TEXT NOT NULL,
    status       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    arg_keys     TEXT NOT NULL,
    duration_ms  INTEGER,
    request_id   TEXT,
    policy_hash  TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id                  TEXT PRIMARY KEY,
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL,
    client              TEXT NOT NULL,
    server              TEXT NOT NULL,
    tool                TEXT NOT NULL,
    tool_class          TEXT NOT NULL,
    required_role       TEXT,
    fingerprint         TEXT NOT NULL,
    binding             TEXT NOT NULL,
    arguments_json      TEXT NOT NULL,
    arguments_truncated INTEGER NOT NULL DEFAULT 0,
    provenance_json     TEXT,
    reason              TEXT NOT NULL,
    status              TEXT NOT NULL,
    decided_at          REAL,
    decided_by          TEXT,
    decision_reason     TEXT,
    executed_at         REAL,
    notified_at         REAL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_requests_binding ON requests(binding);
CREATE INDEX IF NOT EXISTS idx_requests_status_exp ON requests(status, expires_at);
"""


class RequestError(ValueError):
    """Decision error (unknown, expired, already decided, self-approval forbidden, role mismatch)."""


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(server: str, tool: str, arguments: dict[str, Any]) -> str:
    """SHA-256 fingerprint of the exact call (English canonical keys, ADR-30)."""
    return hashlib.sha256(
        canonical_json({"server": server, "tool": tool, "arguments": arguments}).encode("utf-8")
    ).hexdigest()


def binding(
    *,
    client: str,
    call_fingerprint: str,
    definition_hash: str,
    rule: dict[str, Any],
    policy_hash: str,
) -> str:
    """Exact cryptographic binding of an approval (ADR-19, ADR-30)."""
    return hashlib.sha256(
        canonical_json({
            "client": client,
            "call": call_fingerprint,
            "definition": definition_hash,
            "rule": rule,
            "policy_hash": policy_hash,
        }).encode("utf-8")
    ).hexdigest()


def _compute_entry_hash(prev_hash: str, row: dict[str, Any]) -> str:
    payload = canonical_json(row)
    return hashlib.sha256(f"{prev_hash}|{payload}".encode("utf-8")).hexdigest()


def _request_mac(
    *,
    rid: str,
    client: str,
    server: str,
    tool: str,
    tool_class: str,
    required_role: str | None,
    fingerprint_val: str,
    binding_hash: str,
    arguments_json: str,
    expires_at: float,
) -> str:
    return hashlib.sha256(
        canonical_json({
            "id": rid,
            "client": client,
            "server": server,
            "tool": tool,
            "tool_class": tool_class,
            "required_role": required_role,
            "fingerprint": fingerprint_val,
            "binding": binding_hash,
            "arguments_json": arguments_json,
            "expires_at": round(float(expires_at), 3),
        }).encode("utf-8")
    ).hexdigest()[:24]


def _with_req_mac(reason: str, mac: str) -> str:
    tag = f"[req_mac={mac}]"
    base = reason[: 500 - len(tag) - 1].rstrip()
    return f"{base} {tag}" if base else tag


def _ensure_private_files(db_path: str) -> None:
    if db_path == ":memory:":
        return
    for suffix in ("", "-wal", "-shm"):
        p = f"{db_path}{suffix}"
        try:
            if stat.S_IMODE(os.stat(p).st_mode) != 0o600:  # one stat per file; chmod only when needed
                os.chmod(p, 0o600)
        except OSError:
            pass


class Ledger:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            parent = Path(self.path).parent
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
        self._lock = threading.Lock()
        # Group commit (see `append_event`): one writer thread, started on the first event.
        self._queue: queue.SimpleQueue[tuple[dict[str, Any], Future[int]] | None] = queue.SimpleQueue()
        self._writer: threading.Thread | None = None
        self._writer_state_lock = threading.Lock()
        self._closed = False
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.executescript(_SCHEMA)
        _ensure_private_files(self.path)

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    @property
    def lock(self) -> threading.Lock:
        return self._lock

    def _rows(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        cur = self._conn.execute(query, params)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def _append_event_locked(
        self,
        *,
        event_type: str,
        client: str,
        server: str,
        tool: str,
        tool_class: str,
        decision: str,
        status: str,
        reason: str,
        fingerprint: str,
        arg_keys: list[str],
        policy_hash: str,
        call_id: str | None = None,
        duration_ms: int | None = None,
        request_id: str | None = None,
    ) -> int:
        ts = time.time()
        keys_str = ",".join(sorted(arg_keys))[:500]
        reason_trimmed = reason[:500]
        row_data = {
            "ts": ts,
            "event_type": event_type,
            "call_id": call_id,
            "client": client,
            "server": server,
            "tool": tool,
            "tool_class": tool_class,
            "decision": decision,
            "status": status,
            "reason": reason_trimmed,
            "fingerprint": fingerprint,
            "arg_keys": keys_str,
            "duration_ms": duration_ms,
            "request_id": request_id,
            "policy_hash": policy_hash,
        }
        last = self._conn.execute("SELECT entry_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last[0] if last else GENESIS_HASH
        entry_hash = _compute_entry_hash(prev_hash, row_data)
        cur = self._conn.execute(
            "INSERT INTO events (ts, event_type, call_id, client, server, tool, tool_class, decision,"
            " status, reason, fingerprint, arg_keys, duration_ms, request_id, policy_hash, prev_hash, entry_hash)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                ts, event_type, call_id, client, server, tool, tool_class, decision,
                status, reason_trimmed, fingerprint, keys_str, duration_ms, request_id,
                policy_hash, prev_hash, entry_hash,
            ),
        )
        return int(cur.lastrowid)

    def append_event(
        self,
        *,
        event_type: str,
        client: str,
        server: str,
        tool: str,
        tool_class: str,
        decision: str,
        status: str,
        reason: str,
        fingerprint: str,
        arg_keys: list[str],
        policy_hash: str,
        call_id: str | None = None,
        duration_ms: int | None = None,
        request_id: str | None = None,
    ) -> int:
        """Append one chained event and return its `seq` once it is durably committed.

        Group commit: concurrent callers hand their event to a single writer thread, which appends every
        queued event in one `BEGIN IMMEDIATE` transaction (one `SAVEPOINT` per event, so a failing event
        rolls back alone) and commits once. Guarantees are unchanged: chain order is the order events are
        appended, `synchronous=FULL` still applies, and this call returns only after the COMMIT.
        """
        event = {
            "event_type": event_type,
            "client": client,
            "server": server,
            "tool": tool,
            "tool_class": tool_class,
            "decision": decision,
            "status": status,
            "reason": reason,
            "fingerprint": fingerprint,
            "arg_keys": list(arg_keys),
            "policy_hash": policy_hash,
            "call_id": call_id,
            "duration_ms": duration_ms,
            "request_id": request_id,
        }
        fut: Future[int] = Future()
        with self._writer_state_lock:
            if self._closed:
                raise RuntimeError("ledger is closed")
            if self._writer is None or not self._writer.is_alive():
                self._writer = threading.Thread(target=self._writer_loop, name="dw-ledger-writer", daemon=True)
                self._writer.start()
            self._queue.put((event, fut))
        return fut.result()

    def _writer_loop(self) -> None:
        while True:
            first = self._queue.get()
            if first is None:
                return
            batch = [first]
            stop = False
            while len(batch) < _GROUP_COMMIT_MAX:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is None:
                    stop = True
                    break
                batch.append(item)
            self._commit_batch(batch)
            if stop:
                return

    def _commit_batch(self, batch: list[tuple[dict[str, Any], Future[int]]]) -> None:
        results: list[tuple[Future[int], int | None, BaseException | None]] = []
        try:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    for event, fut in batch:
                        self._conn.execute("SAVEPOINT dw_event")
                        try:
                            seq = self._append_event_locked(**event)
                        except Exception as exc:  # noqa: BLE001 - reported to that caller only
                            self._conn.execute("ROLLBACK TO dw_event")
                            self._conn.execute("RELEASE dw_event")
                            results.append((fut, None, exc))
                        else:
                            self._conn.execute("RELEASE dw_event")
                            results.append((fut, seq, None))
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
        except BaseException as exc:  # noqa: BLE001 - nothing was committed: every caller of the batch fails
            for _event, fut in batch:
                if not fut.done():
                    fut.set_exception(exc)
            return
        try:  # committed: a permission fix-up failing here must not make callers believe the events are lost
            _ensure_private_files(self.path)
        except Exception:  # noqa: BLE001
            pass
        for fut, seq, err in results:
            if err is not None:
                fut.set_exception(err)
            else:
                fut.set_result(int(seq))  # type: ignore[arg-type]

    def record_auth_event(self, *, account: str, status: str, client_ip: str, detail: str = "") -> int:
        return self.append_event(
            event_type="auth",
            client=f"{account or 'anonymous'}@{client_ip}",
            server="dw-approve-ui",
            tool="auth",
            tool_class="auth",
            decision="allow" if status == "login_ok" else "deny",
            status=status,
            reason=detail or status,
            fingerprint="-",
            arg_keys=[],
            policy_hash="-",
        )

    def head_anchor(self) -> tuple[int, str] | None:
        with self._lock:
            row = self._conn.execute("SELECT seq, entry_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            return (int(row[0]), str(row[1])) if row else None

    def verify_chain(self, *, anchor_seq: int | None = None, anchor_hash: str | None = None) -> tuple[bool, str]:
        with self._lock:
            rows = self._rows("SELECT * FROM events ORDER BY seq ASC")
            reqs = self._rows(
                "SELECT id, status, decided_by, server, tool, client, tool_class, required_role,"
                " fingerprint, binding, arguments_json, expires_at FROM requests"
            )
            has_defs = (
                self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='definitions'"
                ).fetchone()
                is not None
            )
            defs_by_key = (
                {
                    (str(d["server"]), str(d["tool"])): d
                    for d in self._rows("SELECT server, tool, status, pinned_hash, approved_by FROM definitions")
                }
                if has_defs
                else {}
            )
        expected_prev = GENESIS_HASH
        expected_seq = 1
        anchor_seen = anchor_seq is None
        pending_seqs: dict[str, int] = {}
        pending_macs: dict[str, str] = {}
        started_ids: set[str] = set()
        decided_events: dict[str, dict[str, Any]] = {}
        decided_macs: dict[str, str] = {}
        policy_reloaded_seqs: list[int] = []
        registry_approved_events: list[dict[str, Any]] = []
        s1_epoch_seq: int | None = None

        for r in rows:
            seq_num = int(r["seq"])
            if seq_num != expected_seq:
                return False, f"sequence gap at seq={r['seq']} (expected {expected_seq})"
            if r["prev_hash"] != expected_prev:
                return False, f"prev_hash mismatch at seq={r['seq']}"
            row_data = {
                "ts": r["ts"],
                "event_type": r["event_type"],
                "call_id": r["call_id"],
                "client": r["client"],
                "server": r["server"],
                "tool": r["tool"],
                "tool_class": r["tool_class"],
                "decision": r["decision"],
                "status": r["status"],
                "reason": r["reason"],
                "fingerprint": r["fingerprint"],
                "arg_keys": r["arg_keys"],
                "duration_ms": r["duration_ms"],
                "request_id": r["request_id"],
                "policy_hash": r["policy_hash"],
            }
            calc = _compute_entry_hash(expected_prev, row_data)
            if calc != r["entry_hash"]:
                return False, f"entry_hash mismatch at seq={r['seq']}"
            if anchor_seq is not None and seq_num == int(anchor_seq):
                if r["entry_hash"] != anchor_hash:
                    return False, f"anchor mismatch at seq={anchor_seq}"
                anchor_seen = True

            et = str(r["event_type"])
            rid = r["request_id"]
            if et in ("gateway_started", "request_approved", "request_denied") and s1_epoch_seq is None:
                s1_epoch_seq = seq_num
            if et == "policy_reloaded":
                policy_reloaded_seqs.append(seq_num)
            if et == "registry_approved":
                registry_approved_events.append(r)
            if rid:
                rid_s = str(rid)
                mac_m = _REQ_MAC_RE.search(str(r["reason"] or ""))
                if et == "call_pending":
                    pending_seqs[rid_s] = seq_num
                    if mac_m:
                        pending_macs[rid_s] = mac_m.group(1)
                elif et == "call_started":
                    started_ids.add(rid_s)
                elif et in ("request_approved", "request_denied"):
                    decided_events[rid_s] = r
                    if mac_m:
                        decided_macs[rid_s] = mac_m.group(1)

            expected_prev = calc
            expected_seq += 1
        if not anchor_seen:
            return False, f"anchor seq={anchor_seq} not found"

        # Cross-check mutable `requests` table against hash-chained `events` (backward-compatible with pre-S1 history).
        req_by_id = {str(rq["id"]): rq for rq in reqs}
        for rid_s, ev in decided_events.items():
            rq = req_by_id.get(rid_s)
            if rq is None:
                return False, f"request {rid_s} missing from requests table (present in events)"
            reloaded_after = any(s > int(ev["seq"]) for s in policy_reloaded_seqs)
            if ev["event_type"] == "request_approved":
                expected_statuses: tuple[str, ...] = (APPROVED, EXECUTED, EXPIRED) if reloaded_after else (APPROVED, EXECUTED)
            else:
                expected_statuses = (DENIED,)
            if rq["status"] not in expected_statuses:
                return False, f"request {rid_s} status '{rq['status']}' contradicts {ev['event_type']}"
            decider = str(rq["decided_by"] or "")
            verb = "approved" if ev["event_type"] == "request_approved" else "denied"
            prefix = f"{verb} by {decider}"
            ev_reason = _REQ_MAC_RE.sub("", str(ev["reason"] or "")).strip()
            if not decider or (ev_reason != prefix and not ev_reason.startswith(prefix + ": ")):
                return False, f"request {rid_s} decided_by '{decider}' contradicts chained event"
        for rid_s, pseq in pending_seqs.items():
            rq = req_by_id.get(rid_s)
            if rq is None:
                return False, f"pending request {rid_s} missing from requests table"
            if rq["status"] == EXECUTED and rid_s not in started_ids:
                return False, f"request {rid_s} marked executed without call_started event"
            reloaded_after = any(s > pseq for s in policy_reloaded_seqs)
            if (
                s1_epoch_seq is not None
                and pseq > s1_epoch_seq
                and rq["status"] in (APPROVED, DENIED)
                and rid_s not in decided_events
                and not reloaded_after
            ):
                return False, f"request {rid_s} has unlogged decision '{rq['status']}' in requests table"
        for rid_s in started_ids:
            rq = req_by_id.get(rid_s)
            if rq is not None and rq["status"] != EXECUTED:
                return False, f"request {rid_s} has call_started event but status is '{rq['status']}'"
        for rid_s, rq in req_by_id.items():
            expected_mac = decided_macs.get(rid_s) or pending_macs.get(rid_s)
            if expected_mac is not None:
                actual_mac = _request_mac(
                    rid=rid_s,
                    client=str(rq["client"]),
                    server=str(rq["server"]),
                    tool=str(rq["tool"]),
                    tool_class=str(rq["tool_class"]),
                    required_role=rq["required_role"],
                    fingerprint_val=str(rq["fingerprint"]),
                    binding_hash=str(rq["binding"]),
                    arguments_json=str(rq["arguments_json"]),
                    expires_at=float(rq["expires_at"]),
                )
                if actual_mac != expected_mac:
                    return False, f"request {rid_s} mutable columns tampered (req_mac mismatch)"
        if has_defs:
            for ev in registry_approved_events:
                drow = defs_by_key.get((str(ev["server"]), str(ev["tool"])))
                if drow is None:
                    return False, f"registry_approved for {ev['server']}/{ev['tool']} missing from definitions table"
                if drow["status"] == "pinned" and drow["pinned_hash"] == ev["fingerprint"]:
                    if str(drow["approved_by"] or "") != str(ev["client"] or ""):
                        return False, f"definitions approved_by mismatch for {ev['server']}/{ev['tool']}"
        return True, f"verified {len(rows)} event(s)"

    def export_jsonl(self) -> str:
        with self._lock:
            rows = self._rows("SELECT * FROM events ORDER BY seq ASC")
        return "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in rows) + ("\n" if rows else "")

    def summary(self) -> dict[str, Any]:
        with self._lock:
            by_status = {
                r[0]: r[1]
                for r in self._conn.execute("SELECT status, COUNT(*) FROM events GROUP BY status").fetchall()
            }
            total = int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            pending = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM requests WHERE status = ? AND expires_at > ?",
                    (PENDING, time.time()),
                ).fetchone()[0]
            )
        return {"total_events": total, "by_status": by_status, "pending_requests": pending}

    def recent_events(self, n: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return self._rows("SELECT * FROM events ORDER BY seq DESC LIMIT ?", (n,))

    def iter_started_calls(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._rows(
                "SELECT * FROM events WHERE event_type IN ('call_started', 'call_denied', 'call_pending', 'call_quarantined', 'call_shadow')"
                " ORDER BY seq ASC"
            )

    # ------------------------------------------------------------------ requests (HITL)
    def create_request(
        self,
        *,
        client: str,
        server: str,
        tool: str,
        tool_class: str,
        required_role: str | None,
        fingerprint: str,
        masked_arguments: dict[str, Any],
        reason: str,
        binding_hash: str,
        provenance: dict[str, Any] | None = None,
    ) -> str:
        rid = "R-" + secrets.token_hex(16)
        args_str = json.dumps(masked_arguments, ensure_ascii=False, sort_keys=True)
        truncated = 0
        if len(args_str.encode("utf-8")) > MAX_STORED_ARGUMENTS:
            truncated = 1
            args_str = json.dumps({"_truncated": True, "preview": args_str[:MAX_STORED_ARGUMENTS]}, ensure_ascii=False)
        prov_str = json.dumps(provenance, ensure_ascii=False, sort_keys=True) if provenance else None
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO requests (id, created_at, expires_at, client, server, tool, tool_class,"
                " required_role, fingerprint, binding, arguments_json, arguments_truncated,"
                " provenance_json, reason, status)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    rid, now, now + REQUEST_TTL_S, client, server, tool, tool_class,
                    required_role, fingerprint, binding_hash, args_str, truncated,
                    prov_str, reason[:500], PENDING,
                ),
            )
        _ensure_private_files(self.path)
        return rid

    def create_pending_request(
        self,
        *,
        client: str,
        server: str,
        tool: str,
        tool_class: str,
        required_role: str | None,
        fingerprint: str,
        masked_arguments: dict[str, Any],
        reason: str,
        binding_hash: str,
        arg_keys: list[str],
        policy_hash: str,
        provenance: dict[str, Any] | None = None,
    ) -> str:
        """Atomically insert a pending request and append the chained `call_pending` event."""
        rid = "R-" + secrets.token_hex(16)
        args_str = json.dumps(masked_arguments, ensure_ascii=False, sort_keys=True)
        truncated = 0
        if len(args_str.encode("utf-8")) > MAX_STORED_ARGUMENTS:
            truncated = 1
            args_str = json.dumps({"_truncated": True, "preview": args_str[:MAX_STORED_ARGUMENTS]}, ensure_ascii=False)
        prov_str = json.dumps(provenance, ensure_ascii=False, sort_keys=True) if provenance else None
        now = time.time()
        expires_at = now + REQUEST_TTL_S
        mac = _request_mac(
            rid=rid,
            client=client,
            server=server,
            tool=tool,
            tool_class=tool_class,
            required_role=required_role,
            fingerprint_val=fingerprint,
            binding_hash=binding_hash,
            arguments_json=args_str,
            expires_at=expires_at,
        )
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO requests (id, created_at, expires_at, client, server, tool, tool_class,"
                    " required_role, fingerprint, binding, arguments_json, arguments_truncated,"
                    " provenance_json, reason, status)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        rid, now, expires_at, client, server, tool, tool_class,
                        required_role, fingerprint, binding_hash, args_str, truncated,
                        prov_str, reason[:500], PENDING,
                    ),
                )
                self._append_event_locked(
                    event_type="call_pending",
                    client=client,
                    server=server,
                    tool=tool,
                    tool_class=tool_class,
                    decision="approval",
                    status="pending",
                    reason=_with_req_mac(reason, mac),
                    fingerprint=fingerprint,
                    arg_keys=arg_keys,
                    policy_hash=policy_hash,
                    request_id=rid,
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        _ensure_private_files(self.path)
        return rid

    def consume_and_record(
        self,
        rid: str,
        binding_hash: str,
        *,
        client: str,
        server: str,
        tool: str,
        tool_class: str,
        decision: str,
        reason: str,
        fingerprint: str,
        arg_keys: list[str],
        policy_hash: str,
        call_id: str,
    ) -> bool:
        """Atomically consume an approved request and record `call_started` in the same SQLite transaction."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE requests SET status = ?, executed_at = ? WHERE id = ? AND binding = ?"
                    " AND status = ? AND expires_at > ?",
                    (EXECUTED, now, rid, binding_hash, APPROVED, now),
                )
                if cur.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return False
                self._append_event_locked(
                    event_type="call_started",
                    client=client,
                    server=server,
                    tool=tool,
                    tool_class=tool_class,
                    decision=decision,
                    status="started",
                    reason=reason,
                    fingerprint=fingerprint,
                    arg_keys=arg_keys,
                    policy_hash=policy_hash,
                    call_id=call_id,
                    request_id=rid,
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        _ensure_private_files(self.path)
        return True

    def invalidate_pending_on_policy_change(self, new_policy_hash: str, *, epoch: int) -> int:
        """Invalidate pending/approved requests on policy reload to prevent A->B->A rollback replay."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE requests SET status = ?, decided_at = COALESCE(decided_at, ?),"
                    " decision_reason = ? WHERE status IN (?, ?)",
                    (EXPIRED, now, f"policy changed (epoch {epoch})", PENDING, APPROVED),
                )
                self._append_event_locked(
                    event_type="policy_reloaded",
                    client="dw-core",
                    server="dw-core",
                    tool="policy",
                    tool_class="system",
                    decision="allow",
                    status="reloaded",
                    reason=f"policy changed (epoch {epoch}); invalidated {cur.rowcount} request(s)",
                    fingerprint="-",
                    arg_keys=[],
                    policy_hash=new_policy_hash,
                )
                self._conn.execute("COMMIT")
                count = int(cur.rowcount)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        _ensure_private_files(self.path)
        return count

    def last_expired_approval(self, binding_hash: str) -> dict[str, Any] | None:
        with self._lock:
            rows = self._rows(
                "SELECT * FROM requests WHERE binding = ? AND status = ? AND expires_at <= ?"
                " ORDER BY decided_at DESC LIMIT 1",
                (binding_hash, APPROVED, time.time()),
            )
        return rows[0] if rows else None

    def bound_request(self, binding_hash: str) -> dict[str, Any] | None:
        with self._lock:
            rows = self._rows(
                "SELECT * FROM requests WHERE binding = ? AND status IN (?,?,?) AND expires_at > ?"
                " ORDER BY created_at DESC LIMIT 1",
                (binding_hash, PENDING, APPROVED, DENIED, time.time()),
            )
        return rows[0] if rows else None

    def consume(self, rid: str, binding_hash: str) -> bool:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE requests SET status = ?, executed_at = ? WHERE id = ? AND binding = ?"
                " AND status = ? AND expires_at > ?",
                (EXECUTED, now, rid, binding_hash, APPROVED, now),
            )
            return cur.rowcount == 1

    def get_request(self, rid: str) -> dict[str, Any] | None:
        with self._lock:
            rows = self._rows("SELECT * FROM requests WHERE id = ?", (rid,))
        return rows[0] if rows else None

    def decide(
        self,
        rid: str,
        *,
        approved: bool,
        by: str,
        reason: str = "",
        allow_self_approval: bool = False,
    ) -> dict[str, Any]:
        decider = by.strip()[:200]
        if not decider:
            raise RequestError("missing approver identity")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._rows("SELECT * FROM requests WHERE id = ?", (rid,))
                if not rows:
                    raise RequestError(f"unknown request {rid}")
                d = rows[0]
                if d["status"] != PENDING:
                    raise RequestError(f"request {rid} is already {d['status']}: decision refused")
                if d["expires_at"] <= now:
                    raise RequestError(f"request {rid} has expired: agent must submit a new call")
                client_norm = str(d["client"]).strip().casefold()
                decider_norm = decider.strip().casefold()
                try:
                    proc_user = getpass.getuser().strip().casefold()
                except Exception:
                    proc_user = ""
                env_user = os.environ.get("USER", "").strip().casefold()
                local_users = {u for u in (proc_user, env_user) if u}
                same_local = client_norm in _LOCAL_CLIENT_ALIASES and decider_norm in (_LOCAL_CLIENT_ALIASES | local_users)
                if not allow_self_approval and (decider_norm == client_norm or same_local):
                    raise RequestError(f"self-approval forbidden: approver '{decider}' matches requester")
                status = APPROVED if approved else DENIED
                expires_at = now + EXECUTION_TTL_S if approved else d["expires_at"]
                self._conn.execute(
                    "UPDATE requests SET status = ?, decided_at = ?, decided_by = ?, decision_reason = ?,"
                    " expires_at = ? WHERE id = ? AND status = ?",
                    (status, now, decider, reason[:500], expires_at, rid, PENDING),
                )
                pol_row = self._conn.execute(
                    "SELECT policy_hash FROM events WHERE request_id = ? ORDER BY seq DESC LIMIT 1",
                    (rid,),
                ).fetchone()
                pol_hash = str(pol_row[0]) if pol_row and pol_row[0] else ""
                try:
                    raw_args = json.loads(d["arguments_json"] or "{}")
                    arg_keys = list(raw_args.keys()) if isinstance(raw_args, dict) else []
                except ValueError:
                    arg_keys = []
                mac = _request_mac(
                    rid=rid,
                    client=str(d["client"]),
                    server=str(d["server"]),
                    tool=str(d["tool"]),
                    tool_class=str(d["tool_class"]),
                    required_role=d["required_role"],
                    fingerprint_val=str(d["fingerprint"]),
                    binding_hash=str(d["binding"]),
                    arguments_json=str(d["arguments_json"]),
                    expires_at=float(expires_at),
                )
                ev_reason = _with_req_mac(
                    f"{status} by {decider}" + (f": {reason[:300]}" if reason else ""),
                    mac,
                )
                self._append_event_locked(
                    event_type="request_approved" if approved else "request_denied",
                    client=str(d["client"]),
                    server=str(d["server"]),
                    tool=str(d["tool"]),
                    tool_class=str(d["tool_class"]),
                    decision="allow" if approved else "deny",
                    status=status,
                    reason=ev_reason,
                    fingerprint=str(d["fingerprint"]),
                    arg_keys=arg_keys,
                    policy_hash=pol_hash,
                    request_id=rid,
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        d.update(status=status, decided_at=now, decided_by=decider, decision_reason=reason[:500], expires_at=expires_at)
        return d

    def pending_to_notify(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._rows(
                "SELECT * FROM requests WHERE status = ? AND expires_at > ? AND notified_at IS NULL ORDER BY created_at",
                (PENDING, time.time()),
            )

    def mark_notified(self, rid: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE requests SET notified_at = ? WHERE id = ?", (time.time(), rid))

    def recent_requests(self, n: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return self._rows("SELECT * FROM requests ORDER BY created_at DESC LIMIT ?", (n,))

    def pending_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._rows(
                "SELECT * FROM requests WHERE status = ? AND expires_at > ? ORDER BY created_at",
                (PENDING, time.time()),
            )

    def close(self) -> None:
        with self._writer_state_lock:
            self._closed = True
            writer = self._writer
            if writer is not None and writer.is_alive():
                self._queue.put(None)  # after every queued event: they are all committed first
        if writer is not None:
            writer.join()
        with self._lock:
            self._conn.close()
        _ensure_private_files(self.path)
