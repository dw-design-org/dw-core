"""Pinned tool definition registry (C8, ADR-24 — OWASP MCP03 anti-rug-pull & schema poisoning).

Rules applied at gateway startup:
- First run for a server: tools are pinned unless their definition triggers injection heuristics or exceeds
  schema traversal depth (> 20 -> fail-closed quarantine).
- Same canonical SHA-256 fingerprint: pinned.
- Modified fingerprint or new tool on an already-known server: quarantined under a neutral description.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from dw_core.guard import load_guard
from dw_core.ledger import Ledger, _ensure_private_files

_g = load_guard()

PINNED = "pinned"
QUARANTINED = "quarantined"
MAX_STORED_DEFINITION = 64 * 1024
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema")
_ANALYZE_VERB = "upstream-definition"
_MAX_DEPTH = 20
_DEPTH_EXCEEDED = object()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS definitions (
    server      TEXT NOT NULL,
    tool        TEXT NOT NULL,
    status      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    pinned_hash TEXT,
    pinned_def  TEXT,
    pinned_at   REAL,
    approved_by TEXT,
    seen_hash   TEXT NOT NULL,
    seen_def    TEXT NOT NULL,
    seen_at     REAL NOT NULL,
    PRIMARY KEY (server, tool)
);
"""


@dataclass(frozen=True)
class ToolState:
    server: str
    tool: str
    status: str
    reason: str
    fingerprint: str

    @property
    def usable(self) -> bool:
        return self.status == PINNED


def pinned_definition(raw: dict[str, Any]) -> dict[str, Any]:
    return {k: raw[k] for k in PINNED_FIELDS if k in raw}


def definition_fingerprint(raw: dict[str, Any]) -> str:
    canon = json.dumps(pinned_definition(raw), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _extract_texts(value: Any, depth: int = 0) -> Iterable[Any]:
    if depth > _MAX_DEPTH:
        yield _DEPTH_EXCEEDED
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, sub in value.items():
            yield str(k)
            yield from _extract_texts(sub, depth + 1)
    elif isinstance(value, list):
        for sub in value:
            yield from _extract_texts(sub, depth + 1)


_analyzer = _g.OutputGuard(_g.GuardPolicy(raw_verbs=frozenset({_ANALYZE_VERB}), locale="en"))


def analyze_definition(raw: dict[str, Any]) -> tuple[int, bool]:
    """Return `(suspicious_line_count, depth_exceeded)` (fail-closed if schema depth > 20)."""
    texts: list[str] = []
    for item in _extract_texts(pinned_definition(raw)):
        if item is _DEPTH_EXCEEDED:
            return 0, True
        if isinstance(item, str) and item.strip() and item not in texts:
            texts.append(item)
    hits = sum(_analyzer.filter_text(_ANALYZE_VERB, t).masked_lines for t in texts)
    return hits, False


def _bounded_json(raw: dict[str, Any]) -> str:
    text = json.dumps(pinned_definition(raw), sort_keys=True, ensure_ascii=False, indent=1)
    return text if len(text) <= MAX_STORED_DEFINITION else text[:MAX_STORED_DEFINITION] + "\n...[truncated]"


class Registry:
    def __init__(self, target: str | Path | Ledger) -> None:
        if isinstance(target, Ledger):
            self.path = target.path
            self._conn = target.connection
            self._lock = target.lock
            self._ledger: Ledger | None = target
            self._owns_conn = False
        else:
            self.path = str(target)
            self._ledger = None
            if self.path != ":memory:":
                parent = Path(self.path).parent
                parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
            self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
            self._lock = threading.Lock()
            self._owns_conn = True
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.executescript(_SCHEMA)
        _ensure_private_files(self.path)

    def inspect_catalog(self, server: str, tools: list[dict[str, Any]], *, write: bool = True) -> dict[str, ToolState]:
        now = time.time()
        with self._lock:
            known = {
                row[0]: row
                for row in self._conn.execute(
                    "SELECT tool, status, pinned_hash FROM definitions WHERE server = ?", (server,)
                )
            }
            first_seen = not known
            states: dict[str, ToolState] = {}
            if write:
                self._conn.execute("BEGIN IMMEDIATE")
            try:
                for raw in tools:
                    name = raw["name"]
                    fp = definition_fingerprint(raw)
                    hits, depth_bad = analyze_definition(raw)
                    row = known.get(name)
                    if depth_bad:
                        status, reason = QUARANTINED, f"schema depth exceeds {_MAX_DEPTH} (fail-closed)"
                    elif row is not None and row[2] == fp:
                        status, reason = PINNED, "definition matches pinned fingerprint"
                    elif row is not None and row[2] is not None:
                        status, reason = QUARANTINED, "definition changed by upstream server since pinning"
                    elif row is not None:
                        status, reason = QUARANTINED, "never approved by administrator"
                    elif hits:
                        status, reason = QUARANTINED, f"{hits} line(s) look like AI instructions"
                    elif first_seen:
                        status, reason = PINNED, "pinned on server first run"
                    else:
                        status, reason = QUARANTINED, "new tool appeared on an already pinned server"
                    if hits and status == QUARANTINED and "instructions" not in reason:
                        reason += f"; {hits} line(s) look like AI instructions"
                    states[name] = ToolState(server, name, status, reason, fp)
                    if not write:
                        continue
                    seen_json = _bounded_json(raw)
                    if row is None and status == PINNED:
                        self._conn.execute(
                            "INSERT INTO definitions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (server, name, status, reason, fp, seen_json, now, "first-run", fp, seen_json, now),
                        )
                    elif row is None:
                        self._conn.execute(
                            "INSERT INTO definitions VALUES (?,?,?,?,NULL,NULL,NULL,NULL,?,?,?)",
                            (server, name, status, reason, fp, seen_json, now),
                        )
                    else:
                        self._conn.execute(
                            "UPDATE definitions SET status = ?, reason = ?, seen_hash = ?, seen_def = ?, seen_at = ?"
                            " WHERE server = ? AND tool = ?",
                            (status, reason, fp, seen_json, now, server, name),
                        )
                if write:
                    self._conn.execute("COMMIT")
            except BaseException:
                if write:
                    self._conn.execute("ROLLBACK")
                raise
        if write:
            _ensure_private_files(self.path)
        return states

    def list_tools(self, server: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT server, tool, status, reason, pinned_hash, seen_hash, pinned_at, approved_by, seen_at FROM definitions"
        params: tuple[Any, ...] = ()
        if server:
            query += " WHERE server = ?"
            params = (server,)
        with self._lock:
            cur = self._conn.execute(query + " ORDER BY server, tool", params)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_tool(self, server: str, tool: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM definitions WHERE server = ? AND tool = ?", (server, tool))
            row = cur.fetchone()
            return dict(zip([c[0] for c in cur.description], row)) if row else None

    def approve(self, server: str, tool: str | None, by: str, *, expected_hash: str | None = None) -> list[str]:
        if expected_hash is not None:
            if tool is None:
                raise ValueError("--hash can only be used when approving a single tool")
            h_clean = expected_hash.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{12,64}", h_clean):
                raise ValueError("--hash must be 12 to 64 hexadecimal characters")
            expected_hash = h_clean
        query = "SELECT tool, seen_hash FROM definitions WHERE server = ? AND status = ?"
        params: tuple[Any, ...] = (server, QUARANTINED)
        if tool is not None:
            query += " AND tool = ?"
            params += (tool,)
        approver = by[:200]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(query, params).fetchall()
                if expected_hash is not None and rows:
                    seen_hash = str(rows[0][1])
                    if not seen_hash.startswith(expected_hash):
                        raise ValueError(
                            f"hash mismatch for {server}/{rows[0][0]}: expected prefix {expected_hash}, saw {seen_hash[:12]}"
                        )
                names = [r[0] for r in rows]
                for name, seen_hash in rows:
                    self._conn.execute(
                        "UPDATE definitions SET status = ?, reason = ?, pinned_hash = seen_hash,"
                        " pinned_def = seen_def, pinned_at = ?, approved_by = ? WHERE server = ? AND tool = ?",
                        (PINNED, "approved by administrator", time.time(), approver, server, name),
                    )
                    if self._ledger is not None:
                        self._ledger._append_event_locked(
                            event_type="registry_approved",
                            client=approver,
                            server=server,
                            tool=name,
                            tool_class="system",
                            decision="allow",
                            status=PINNED,
                            reason=f"approved by {approver}",
                            fingerprint=str(seen_hash),
                            arg_keys=[],
                            policy_hash="-",
                        )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        _ensure_private_files(self.path)
        return names

    def close(self) -> None:
        if self._owns_conn:
            with self._lock:
                self._conn.close()
            _ensure_private_files(self.path)
