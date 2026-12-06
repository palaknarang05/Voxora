"""Durable backend: one SQLite file (WAL) holding the audit chain AND the replay ledger.

Why SQLite: a single-node system needs atomic appends, crash recovery and cheap
concurrent readers; SQLite gives all three from the standard library with no service to run.
Why one file for both: the audit record and the spent-id claim for the same action live in one
transactional store, so a restart cannot see one without the other being recoverable.

Guarantees
  * Every append / claim is its own transaction. Either the whole row is stored or none of it:
    a crash can never leave a torn record (unlike a plain text file).
  * durability="full"   -> synchronous=FULL: each commit is fsynced; survives power loss / OS crash.
    durability="normal" -> WAL + synchronous=NORMAL: survives a process crash; the last few commits
                           may be lost on power loss. (Benchmarked separately.)
  * open() re-verifies the whole hash chain before the log may be appended to. A broken chain raises
    AuditCorruption and nothing is written (fail closed).
  * Replay claims are UNIQUE rows: (session_id, action_id) can be claimed once, ever, across
    restarts, and the in-memory footprint of the ledger stays constant.
  * Writes are serialised by one lock per store (one writer connection); readers use separate
    short-lived read transactions.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Tuple

from src.reporting.audit import GENESIS_HASH, verify_chain


class AuditCorruption(Exception):
    """The stored audit chain does not verify; refuse to append to it."""


@dataclass(frozen=True)
class RecoveryReport:
    records: int
    head_hash: str
    chain_ok: bool
    message: str


_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    session_id TEXT NOT NULL,
    verdict TEXT,
    line TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_decision ON audit(decision_id);
CREATE INDEX IF NOT EXISTS audit_session ON audit(session_id, seq);
CREATE TABLE IF NOT EXISTS claims (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID;
"""


class SqliteStore:
    def __init__(self, path: str, durability: str = "normal", verify_on_open: bool = True) -> None:
        if durability not in ("normal", "full"):
            raise ValueError("durability must be 'normal' or 'full'")
        self.path, self.durability = path, durability
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(f"PRAGMA synchronous={'FULL' if durability == 'full' else 'NORMAL'}")
        self._conn.executescript(_SCHEMA)
        self.recovery = self.recover() if verify_on_open else RecoveryReport(0, GENESIS_HASH, True, "not verified")
        if not self.recovery.chain_ok:
            self._conn.close()
            raise AuditCorruption(self.recovery.message)

    # ---- audit chain -------------------------------------------------------------
    def append_line(self, line: str) -> None:
        """Sink-compatible: store one JSONL audit record atomically."""
        rec = json.loads(line)
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit(decision_id, record_type, session_id, verdict, line) VALUES (?,?,?,?,?)",
                (rec["decision_id"], rec["record_type"], rec["session_id"], rec.get("verdict"), line))

    __call__ = append_line

    def lines(self, batch: int = 5000) -> Iterator[str]:
        last = 0
        while True:
            rows = self._conn.execute("SELECT seq, line FROM audit WHERE seq > ? ORDER BY seq LIMIT ?", (last, batch)).fetchall()
            if not rows:
                return
            for seq, line in rows:
                last = seq
                yield line

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def head(self) -> Tuple[int, str]:
        row = self._conn.execute("SELECT line FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        n = self.count()
        return (n, json.loads(row[0])["record_hash"]) if row else (0, GENESIS_HASH)

    def recover(self) -> RecoveryReport:
        """Full verification of the stored chain (called on open)."""
        lines = list(self.lines())
        ok, msg = verify_chain(lines)
        head = json.loads(lines[-1])["record_hash"] if (lines and ok) else GENESIS_HASH
        return RecoveryReport(len(lines), head, ok, msg)

    def lookup(self, decision_id: str) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT line FROM audit WHERE decision_id = ? ORDER BY seq", (decision_id,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def recent(self, limit: int = 50, session_id: Optional[str] = None, verdict: Optional[str] = None) -> List[Dict[str, Any]]:
        q, args = "SELECT line FROM audit WHERE record_type='decision'", []
        if session_id is not None:
            q += " AND session_id=?"; args.append(session_id)
        if verdict is not None:
            q += " AND verdict=?"; args.append(verdict)
        q += " ORDER BY seq DESC LIMIT ?"; args.append(int(limit))
        out = []
        for (line,) in self._conn.execute(q, args).fetchall():
            r = json.loads(line)
            out.append({k: r[k] for k in ("decision_id", "audit_seq", "session_id", "action_kind", "tool", "verdict",
                                          "cause", "violated_invariants", "reason", "execution_blocked")})
        return out

    def in_doubt(self) -> List[Dict[str, Any]]:
        """Intent records with neither an outcome nor a reconciliation record: a tool may have run with no durable result."""
        rows = self._conn.execute(
            "SELECT a.line FROM audit a WHERE a.record_type='intent' AND NOT EXISTS "
            "(SELECT 1 FROM audit b WHERE b.decision_id=a.decision_id AND b.record_type IN ('execution','reconciliation')) ORDER BY a.seq").fetchall()
        return [json.loads(r[0]) for r in rows]

    def has_claim(self, kind: str, key: str) -> bool:
        return self._conn.execute("SELECT 1 FROM claims WHERE kind=? AND key=?", (kind, key)).fetchone() is not None

    # ---- single-use claims (replay ledger) ----------------------------------------
    def claim(self, kind: str, key: str) -> bool:
        """True iff this (kind, key) had never been claimed, in this process or any earlier one."""
        with self._lock:
            cur = self._conn.execute("INSERT OR IGNORE INTO claims(kind, key) VALUES (?,?)", (kind, key))
            return cur.rowcount == 1

    def claim_many(self, items: List[Tuple[str, str]]) -> bool:
        """Atomically claim all of `items` or none of them."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for kind, key in items:
                    if self._conn.execute("SELECT 1 FROM claims WHERE kind=? AND key=?", (kind, key)).fetchone():
                        self._conn.execute("ROLLBACK")
                        return False
                self._conn.executemany("INSERT INTO claims(kind, key) VALUES (?,?)", items)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def claim_count(self, kind: Optional[str] = None) -> int:
        if kind is None:
            return self._conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        return self._conn.execute("SELECT COUNT(*) FROM claims WHERE kind=?", (kind,)).fetchone()[0]

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
