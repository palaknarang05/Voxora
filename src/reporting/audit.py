"""Append-only JSONL audit log.

Properties:
  * One "decision" record per verification attempt (ALLOW and BLOCK alike) and
    one "execution" record per executor outcome, linked by decision_id.
  * Hash chain: every record stores prev_hash and record_hash = SHA-256 of its
    canonical JSON (including prev_hash). verify_chain() detects edits,
    deletions and reordering of a stored log (tamper-EVIDENT, not tamper-proof:
    someone who can rewrite the whole file can recompute the chain).
  * Redaction by allow-list: parameter VALUES are logged only for keys in
    policies.ALLOWED_LOG_PARAM_KEYS; account ids are replaced with a short
    hash; conversation text is never logged; check errors log only the
    exception type name.
  * Write failures raise AuditWriteError. The pipeline treats that as a reason
    NOT to execute (fail closed).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from collections import OrderedDict, deque
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from src.models.actions import ProposedAction
from src.models.decisions import Decision, InvariantResult
from src.safety.engine import Evaluation
from src.safety.policies import ALLOWED_LOG_PARAM_KEYS, KNOWN_PARAM_KEYS
from src.tools.executor import ExecutionResult

GENESIS_HASH = "0" * 64
Sink = Callable[[str], None]


class AuditWriteError(Exception):
    """A record could not be durably written."""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _ref(value: object) -> str:
    return "ref:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def redact_params(params: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    unknown = 0
    for key, val in params:
        if key not in KNOWN_PARAM_KEYS:  # client-chosen name: mask the NAME as well as the value
            out[f"[unknown_key_{unknown}]"] = "[REDACTED]"
            unknown += 1
        elif key in ALLOWED_LOG_PARAM_KEYS:
            out[key] = val
        elif key == "account_id":
            out[key] = _ref(val)  # pseudonymous, still lets auditors correlate
        else:
            out[key] = "[REDACTED]"
    return out


class FileSink:
    def __init__(self, path: str, fsync: bool = False) -> None:
        self._path = path
        self._fsync = fsync
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)

    def __call__(self, line: str) -> None:
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            if self._fsync:
                os.fsync(f.fileno())


class MemorySink:
    def __init__(self) -> None:
        self.lines: List[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)


class CountingSink:
    """Discards content (benchmarks only); counts lines."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self, line: str) -> None:
        self.count += 1


class AuditLog:
    def __init__(self, sink: Sink, keep_index: bool = False, index_limit: int = 50_000,
                 store=None, resume: Optional[Tuple[int, str]] = None) -> None:
        """`store` (a SqliteStore) serves lookup()/recent() from disk, so memory stays bounded.
        `resume=(count, head_hash)` continues an existing, already verified chain after a restart.
        With keep_index the in-memory copy holds at most `index_limit` decisions (oldest evicted)."""
        self._sink = sink
        self._store = store
        self._index_limit = index_limit
        if resume is not None:
            self._seq, self._prev = resume
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._pending: "deque[Tuple[Dict[str, Any], str]]" = deque()   # outcome records that could not be written yet
        self._pending_max = 10_000
        self.dropped_outcomes = 0
        self.outcome_write_failures = 0   # failed attempts to write an outcome record (including retries and flushes)
        self.deferred_total = 0           # outcome records that had to be parked in the retry queue at least once
        if resume is None:
            self._seq = 0
            self._prev = GENESIS_HASH
        # Optional in-memory copy so records can be retrieved by decision_id
        # (used by the API). Off by default: benchmarks should not hold 160k records.
        self._keep = keep_index
        self._by_decision: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
        self._lines: List[str] = []

    def lookup(self, decision_id: str) -> List[Dict[str, Any]]:
        """Decision record plus its linked execution record(s). Needs keep_index=True."""
        if self._store is not None:
            return self._store.lookup(decision_id)
        with self._lock:
            return [dict(r) for r in self._by_decision.get(decision_id, [])]

    def recent(self, limit: int = 50, session_id: Optional[str] = None,
               verdict: Optional[str] = None) -> List[Dict[str, Any]]:
        """Summary rows of the newest decision records (needs keep_index=True or a store)."""
        if self._store is not None:
            return self._store.recent(limit, session_id, verdict)
        with self._lock:
            rows = [r for recs in self._by_decision.values() for r in recs if r["record_type"] == "decision"]
        rows.sort(key=lambda r: r["audit_seq"], reverse=True)
        out: List[Dict[str, Any]] = []
        for r in rows:
            if session_id is not None and r["session_id"] != session_id:
                continue
            if verdict is not None and r["verdict"] != verdict:
                continue
            out.append({k: r[k] for k in ("decision_id", "audit_seq", "session_id", "action_kind", "tool", "verdict",
                                          "cause", "violated_invariants", "reason", "execution_blocked")})
            if len(out) >= limit:
                break
        return out

    def stored_lines(self) -> List[str]:
        if self._store is not None:
            return list(self._store.lines())
        with self._lock:
            return list(self._lines)

    # ---- public API ----------------------------------------------------
    def record_decision(
        self,
        action: ProposedAction,
        evaluation: Evaluation,
        now: float,
        risk: Optional[str],
        execution_blocked: bool,
    ) -> str:
        """Write the decision record; return its decision_id. Raises AuditWriteError."""
        d: Decision = evaluation.decision
        ok = isinstance(action, ProposedAction)  # malformed actions are still audited
        body = {
            "record_type": "decision",
            "timestamp": now,
            "call_id": d.call_id,
            "session_id": d.session_id,
            "event_id": action.trigger_event_id if ok else None,
            "action_id": d.action_id,
            "action_kind": action.kind.value if ok else None,
            "tool": action.tool.value if ok and action.tool else None,
            "risk_category": risk,
            "proposed_params": redact_params(action.params) if ok else {},
            "disclosed_fields": sorted(f.value for f in action.disclosed_fields) if ok else [],
            "action_digest": d.action_digest,
            "verdict": d.verdict.value,
            "cause": d.cause.value if d.cause else None,
            "violated_invariants": list(d.violated_invariants),
            "severity": d.severity.name if d.severity else None,
            "reason": d.reason,
            "execution_blocked": execution_blocked,
            "token_id": evaluation.token.token_id if evaluation.token else None,
            "invariant_results": [self._result(r) for r in evaluation.results],
        }
        return self._append(body, decision_id=None)

    # ---- execution lifecycle: decision(ALLOW) -> intent -> [tool runs] -> outcome (-> reconciliation if in doubt) ----
    def record_intent(self, decision_id: str, action: ProposedAction, now: float) -> None:
        """Written BEFORE the tool is allowed to start. If this write fails the caller must NOT run the tool.
        An intent with no later outcome/reconciliation record is, by definition, an in-doubt execution."""
        self.flush_pending()
        self._append({"record_type": "intent", "timestamp": now, "call_id": action.call_id, "session_id": action.session_id,
                      "action_id": action.action_id, "tool": action.tool.value if action.tool else None}, decision_id=decision_id)

    def record_execution(self, decision_id: str, action: ProposedAction, result: ExecutionResult, now: float) -> bool:
        """Write the outcome. Returns True only if it is durably in the chain. On failure it retries once, then parks the
        record in a bounded retry queue (flushed before the next write, in order) and returns False: callers must then
        report the outcome as NOT recorded. If the process dies first, startup reconciliation closes the intent."""
        body = {
            "record_type": "execution", "timestamp": now, "call_id": action.call_id, "session_id": action.session_id,
            "action_id": action.action_id, "tool": action.tool.value if action.tool else None,
            "execution_status": result.status.value, "execution_detail": result.detail,
        }
        self.flush_pending()
        for _ in range(2):
            try:
                self._append(body, decision_id=decision_id)
                return True
            except AuditWriteError:
                with self._lock:
                    self.outcome_write_failures += 1
                continue
        with self._lock:
            self.deferred_total += 1
            if len(self._pending) < self._pending_max:
                self._pending.append((body, decision_id))
            else:
                self.dropped_outcomes += 1   # still recoverable after restart: the intent stays open
        return False

    def record_reconciliation(self, decision_id: str, action_id: str, session_id: str, call_id: str, status: str,
                              evidence: str, now: float) -> None:
        """Closes an in-doubt intent. `status` is one of: not_started, attempted_outcome_unknown. It never claims success."""
        self._append({"record_type": "reconciliation", "timestamp": now, "call_id": call_id, "session_id": session_id,
                      "action_id": action_id, "reconciliation_status": status, "evidence": evidence}, decision_id=decision_id)

    def flush_pending(self) -> int:
        n = 0
        with self._flush_lock:
            while True:
                with self._lock:
                    if not self._pending:
                        return n
                    body, did = self._pending[0]
                try:
                    self._append(body, decision_id=did)
                except AuditWriteError:
                    with self._lock:
                        self.outcome_write_failures += 1
                    return n
                with self._lock:
                    self._pending.popleft()
                n += 1

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    # ---- internals -------------------------------------------------------
    @staticmethod
    def _result(r: InvariantResult) -> Dict[str, Any]:
        return {
            "invariant_id": r.invariant_id,
            "status": r.status.value,
            "severity": r.severity.name if r.severity else None,
            "reason": r.reason,
            "evidence": dict(r.evidence),
        }

    def _append(self, body: Dict[str, Any], decision_id: Optional[str]) -> str:
        with self._lock:
            seq = self._seq
            did = decision_id if decision_id is not None else f"dec-{seq}"
            record = dict(body, audit_seq=seq, decision_id=did, prev_hash=self._prev)
            try:
                record["record_hash"] = hashlib.sha256(_canonical(record).encode("ascii")).hexdigest()
                line = _canonical(record)
            except (TypeError, ValueError) as exc:  # malformed record (e.g. NaN, non-JSON)
                raise AuditWriteError(f"malformed audit record ({type(exc).__name__})") from None
            try:
                self._sink(line)
            except Exception as exc:
                raise AuditWriteError(f"audit write failed ({type(exc).__name__})") from None
            # Advance chain state only after a successful write.
            self._seq += 1
            self._prev = record["record_hash"]
            if self._keep:
                self._by_decision.setdefault(did, []).append(record)
                self._lines.append(line)
                while len(self._by_decision) > self._index_limit:
                    self._by_decision.popitem(last=False)
                if len(self._lines) > 2 * self._index_limit:
                    del self._lines[: len(self._lines) - self._index_limit]
            return did


def verify_chain(lines: Iterable[str], expected_head: Optional[str] = None,
                 expected_count: Optional[int] = None) -> Tuple[bool, str]:
    """Check hash chain and sequence numbers of stored JSONL lines.

    The chain alone cannot notice records removed from the END of the log (nothing
    later refers to them). If the caller kept the head hash / record count from an
    earlier verification somewhere the log writer cannot reach, pass them here and
    a truncated tail is detected too.
    """
    prev = GENESIS_HASH
    n = 0
    for i, line in enumerate(lines):
        n = i + 1
        try:
            rec = json.loads(line)
        except ValueError:
            return False, f"line {i}: not valid JSON"
        claimed = rec.pop("record_hash", None)
        if rec.get("prev_hash") != prev:
            return False, f"line {i}: chain broken"
        if rec.get("audit_seq") != i:
            return False, f"line {i}: sequence gap or reorder"
        if hashlib.sha256(_canonical(rec).encode("ascii")).hexdigest() != claimed:
            return False, f"line {i}: record modified"
        prev = claimed
    if expected_count is not None and n != expected_count:
        return False, f"log has {n} records but {expected_count} were anchored (tail truncated or extended)"
    if expected_head is not None and prev != expected_head:
        return False, "head hash differs from the anchored head"
    return True, f"{n} records verified"


def chain_head(lines: Sequence[str]) -> Tuple[int, str]:
    """(record count, last record hash) of an already-verified log: the value to anchor externally."""
    if not lines:
        return 0, GENESIS_HASH
    return len(lines), json.loads(lines[-1])["record_hash"]


def read_lines(path: str) -> List[str]:
    with open(path, encoding="utf-8") as f:
        return [ln.rstrip("\n") for ln in f if ln.strip()]


def recover_jsonl(path: str) -> Tuple[int, str, int]:
    """Crash recovery for a plain JSONL audit file.

    A crash during a write can leave a torn (partial) LAST line. This truncates the file back to its
    last complete, hash-verified record and returns (records, head_hash, bytes_removed) so an
    AuditLog can resume. Corruption anywhere but the tail raises ValueError: that is tampering or
    disk damage, not a crash, and must be investigated by a person.
    """
    if not os.path.exists(path):
        return 0, GENESIS_HASH, 0
    with open(path, "rb") as f:
        data = f.read()
    good_end, lines, prev, seq = 0, [], GENESIS_HASH, 0
    pos = 0
    while pos < len(data):
        nl = data.find(b"\n", pos)
        if nl == -1:
            break  # no terminator: torn tail
        raw = data[pos:nl]
        try:
            rec = json.loads(raw.decode("utf-8"))
            claimed = rec.pop("record_hash")
            ok = (rec.get("prev_hash") == prev and rec.get("audit_seq") == seq
                  and hashlib.sha256(_canonical(rec).encode("ascii")).hexdigest() == claimed)
        except (ValueError, KeyError, UnicodeDecodeError):
            ok, claimed = False, None
        if not ok:
            if data.find(b"\n", nl + 1) != -1:
                raise ValueError(f"audit file corrupted before its tail (record {seq}); refusing to repair")
            break
        prev, seq, pos, good_end = claimed, seq + 1, nl + 1, nl + 1
    removed = len(data) - good_end
    if removed:
        with open(path, "r+b") as f:
            f.truncate(good_end)
    return seq, prev, removed


def find_in_doubt(lines: Iterable[str]) -> List[Dict[str, Any]]:
    """Intents that have neither an outcome nor a reconciliation record (memory / JSONL logs; SqliteStore has an SQL equivalent)."""
    open_: Dict[str, Dict[str, Any]] = {}
    for line in lines:
        r = json.loads(line)
        t = r.get("record_type")
        if t == "intent":
            open_[r["decision_id"]] = r
        elif t in ("execution", "reconciliation"):
            open_.pop(r["decision_id"], None)
    return list(open_.values())
