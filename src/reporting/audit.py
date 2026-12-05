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
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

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
    def __init__(self, sink: Sink, keep_index: bool = False) -> None:
        self._sink = sink
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS_HASH
        # Optional in-memory copy so records can be retrieved by decision_id
        # (used by the API). Off by default: benchmarks should not hold 160k records.
        self._keep = keep_index
        self._by_decision: Dict[str, List[Dict[str, Any]]] = {}
        self._lines: List[str] = []

    def lookup(self, decision_id: str) -> List[Dict[str, Any]]:
        """Decision record plus its linked execution record(s). Needs keep_index=True."""
        with self._lock:
            return [dict(r) for r in self._by_decision.get(decision_id, [])]

    def stored_lines(self) -> List[str]:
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

    def record_execution(
        self, decision_id: str, action: ProposedAction, result: ExecutionResult, now: float
    ) -> None:
        body = {
            "record_type": "execution",
            "timestamp": now,
            "call_id": action.call_id,
            "session_id": action.session_id,
            "action_id": action.action_id,
            "tool": action.tool.value if action.tool else None,
            "execution_status": result.status.value,
            "execution_detail": result.detail,
        }
        self._append(body, decision_id=decision_id)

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
            return did


def verify_chain(lines: Sequence[str]) -> Tuple[bool, str]:
    """Check hash chain and sequence numbers of stored JSONL lines."""
    prev = GENESIS_HASH
    for i, line in enumerate(lines):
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
    return True, f"{len(lines)} records verified"


def read_lines(path: str) -> List[str]:
    with open(path, encoding="utf-8") as f:
        return [ln.rstrip("\n") for ln in f if ln.strip()]
