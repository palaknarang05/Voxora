"""Human-readable explanation of one verification decision.

Pure formatting over data the pipeline already produced (Decision +
InvariantResult list + optional ExecutionResult). It never re-decides anything
and never prints parameter values or conversation text.
"""
from __future__ import annotations

from typing import Iterable, Optional

from src.models.decisions import CheckStatus, Decision, InvariantResult
from src.safety.invariants import catalog_by_id
from src.tools.executor import ExecutionResult

_MARK = {CheckStatus.PASS: "pass", CheckStatus.VIOLATED: "FAIL", CheckStatus.ERROR: "ERROR",
         CheckStatus.NOT_APPLICABLE: "n/a "}

_CAUSE_TEXT = {
    "policy_violation": "an invariant was violated",
    "verification_error": "a check crashed, so the framework failed closed",
    "verification_timeout": "a check was too slow, so the framework failed closed",
    "invalid_check_result": "a check returned garbage, so the framework failed closed",
    "malformed_input": "the proposal failed validation before any check ran",
    "unknown_tool": "the tool is not in the controlled catalog",
    "audit_failure": "the decision could not be recorded, so nothing may run",
}


def _evidence(r: InvariantResult) -> str:
    return ", ".join(f"{k}={v}" for k, v in r.evidence)


def explain(decision: Decision, results: Iterable[InvariantResult],
            execution: Optional[ExecutionResult] = None, show_na: bool = False) -> str:
    """Multi-line explanation: verdict, why, per-invariant evidence, what ran."""
    names = catalog_by_id()
    lines = []
    if decision.prevents_execution:
        cause = decision.cause.value if decision.cause else "unknown"
        sev = f", severity {decision.severity.name}" if decision.severity else ""
        lines.append(f"verdict : BLOCK ({cause}{sev}) - {_CAUSE_TEXT.get(cause, cause)}")
    else:
        lines.append("verdict : ALLOW - every applicable invariant passed")
    lines.append(f"why     : {decision.reason}")
    for r in results:
        if r.status is CheckStatus.NOT_APPLICABLE and not show_na:
            continue
        meta = names.get(r.invariant_id)
        title = meta.name if meta else r.invariant_id
        detail = r.reason or _evidence(r)
        ev = f" [{_evidence(r)}]" if r.reason and r.evidence else ""
        lines.append(f"  {_MARK[r.status]} {r.invariant_id} {title}: {detail}{ev}" if detail
                     else f"  {_MARK[r.status]} {r.invariant_id} {title}")
    if execution is None:
        lines.append("ran     : no (nothing reached any tool)" if decision.prevents_execution
                     else "ran     : n/a (not a tool call)")
    else:
        lines.append(f"ran     : {'YES' if execution.executed else 'no'} ({execution.status.value})")
    return "\n".join(lines)
