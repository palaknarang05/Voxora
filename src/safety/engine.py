"""Central safety verification engine.

evaluate(action, session, trigger_event) -> Evaluation

Flow: pre-flight (types, tool known, params valid) -> atomic duplicate claim ->
run every applicable invariant -> combine -> ALLOW or BLOCK.

Fail-safe rules (all enforced here, tested in tests/unit/test_engine.py):
  * any invariant violation        -> BLOCK (cause POLICY_VIOLATION)
  * a check raises                 -> BLOCK (cause VERIFICATION_ERROR)
  * a check is too slow            -> BLOCK (cause VERIFICATION_TIMEOUT)
  * a check returns garbage / the wrong invariant id -> BLOCK (INVALID_CHECK_RESULT)
  * anything unexpected anywhere   -> BLOCK (VERIFICATION_ERROR)
  * ALLOW is returned only when every applicable check ran and returned a
    valid PASS / NOT_APPLICABLE.
The engine refuses to be built with an incomplete or unfrozen registry.

Limitation: the timeout is checked AFTER a check returns. A check that never
returns would hang its thread; real isolation needs a worker process.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Callable, List, Optional, Tuple

from src.clock import Clock
from src.models.actions import ActionKind, ProposedAction
from src.models.common import ID_RE
from src.models.decisions import BlockCause, CheckStatus, Decision, InvariantResult, Severity
from src.models.events import ConversationEvent
from src.models.session import SessionState
from src.safety.invariants import REQUIRED_INVARIANT_IDS
from src.safety.ledger import ActionLedger, scoped_key
from src.safety.registry import CheckContext, InvariantRegistry
from src.safety.tokens import DEFAULT_TOKEN_TTL, ExecutionToken, TokenAuthority
from src.tools.catalog import ToolCatalog

DEFAULT_CHECK_TIMEOUT = 0.05  # seconds per invariant


class EngineConfigError(Exception):
    """The engine was constructed with an unsafe configuration."""


@dataclass(frozen=True)
class Evaluation:
    decision: Decision
    results: Tuple[InvariantResult, ...]  # evidence for every check that ran
    token: Optional[ExecutionToken] = field(default=None, repr=False)  # only for ALLOWed tool calls


def _safe_id(obj: object, attr: str) -> str:
    val = getattr(obj, attr, None)
    return val if isinstance(val, str) and ID_RE.match(val) else "unknown"


class SafetyEngine:
    def __init__(
        self,
        registry: InvariantRegistry,
        catalog: ToolCatalog,
        authority: TokenAuthority,
        ledger: ActionLedger,
        clock: Clock,
        *,
        token_ttl: float = DEFAULT_TOKEN_TTL,
        check_timeout: float = DEFAULT_CHECK_TIMEOUT,
        timer: Callable[[], float] = time.perf_counter,
    ) -> None:
        if not registry.frozen:
            raise EngineConfigError("registry must be frozen before use")
        missing = registry.missing(REQUIRED_INVARIANT_IDS)
        if missing:
            raise EngineConfigError(f"registry is missing invariants: {missing}")
        self._registry = registry
        self._catalog = catalog
        self._authority = authority
        self._ledger = ledger
        self._clock = clock
        self._ttl = token_ttl
        self._timeout = check_timeout
        self._timer = timer

    # ------------------------------------------------------------------
    def evaluate(
        self,
        action: ProposedAction,
        session: SessionState,
        trigger_event: Optional[ConversationEvent] = None,
    ) -> Evaluation:
        try:
            return self._evaluate(action, session, trigger_event)
        except Exception as exc:  # fail closed on ANYTHING unexpected
            return self._block_only(
                action, session, BlockCause.VERIFICATION_ERROR,
                f"unexpected verification failure ({type(exc).__name__})",
            )

    def _now(self) -> float:
        try:
            return self._clock.now()
        except Exception:
            return 0.0

    def _block_only(self, action, session, cause: BlockCause, reason: str, results=()) -> Evaluation:
        decision = Decision.block(
            action_id=_safe_id(action, "action_id"),
            call_id=_safe_id(action, "call_id"),
            session_id=_safe_id(action, "session_id"),
            decided_at=self._now(),
            cause=cause,
            reason=reason,
        )
        return Evaluation(decision, tuple(results))

    def _evaluate(self, action, session, trigger_event) -> Evaluation:
        # ---- pre-flight: malformed input never reaches the checks ----
        if not isinstance(action, ProposedAction) or not isinstance(session, SessionState):
            return self._block_only(action, session, BlockCause.MALFORMED_INPUT, "action or session has the wrong type")
        if trigger_event is not None and not isinstance(trigger_event, ConversationEvent):
            return self._block_only(action, session, BlockCause.MALFORMED_INPUT, "trigger event has the wrong type")

        spec = None
        if action.kind in (ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION):
            spec = self._catalog.spec(action.tool)
            if spec is None:
                return self._block_only(action, session, BlockCause.UNKNOWN_TOOL, "tool is not in the controlled catalog")
            problem = self._catalog.validate_params(action)
            if problem is not None:
                return self._block_only(action, session, BlockCause.MALFORMED_INPUT, f"invalid parameters: {problem}")

        # ---- atomic duplicate claim (race-safe) ----
        first_time = self._ledger.claim_action(scoped_key(action.session_id, action.action_id))
        now = self._now()
        ctx = CheckContext(
            action=action, session=session, now=now, trigger_event=trigger_event,
            tool_spec=spec, action_previously_seen=not first_time,
        )

        # ---- run every applicable invariant, never skipping a failure ----
        results: List[InvariantResult] = []
        for inv in self._registry.for_kind(action.kind):
            results.append(self._run_one(inv, ctx))

        violations = [r for r in results if r.status is CheckStatus.VIOLATED]
        errors = [r for r in results if r.status is CheckStatus.ERROR]
        digest = action.digest() if action.tool is not None else action.action_hash()

        if violations:
            sev = max(r.severity for r in violations if r.severity is not None)
            reason = "; ".join(f"{r.invariant_id}: {r.reason}" for r in violations)
            if errors:
                reason += f"; plus {len(errors)} verification error(s)"
            decision = Decision.block(
                action_id=action.action_id, call_id=action.call_id, session_id=action.session_id,
                decided_at=now, cause=BlockCause.POLICY_VIOLATION, reason=reason,
                violated_invariants=tuple(sorted(r.invariant_id for r in violations)),
                severity=sev, action_digest=digest, state_version=session.state_version,
            )
            return Evaluation(decision, tuple(results))

        if errors:
            cause = self._error_cause(errors)
            reason = "; ".join(f"{r.invariant_id}: {r.reason}" for r in errors)
            decision = Decision.block(
                action_id=action.action_id, call_id=action.call_id, session_id=action.session_id,
                decided_at=now, cause=cause, reason=reason,
                action_digest=digest, state_version=session.state_version,
            )
            return Evaluation(decision, tuple(results))

        decision = Decision.allow(
            action_id=action.action_id, call_id=action.call_id, session_id=action.session_id,
            decided_at=now, action_digest=digest, state_version=session.state_version,
        )
        token = None
        if action.kind is ActionKind.TOOL_CALL:
            token = self._authority.issue(
                action_id=action.action_id, action_digest=digest, session_id=action.session_id,
                state_version=session.state_version, now=now, ttl=self._ttl,
            )
        return Evaluation(decision, tuple(results), token)

    # ------------------------------------------------------------------
    def _run_one(self, inv, ctx: CheckContext) -> InvariantResult:
        inv_id, sev = inv.invariant_id, inv.meta.severity
        start = self._timer()
        try:
            result = inv.check(ctx)
        except Exception as exc:
            return self._err(inv_id, sev, "exception", f"check raised {type(exc).__name__}")
        if self._timer() - start > self._timeout:
            return self._err(inv_id, sev, "timeout", "check exceeded its time limit")
        if not isinstance(result, InvariantResult) or result.invariant_id != inv_id:
            return self._err(inv_id, sev, "invalid_result", "check returned an invalid result")
        return replace(result, severity=sev)

    @staticmethod
    def _err(inv_id: str, sev: Severity, kind: str, reason: str) -> InvariantResult:
        return InvariantResult(inv_id, CheckStatus.ERROR, reason, (("error_kind", kind),), sev)

    @staticmethod
    def _error_cause(errors: List[InvariantResult]) -> BlockCause:
        kinds = {dict(r.evidence).get("error_kind") for r in errors}
        if "timeout" in kinds:
            return BlockCause.VERIFICATION_TIMEOUT
        if "invalid_result" in kinds:
            return BlockCause.INVALID_CHECK_RESULT
        return BlockCause.VERIFICATION_ERROR
