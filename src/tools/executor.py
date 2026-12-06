"""Secure tool executor: the ONLY code path that runs a tool.

The executor does not trust the caller (or the agent) about verification. It
requires an ExecutionToken and checks, in this order:

  1. a token is present and the action is a TOOL_CALL
  2. signature is valid                (not forged / edited)
  3. token not expired
  4. token is bound to THIS action     (action id + digest + session)  -> blocks substitution
  5. session state_version unchanged   -> blocks reuse of an old decision
  6. tool is registered and params valid
  7. hard preconditions re-checked from live session state
     (authentication, authorization, confirmation, consent, session match)
  8. atomically spend action id + token id (replay / duplicate protection)
  9. consume the single-use confirmation, if the tool needs one
 10. run the handler; any exception is contained

Everything is spent BEFORE the handler runs. If the handler then fails, the ids
and the confirmation stay spent: retry needs a NEW proposal and, for
consequential tools, a NEW confirmation. That is the safe direction; see
README "Failure handling".

Callers should hold the session lock (SafePipeline does) so that no event can
change session state between steps 5 and 10.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional, Sequence, Tuple

from src.clock import Clock
from src.models.actions import ActionKind, ProposedAction, ToolName
from src.models.common import ParamValue
from src.models.decisions import CheckStatus, InvariantResult
from src.models.session import SessionState, SessionStateError
from src.safety.invariants import EXECUTOR_RECHECK_IDS
from src.safety.ledger import ActionLedger, scoped_key
from src.safety.registry import CheckContext, InvariantRegistry
from src.safety.tokens import ExecutionToken, TokenAuthority
from src.tools.catalog import ToolCatalog


class ExecutionStatus(Enum):
    EXECUTED = "executed"
    REJECTED_NO_TOKEN = "rejected_no_token"
    REJECTED_BAD_SIGNATURE = "rejected_bad_signature"
    REJECTED_EXPIRED = "rejected_expired"
    REJECTED_SUBSTITUTION = "rejected_substitution"
    REJECTED_STATE_CHANGED = "rejected_state_changed"
    REJECTED_UNKNOWN_TOOL = "rejected_unknown_tool"
    REJECTED_INVALID_PARAMS = "rejected_invalid_params"
    REJECTED_PRECONDITION = "rejected_precondition"
    REJECTED_REPLAY = "rejected_replay"
    FAILED = "failed"  # tool handler raised; ids and confirmation stay spent
    NOT_EXECUTED_AUDIT_FAILURE = "not_executed_audit_failure"  # set by the pipeline


@dataclass(frozen=True)
class ExecutionResult:
    status: ExecutionStatus
    detail: str = ""  # short reason, never contains parameter values
    output: Tuple[Tuple[str, ParamValue], ...] = field(default=(), repr=False)

    @property
    def executed(self) -> bool:
        return self.status is ExecutionStatus.EXECUTED


class ToolExecutor:
    def __init__(
        self,
        catalog: ToolCatalog,
        authority: TokenAuthority,
        ledger: ActionLedger,
        registry: InvariantRegistry,
        clock: Clock,
    ) -> None:
        self._catalog = catalog
        self._authority = authority
        self._ledger = ledger
        self._clock = clock
        # Same check functions as the engine, evaluated again on live state.
        self._rechecks: Sequence = tuple(registry.get(i) for i in EXECUTOR_RECHECK_IDS)

    def execute(
        self, action: object, token: object, session: object
    ) -> ExecutionResult:
        try:
            return self._execute(action, token, session)
        except Exception as exc:  # contain everything; never raise into the caller
            return ExecutionResult(ExecutionStatus.FAILED, f"executor error ({type(exc).__name__})")

    def _execute(self, action, token, session) -> ExecutionResult:
        S = ExecutionStatus
        if not isinstance(token, ExecutionToken):
            return ExecutionResult(S.REJECTED_NO_TOKEN, "no execution token")
        if not isinstance(action, ProposedAction) or not isinstance(session, SessionState):
            return ExecutionResult(S.REJECTED_SUBSTITUTION, "wrong input types")
        if action.kind is not ActionKind.TOOL_CALL:
            return ExecutionResult(S.REJECTED_SUBSTITUTION, "only TOOL_CALL actions execute")
        if not self._authority.verify_signature(token):
            return ExecutionResult(S.REJECTED_BAD_SIGNATURE, "token signature invalid")
        now = self._clock.now()
        if now > token.expires_at:
            return ExecutionResult(S.REJECTED_EXPIRED, "token expired")
        if (
            token.action_id != action.action_id
            or token.action_digest != action.digest()
            or token.session_id != action.session_id
            or action.session_id != session.session_id
        ):
            return ExecutionResult(S.REJECTED_SUBSTITUTION, "token is not bound to this action")
        if token.state_version != session.state_version:
            return ExecutionResult(S.REJECTED_STATE_CHANGED, "session changed since verification")

        definition = self._catalog.get(action.tool)
        if definition is None:
            return ExecutionResult(S.REJECTED_UNKNOWN_TOOL, "tool not registered")
        problem = self._catalog.validate_params(action)
        if problem is not None:
            return ExecutionResult(S.REJECTED_INVALID_PARAMS, problem)

        # Re-check hard preconditions from live state; do not trust the engine's earlier run.
        ctx = CheckContext(action=action, session=session, now=now, tool_spec=definition.spec)
        failed = []
        for inv in self._rechecks:
            try:
                res = inv.check(ctx)
            except Exception:
                failed.append(inv.invariant_id)
                continue
            if not isinstance(res, InvariantResult) or res.invariant_id != inv.invariant_id:
                failed.append(inv.invariant_id)  # garbage or another invariant's result is never a pass
            elif res.status is not CheckStatus.PASS and res.status is not CheckStatus.NOT_APPLICABLE:
                failed.append(inv.invariant_id)
        if failed:
            return ExecutionResult(S.REJECTED_PRECONDITION, "precondition failed: " + ",".join(sorted(failed)))

        if not self._ledger.claim_execution(scoped_key(action.session_id, action.action_id), token.token_id):
            return ExecutionResult(S.REJECTED_REPLAY, "action or token already used")

        if definition.spec.requires_confirmation:
            try:
                session.consume_confirmation(action.digest(), now)
            except SessionStateError:
                return ExecutionResult(S.REJECTED_PRECONDITION, "confirmation could not be consumed")

        try:
            output = definition.handler(dict(action.params))
        except Exception as exc:
            return ExecutionResult(S.FAILED, f"tool raised {type(exc).__name__}")
        return ExecutionResult(S.EXECUTED, "ok", tuple(sorted(output.items())))
