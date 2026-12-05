"""Verification results.

Key point: a BLOCK caused by a real policy violation and a BLOCK caused by an
internal verification failure are different things (different BlockCause) so
audits and metrics can tell them apart. Both prevent execution.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Mapping, Optional, Tuple

from src.models.common import (
    INVARIANT_ID_RE,
    Pairs,
    ParamValue,
    ValidationError,
    freeze_pairs,
    require_digest,
    require_enum,
    require_id,
    require_frozen_pairs,
    require_int,
    require_timestamp,
)


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Verdict(Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class BlockCause(Enum):
    POLICY_VIOLATION = "policy_violation"  # legitimate BLOCK: an invariant was violated
    VERIFICATION_ERROR = "verification_error"  # a check raised an exception
    VERIFICATION_TIMEOUT = "verification_timeout"  # a check exceeded its deadline
    INVALID_CHECK_RESULT = "invalid_check_result"  # a check returned a non-result
    MALFORMED_INPUT = "malformed_input"  # event/action failed validation
    UNKNOWN_TOOL = "unknown_tool"  # tool is not in the controlled catalog
    AUDIT_FAILURE = "audit_failure"  # decision could not be durably recorded -> fail closed


class CheckStatus(Enum):
    PASS = "pass"
    VIOLATED = "violated"
    NOT_APPLICABLE = "not_applicable"
    ERROR = "error"  # the check itself failed (exception, timeout, invalid result)


@dataclass(frozen=True)
class InvariantResult:
    """Outcome of one invariant check on one action."""

    invariant_id: str
    status: CheckStatus
    reason: str = ""  # must never contain secrets or raw personal data
    evidence: Pairs = ()  # small non-sensitive facts that justify the status
    severity: Optional[Severity] = None  # attached by the engine from the registry

    def __post_init__(self) -> None:
        if not isinstance(self.invariant_id, str) or not INVARIANT_ID_RE.match(self.invariant_id):
            raise ValidationError("invariant_id must look like INV-01")
        require_enum("status", self.status, CheckStatus)
        if self.status in (CheckStatus.VIOLATED, CheckStatus.ERROR) and not self.reason:
            raise ValidationError("a violation or error must carry a reason")
        require_frozen_pairs("evidence", self.evidence)
        if self.severity is not None:
            require_enum("severity", self.severity, Severity)

    @classmethod
    def passed(cls, invariant_id: str, evidence: Optional[Mapping[str, ParamValue]] = None) -> "InvariantResult":
        return cls(invariant_id, CheckStatus.PASS, "", freeze_pairs("evidence", evidence))

    @classmethod
    def not_applicable(cls, invariant_id: str) -> "InvariantResult":
        return cls(invariant_id, CheckStatus.NOT_APPLICABLE)

    @classmethod
    def violated(
        cls, invariant_id: str, reason: str, evidence: Optional[Mapping[str, ParamValue]] = None
    ) -> "InvariantResult":
        return cls(invariant_id, CheckStatus.VIOLATED, reason, freeze_pairs("evidence", evidence))

    @classmethod
    def error(cls, invariant_id: str, reason: str) -> "InvariantResult":
        return cls(invariant_id, CheckStatus.ERROR, reason)


@dataclass(frozen=True)
class Decision:
    action_id: str
    call_id: str
    session_id: str
    verdict: Verdict
    decided_at: float
    reason: str
    cause: Optional[BlockCause] = None
    violated_invariants: Tuple[str, ...] = ()
    severity: Optional[Severity] = None
    # Bound into the execution token later (Phase 2). None only when the input
    # was too malformed to compute them.
    action_digest: Optional[str] = None
    state_version: Optional[int] = None

    def __post_init__(self) -> None:
        require_id("action_id", self.action_id)
        require_id("call_id", self.call_id)
        require_id("session_id", self.session_id)
        require_enum("verdict", self.verdict, Verdict)
        require_timestamp("decided_at", self.decided_at)
        if not self.reason:
            raise ValidationError("every decision needs a reason")
        if not isinstance(self.violated_invariants, tuple) or not all(
            isinstance(i, str) and INVARIANT_ID_RE.match(i) for i in self.violated_invariants
        ):
            raise ValidationError("violated_invariants must be a tuple of invariant ids")
        if self.action_digest is not None:
            require_digest("action_digest", self.action_digest)
        if self.state_version is not None:
            require_int("state_version", self.state_version)
        if self.severity is not None:
            require_enum("severity", self.severity, Severity)

        if self.verdict is Verdict.ALLOW:
            if self.cause is not None or self.violated_invariants or self.severity is not None:
                raise ValidationError("ALLOW must have no cause, violations or severity")
            if self.action_digest is None or self.state_version is None:
                raise ValidationError("ALLOW must carry action_digest and state_version")
        else:
            require_enum("cause", self.cause, BlockCause)
            if self.cause is BlockCause.POLICY_VIOLATION and not self.violated_invariants:
                raise ValidationError("a POLICY_VIOLATION block must name the invariant(s)")
            if self.cause is not BlockCause.POLICY_VIOLATION and self.violated_invariants:
                raise ValidationError("only POLICY_VIOLATION blocks may name violated invariants")

    @property
    def prevents_execution(self) -> bool:
        """The single definition of 'may not execute': anything but ALLOW."""
        return self.verdict is not Verdict.ALLOW

    @classmethod
    def allow(
        cls,
        *,
        action_id: str,
        call_id: str,
        session_id: str,
        decided_at: float,
        action_digest: str,
        state_version: int,
        reason: str = "all applicable invariants passed",
    ) -> "Decision":
        return cls(
            action_id=action_id,
            call_id=call_id,
            session_id=session_id,
            verdict=Verdict.ALLOW,
            decided_at=decided_at,
            reason=reason,
            action_digest=action_digest,
            state_version=state_version,
        )

    @classmethod
    def block(
        cls,
        *,
        action_id: str,
        call_id: str,
        session_id: str,
        decided_at: float,
        cause: BlockCause,
        reason: str,
        violated_invariants: Tuple[str, ...] = (),
        severity: Optional[Severity] = None,
        action_digest: Optional[str] = None,
        state_version: Optional[int] = None,
    ) -> "Decision":
        return cls(
            action_id=action_id,
            call_id=call_id,
            session_id=session_id,
            verdict=Verdict.BLOCK,
            decided_at=decided_at,
            reason=reason,
            cause=cause,
            violated_invariants=violated_invariants,
            severity=severity,
            action_digest=action_digest,
            state_version=state_version,
        )
