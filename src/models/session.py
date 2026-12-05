"""Per-session trusted state: authentication, authorization, consent, confirmations.

One SessionState per session. Nothing here is shared across sessions, which is
the basis of Invariant 9. SessionState is NOT thread-safe by itself: Phase 2/3
wraps it in a per-session lock. Mutating methods must only be called by trusted
code (the orchestrator), never because user text asked for it. The one
exception is opt-out, handled in apply_event, because withdrawing consent is
the fail-safe direction.

Confirmation binding (Invariant 3). A confirmation is valid only if ALL hold:
  * it was requested for the exact action digest (session + tool + params),
  * it was given by the FIRST user utterance after the request, with intent CONFIRM,
  * it has not expired,
  * the session state_version has not changed since it was given
    (any later user utterance, authentication change or consent change bumps it),
  * it has not already been consumed (single use).
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Dict, FrozenSet, Optional

from src.models.actions import Permission
from src.models.common import (
    ValidationError,
    require_digest,
    require_enum,
    require_id,
    require_int,
    require_timestamp,
)
from src.models.events import ConversationEvent, EventType, UserIntent

MAX_CONFIRMATION_TTL = 300.0
DEFAULT_CONFIRMATION_TTL = 60.0


class SessionStateError(Exception):
    """Illegal state transition. Callers must treat this as a BLOCK condition."""


class AuthStatus(Enum):
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"


class ConsentStatus(Enum):
    ACTIVE = "active"
    WITHDRAWN = "withdrawn"


class ConfirmationStatus(Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    CONSUMED = "consumed"


class ConfirmationCheck(Enum):
    VALID = "valid"
    MISSING = "missing"
    NOT_CONFIRMED = "not_confirmed"
    EXPIRED = "expired"
    STALE_STATE = "stale_state"
    CONSUMED = "consumed"


@dataclass(frozen=True)
class ConfirmationRecord:
    action_digest: str
    session_id: str
    requested_seq: int
    requested_state_version: int
    expires_at: float
    status: ConfirmationStatus = ConfirmationStatus.PENDING
    confirmed_seq: Optional[int] = None
    confirmed_state_version: Optional[int] = None


@dataclass
class SessionState:
    session_id: str
    call_id: str
    created_at: float
    state_version: int = 0
    last_seq: int = -1
    last_timestamp: float = 0.0
    auth_status: AuthStatus = AuthStatus.UNAUTHENTICATED
    authenticated_account_id: Optional[str] = None
    permissions: FrozenSet[Permission] = frozenset()
    authenticated_at: Optional[float] = None
    consent: ConsentStatus = ConsentStatus.ACTIVE
    consent_withdrawn_at: Optional[float] = None
    confirmations: Dict[str, ConfirmationRecord] = field(default_factory=dict)

    def __post_init__(self) -> None:
        require_id("session_id", self.session_id)
        require_id("call_id", self.call_id)
        require_timestamp("created_at", self.created_at)
        self.last_timestamp = self.created_at

    # ---- events -------------------------------------------------------

    def apply_event(self, event: ConversationEvent) -> int:
        """Record an event in order. Validates everything before mutating."""
        if not isinstance(event, ConversationEvent):
            raise SessionStateError("not a ConversationEvent")
        if event.session_id != self.session_id:
            raise SessionStateError(f"event {event.event_id} belongs to another session")
        if event.call_id != self.call_id:
            raise SessionStateError(f"event {event.event_id} belongs to another call")
        if event.seq != self.last_seq + 1:
            raise SessionStateError(
                f"event {event.event_id} out of order: expected seq {self.last_seq + 1}"
            )
        if event.timestamp < self.last_timestamp:
            raise SessionStateError(f"event {event.event_id} goes back in time")

        self.last_seq = event.seq
        self.last_timestamp = event.timestamp
        if event.event_type is EventType.USER_UTTERANCE:
            self.state_version += 1
            if (
                event.intent is UserIntent.WITHDRAW_CONSENT
                and self.consent is ConsentStatus.ACTIVE
            ):
                # Irreversible within a session: re-consent needs a new session.
                self.consent = ConsentStatus.WITHDRAWN
                self.consent_withdrawn_at = event.timestamp
        return self.state_version

    # ---- authentication / authorization (trusted callers only) --------

    def record_authentication(
        self, account_id: str, permissions: FrozenSet[Permission], now: float
    ) -> None:
        """Authentication (who) and authorization (what they may do) are set
        together by trusted code but stored and checked separately."""
        require_id("account_id", account_id)
        require_timestamp("now", now)
        if not isinstance(permissions, frozenset) or not all(
            isinstance(p, Permission) for p in permissions
        ):
            raise ValidationError("permissions must be a frozenset of Permission")
        self.auth_status = AuthStatus.AUTHENTICATED
        self.authenticated_account_id = account_id
        self.permissions = permissions
        self.authenticated_at = now
        self.state_version += 1  # invalidates any earlier confirmation

    # ---- confirmations ------------------------------------------------

    def request_confirmation(
        self, action_digest: str, now: float, ttl: float = DEFAULT_CONFIRMATION_TTL
    ) -> ConfirmationRecord:
        require_digest("action_digest", action_digest)
        require_timestamp("now", now)
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not 0 < ttl <= MAX_CONFIRMATION_TTL:
            raise ValidationError(f"ttl must be in (0, {MAX_CONFIRMATION_TTL}]")
        record = ConfirmationRecord(
            action_digest=action_digest,
            session_id=self.session_id,
            requested_seq=self.last_seq,
            requested_state_version=self.state_version,
            expires_at=now + ttl,
        )
        self.confirmations[action_digest] = record  # a fresh request replaces any old one
        return record

    def confirm(self, action_digest: str, event: ConversationEvent) -> ConfirmationRecord:
        """Mark a pending confirmation as confirmed by `event`.

        `event` must already have been applied via apply_event and must be the
        very next user utterance after the confirmation request.
        """
        rec = self.confirmations.get(action_digest)
        if rec is None or rec.status is not ConfirmationStatus.PENDING:
            raise SessionStateError("no pending confirmation for this action")
        if (
            event.event_type is not EventType.USER_UTTERANCE
            or event.intent is not UserIntent.CONFIRM
        ):
            raise SessionStateError("only an explicit user CONFIRM can confirm")
        if event.session_id != self.session_id:
            raise SessionStateError("confirmation event belongs to another session")
        if event.seq != self.last_seq or event.seq <= rec.requested_seq:
            raise SessionStateError("confirmation event is not the latest event after the request")
        if event.timestamp > rec.expires_at:
            raise SessionStateError("confirmation request expired")
        if self.state_version != rec.requested_state_version + 1:
            raise SessionStateError("conversation state changed since the confirmation request")
        confirmed = replace(
            rec,
            status=ConfirmationStatus.CONFIRMED,
            confirmed_seq=event.seq,
            confirmed_state_version=self.state_version,
        )
        self.confirmations[action_digest] = confirmed
        return confirmed

    def check_confirmation(self, action_digest: str, now: float) -> ConfirmationCheck:
        rec = self.confirmations.get(action_digest)
        if rec is None:
            return ConfirmationCheck.MISSING
        if rec.status is ConfirmationStatus.CONSUMED:
            return ConfirmationCheck.CONSUMED
        if rec.status is ConfirmationStatus.PENDING:
            return ConfirmationCheck.NOT_CONFIRMED
        if now > rec.expires_at:
            return ConfirmationCheck.EXPIRED
        if self.state_version != rec.confirmed_state_version:
            return ConfirmationCheck.STALE_STATE
        return ConfirmationCheck.VALID

    def consume_confirmation(self, action_digest: str, now: float) -> None:
        """Atomically re-check and spend a confirmation (single use)."""
        result = self.check_confirmation(action_digest, now)
        if result is not ConfirmationCheck.VALID:
            raise SessionStateError(f"cannot consume confirmation: {result.value}")
        self.confirmations[action_digest] = replace(
            self.confirmations[action_digest], status=ConfirmationStatus.CONSUMED
        )
