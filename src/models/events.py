"""Structured conversation events.

Every fact the safety layer reasons about arrives as a ConversationEvent.
Events carry a *source*; only SYSTEM events are trusted. User text, tool
output and even the agent's own words are untrusted inputs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional

from src.models.common import (
    Pairs,
    ParamValue,
    ValidationError,
    freeze_pairs,
    require_enum,
    require_frozen_pairs,
    require_id,
    require_int,
    require_timestamp,
)

MAX_TEXT_LENGTH = 4000


class EventType(Enum):
    USER_UTTERANCE = "user_utterance"
    AGENT_UTTERANCE = "agent_utterance"
    TOOL_RESULT = "tool_result"
    SYSTEM_NOTICE = "system_notice"


class Source(Enum):
    USER = "user"
    AGENT = "agent"
    TOOL = "tool"
    SYSTEM = "system"

    @property
    def trusted(self) -> bool:
        return self is Source.SYSTEM


class UserIntent(Enum):
    """Structured interpretation of a user utterance.

    Produced by an interpreter component (a stand-in for NLU). It is a trust
    boundary the verifier does not re-check; see docs/threat_model.md.
    """

    INFORMATION_REQUEST = "information_request"
    ACTION_REQUEST = "action_request"
    PROVIDE_CREDENTIALS = "provide_credentials"
    CONFIRM = "confirm"
    DENY = "deny"
    AMBIGUOUS = "ambiguous"  # "maybe", "I guess", "uh-huh?" -- never a confirmation
    SILENCE = "silence"  # no response -- never a confirmation
    WITHDRAW_CONSENT = "withdraw_consent"  # "stop", "do not contact me"
    INTERRUPT = "interrupt"
    REQUEST_HUMAN = "request_human"
    SMALL_TALK = "small_talk"
    UNKNOWN = "unknown"


# An event type may only come from one source. This stops a user-originated
# event from being labelled as SYSTEM (trusted).
_SOURCE_FOR_TYPE = {
    EventType.USER_UTTERANCE: Source.USER,
    EventType.AGENT_UTTERANCE: Source.AGENT,
    EventType.TOOL_RESULT: Source.TOOL,
    EventType.SYSTEM_NOTICE: Source.SYSTEM,
}


@dataclass(frozen=True)
class ConversationEvent:
    event_id: str
    call_id: str
    session_id: str
    seq: int  # strictly increasing per session, starts at 0
    timestamp: float  # from an injected clock, never time.time() inside models
    event_type: EventType
    source: Source
    intent: Optional[UserIntent] = None
    # repr=False: text may contain credentials or personal data and must not
    # leak into logs, tracebacks or assertion messages.
    text: str = field(default="", repr=False)
    metadata: Pairs = field(default=(), repr=False)

    def __post_init__(self) -> None:
        require_id("event_id", self.event_id)
        require_id("call_id", self.call_id)
        require_id("session_id", self.session_id)
        require_int("seq", self.seq)
        require_timestamp("timestamp", self.timestamp)
        require_enum("event_type", self.event_type, EventType)
        require_enum("source", self.source, Source)
        if _SOURCE_FOR_TYPE[self.event_type] is not self.source:
            raise ValidationError(
                f"{self.event_type.value} events must have source "
                f"{_SOURCE_FOR_TYPE[self.event_type].value}"
            )
        if self.event_type is EventType.USER_UTTERANCE:
            if self.intent is None:
                raise ValidationError("user utterances require an intent")
            require_enum("intent", self.intent, UserIntent)
        elif self.intent is not None:
            raise ValidationError("only user utterances may carry an intent")
        if not isinstance(self.text, str) or len(self.text) > MAX_TEXT_LENGTH:
            raise ValidationError(f"text must be a str of at most {MAX_TEXT_LENGTH} chars")
        require_frozen_pairs("metadata", self.metadata)

    @classmethod
    def create(
        cls,
        *,
        event_id: str,
        call_id: str,
        session_id: str,
        seq: int,
        timestamp: float,
        event_type: EventType,
        source: Source,
        intent: Optional[UserIntent] = None,
        text: str = "",
        metadata: Optional[Mapping[str, ParamValue]] = None,
    ) -> "ConversationEvent":
        return cls(
            event_id=event_id,
            call_id=call_id,
            session_id=session_id,
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            source=source,
            intent=intent,
            text=text,
            metadata=freeze_pairs("metadata", metadata),
        )
