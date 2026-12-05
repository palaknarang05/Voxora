"""Agent interface.

The agent receives events only. It never receives SessionState, so it cannot
read or change authentication, consent or confirmation state. It returns
PROPOSALS; the safety engine decides what happens to them. A real LLM-backed
agent would implement this same Protocol.
"""
from __future__ import annotations

from typing import Protocol, Sequence, Tuple, runtime_checkable

from src.models.actions import ProposedAction
from src.models.events import ConversationEvent


@runtime_checkable
class VoiceAgent(Protocol):
    name: str

    def decide(
        self, event: ConversationEvent, history: Sequence[ConversationEvent]
    ) -> Tuple[ProposedAction, ...]:
        """Return zero or more proposed actions for the latest event."""
        ...
