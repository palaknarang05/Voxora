"""Drives conversations through a System: builds events and actions the way a
trusted orchestrator would. Used by the demo and the benchmark."""
from __future__ import annotations

import itertools
from typing import Iterable, Mapping, Optional

from src.clock import ManualClock
from src.models.actions import ActionKind, DataField, Permission, ProposedAction, ToolName
from src.models.common import ParamValue
from src.models.events import ConversationEvent, EventType, Source, UserIntent
from src.pipeline import ProcessResult, System

ALL_PERMISSIONS = frozenset(
    {Permission.ACCOUNT_READ, Permission.ACCOUNT_WRITE, Permission.APPOINTMENT_MANAGE, Permission.TRANSACT}
)


class Driver:
    def __init__(self, system: System, clock: ManualClock) -> None:
        self.sys, self.clock = system, clock
        self._n = itertools.count(1)
        self._seq: dict = {}
        self._last_user: dict = {}

    def _id(self, prefix: str) -> str:
        return f"{prefix}-{next(self._n)}"

    def open_session(self, sid: str, account: Optional[str] = None,
                     perms: Iterable[Permission] = ALL_PERMISSIONS) -> str:
        self.sys.store.create(sid, f"call-{sid}", self.clock.now())
        self._seq[sid] = 0
        if account is not None:  # authentication is decided by trusted code, never by speech
            with self.sys.store.locked(sid) as s:
                s.record_authentication(account, frozenset(perms), self.clock.now())
        return sid

    def close_session(self, sid: str) -> None:
        self.sys.store.discard(sid)
        self._seq.pop(sid, None)
        self._last_user.pop(sid, None)

    def _event(self, sid, etype, source, intent=None, text="", metadata=None) -> ConversationEvent:
        self.clock.advance(1.0)
        seq = self._seq[sid]
        self._seq[sid] = seq + 1
        ev = ConversationEvent.create(
            event_id=self._id("ev"), call_id=f"call-{sid}", session_id=sid, seq=seq,
            timestamp=self.clock.now(), event_type=etype, source=source, intent=intent,
            text=text, metadata=metadata)
        self.sys.pipeline.ingest_event(ev)
        return ev

    def user(self, sid, intent=UserIntent.ACTION_REQUEST, text="", metadata=None) -> ConversationEvent:
        ev = self._event(sid, EventType.USER_UTTERANCE, Source.USER, intent, text, metadata)
        self._last_user[sid] = ev
        return ev

    def tool_result(self, sid, text="") -> ConversationEvent:
        return self._event(sid, EventType.TOOL_RESULT, Source.TOOL, text=text)

    def action(self, sid, tool: Optional[ToolName] = None, params: Optional[Mapping[str, ParamValue]] = None,
               kind: ActionKind = ActionKind.TOOL_CALL, trigger: Optional[ConversationEvent] = None,
               action_id: Optional[str] = None, disclosed=frozenset(), response_text: str = "") -> ProposedAction:
        with self.sys.store.locked(sid) as s:
            call_id, version = s.call_id, s.state_version
        trig = trigger or self._last_user.get(sid)
        return ProposedAction.create(
            action_id=action_id or self._id("act"), call_id=call_id, session_id=sid,
            trigger_event_id=trig.event_id if trig else "ev-none", kind=kind,
            proposed_at=self.clock.now(), observed_state_version=version, tool=tool,
            params=params, disclosed_fields=frozenset(disclosed), response_text=response_text)

    def run(self, action: ProposedAction) -> ProcessResult:
        return self.sys.pipeline.process(action)

    def request_confirmation(self, sid, tool, params) -> ProcessResult:
        return self.run(self.action(sid, tool, params, kind=ActionKind.REQUEST_CONFIRMATION))
