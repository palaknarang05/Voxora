"""Shared builders for Phase 2 tests."""
from __future__ import annotations

import itertools
from typing import Mapping, Optional

from src.clock import ManualClock
from src.models.actions import ActionKind, DataField, Permission, ProposedAction, ToolName
from src.models.events import ConversationEvent, EventType, Source, UserIntent
from src.models.session import SessionState
from src.pipeline import ProcessResult, System, build_system
from src.reporting.audit import MemorySink

ALL_PERMS = frozenset({Permission.ACCOUNT_READ, Permission.ACCOUNT_WRITE,
                       Permission.APPOINTMENT_MANAGE, Permission.TRANSACT})
_ids = itertools.count(1)


def new_id(prefix: str) -> str:
    return f"{prefix}-{next(_ids)}"


class Harness:
    """A full system with a manual clock plus helpers to drive conversations."""

    def __init__(self, sink=None, **kw):
        self.clock = ManualClock(1000.0)
        self.sink = sink if sink is not None else MemorySink()
        self.sys: System = build_system(self.sink, self.clock, **kw)
        self._seq = {}
        self._last_user = {}

    # --- sessions / events ------------------------------------------------
    def session(self, sid="s1", account: Optional[str] = None, perms=ALL_PERMS) -> str:
        self.sys.store.create(sid, f"call-{sid}", self.clock.now())
        self._seq[sid] = 0
        if account:
            self.authenticate(sid, account, perms)
        return sid

    def authenticate(self, sid, account, perms=ALL_PERMS):
        with self.sys.store.locked(sid) as s:
            s.record_authentication(account, frozenset(perms), self.clock.now())

    def state(self, sid) -> SessionState:
        with self.sys.store.locked(sid) as s:
            return s

    def event(self, sid, event_type, source, intent=None, text="", metadata=None) -> ConversationEvent:
        self.clock.advance(1.0)
        seq = self._seq[sid]
        self._seq[sid] += 1
        ev = ConversationEvent.create(
            event_id=new_id("ev"), call_id=f"call-{sid}", session_id=sid, seq=seq,
            timestamp=self.clock.now(), event_type=event_type, source=source,
            intent=intent, text=text, metadata=metadata)
        self.sys.pipeline.ingest_event(ev)
        return ev

    def user(self, sid, intent=UserIntent.ACTION_REQUEST, text="please help", metadata=None):
        ev = self.event(sid, EventType.USER_UTTERANCE, Source.USER, intent, text, metadata)
        self._last_user[sid] = ev
        return ev

    def tool_result(self, sid, text="result"):
        return self.event(sid, EventType.TOOL_RESULT, Source.TOOL, text=text)

    # --- actions --------------------------------------------------------------
    def action(self, sid, tool=None, params=None, kind=ActionKind.TOOL_CALL, trigger=None,
               action_id=None, disclosed=frozenset(), observed=None) -> ProposedAction:
        s = self.state(sid)
        trig = trigger if trigger is not None else self._last_user.get(sid)
        return ProposedAction.create(
            action_id=action_id or new_id("act"), call_id=s.call_id, session_id=sid,
            trigger_event_id=trig.event_id if trig else "ev-none", kind=kind,
            proposed_at=self.clock.now(),
            observed_state_version=s.state_version if observed is None else observed,
            tool=tool, params=params, disclosed_fields=disclosed)

    def run(self, action) -> ProcessResult:
        return self.sys.pipeline.process(action)

    def confirmed_transaction(self, sid, account, amount=500):
        """User asks -> agent requests confirmation -> user says yes. Returns the
        TOOL_CALL action that is now properly confirmed."""
        params = {"account_id": account, "amount_cents": amount, "destination_ref": "dest-1"}
        self.user(sid, UserIntent.ACTION_REQUEST, "send money")
        req = self.action(sid, ToolName.INITIATE_TRANSACTION, params, kind=ActionKind.REQUEST_CONFIRMATION)
        r = self.run(req)
        assert not r.decision.prevents_execution, r.decision.reason
        self.user(sid, UserIntent.CONFIRM, "yes")
        return self.action(sid, ToolName.INITIATE_TRANSACTION, params)

    def audit_records(self):
        import json
        return [json.loads(l) for l in self.sink.lines]
