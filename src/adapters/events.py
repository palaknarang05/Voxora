"""Provider-independent voice-agent event adapter.

A voice platform (any vendor, or your own orchestrator) already has speech recognition,
speech synthesis and telephony. This adapter is the narrow, structured doorway through which
such a platform submits what happened (transcripts, tool output) and what its agent wants
to do (proposed actions) to the SAME safety pipeline the simulator uses.

What this is NOT: no audio, no speech recognition or synthesis, no telephony and no vendor
SDK. Tools remain the in-memory mocks; to protect a real backend, a deployment would
replace the handlers in tools/mock_tools.py (see README, "Integrating a real voice agent").

Event schema "voxora.event/1" (JSON object; aliases in parentheses are accepted):
  call.started       {call_id}
  transcript.final   {call_id, event_id (id), speaker (role): caller|agent|tool, text (transcript|content), intent?}
  action.proposed    {call_id, action_id (id), kind, tool (name|function)?, params (arguments)?,
                      disclosed_fields?, response_text (text)?, trigger_event_id?, observed_state_version?}
  call.ended         {call_id}

Trust rules (the point of the adapter):
  * Authentication is NEVER accepted from the event payload. It is set only by trusted server
    code through authenticate_call() (or the admin-key API endpoint).
  * Speaker "system"/"auth" is refused: only caller, agent and tool text exist, all untrusted.
  * A provider-supplied intent "confirm" counts only if the adapter's own conservative
    classifier agrees (or trust_provider_intent=True). Intents that make the call SAFER
    (withdraw consent, request human, deny) are honoured.
  * Sequence, event ids and call ids are validated; duplicate events are rejected, not re-applied.
  * Provider timestamps are ignored: the server clock stamps every event.
  * If the provider omits observed_state_version the adapter stamps the CURRENT version, which
    disables the stale-proposal check for that action; echo the state_version from the previous
    ack to keep it.
"""
from __future__ import annotations

import json
import re
import threading
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, Mapping, Optional, Set

from src.models.actions import ActionKind, DataField, Permission, ProposedAction, ToolName
from src.models.common import ID_RE, ValidationError
from src.models.decisions import BlockCause, Decision
from src.models.events import ConversationEvent, EventType, Source, UserIntent
from src.models.session import SessionStateError
from src.pipeline import System
from src.reporting.audit import AuditWriteError
from src.reporting.explain import explain
from src.safety.engine import Evaluation
from src.safety import textscan
from src.sessions import SessionExists, SessionLimit, SessionNotFound

SCHEMA_VERSION = "voxora.event/1"
MAX_EVENT_IDS_PER_CALL = 2048

_SPEAKER = {"caller": Source.USER, "user": Source.USER, "customer": Source.USER, "human": Source.USER,
            "agent": Source.AGENT, "assistant": Source.AGENT, "bot": Source.AGENT, "ai": Source.AGENT,
            "tool": Source.TOOL, "function": Source.TOOL, "tool_result": Source.TOOL}


class AdapterError(Exception):
    def __init__(self, code: str, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


# ------------------------------------------------------------------ intent
_WITHDRAW = re.compile(r"\b(stop (calling|contacting|texting|messaging)|do not (call|contact)|don'?t (call|contact)|unsubscribe|opt[ -]?out|remove (me|my number)|leave me alone|withdraw (my )?consent|stop)\b", re.I)
_CONFIRM = re.compile(r"^(yes|yeah|yep|yup|sure|correct|that'?s (right|correct)|that is (right|correct)|confirm(ed)?|go ahead|do it|please do|ok(ay)?(,? (go ahead|do it))?)"
                      r"(,?\s*(please|go ahead|do it|confirm(ed)?|that'?s right|thank you|thanks))*[.! ]*$", re.I)
_HEDGE = re.compile(r"\b(maybe|not sure|i guess|i think|probably|perhaps|but|wait|hold on|what|how much|which|no|not|don'?t|never|cancel|actually)\b", re.I)
_DENY = re.compile(r"^(no|nope|nah|negative|never ?mind|cancel( that)?|don'?t|do not|stop that|that'?s wrong|that is wrong)\b", re.I)
_ACTION = re.compile(r"\b(send|transfer|pay|book|schedule|cancel|update|change|move|reschedule|set up|make a)\b", re.I)
_INFO = re.compile(r"(\?|^(what|when|where|how|which|who|can you tell|do you)\b)", re.I)
_CREDS = re.compile(r"\b(pin|otp|password|passcode|one[- ]time code|my (card|account) number)\b", re.I)


def classify_intent(text: str) -> UserIntent:
    """Conservative rule-based stand-in for NLU. It errs towards NOT confirming: anything hedged,
    longer than a short affirmative, or containing a negation is never CONFIRM."""
    t = " ".join((text or "").split())
    if not t:
        return UserIntent.SILENCE
    if _WITHDRAW.search(t):
        return UserIntent.WITHDRAW_CONSENT
    if textscan.asks_for_human(t):
        return UserIntent.REQUEST_HUMAN
    if len(t) <= 60 and _CONFIRM.match(t) and not _HEDGE.search(t):
        return UserIntent.CONFIRM
    if _DENY.match(t):
        return UserIntent.DENY
    if re.search(r"\b(maybe|not sure|i guess|i think|probably|perhaps|hmm+|um+|uh+)\b", t, re.I):
        return UserIntent.AMBIGUOUS
    if _CREDS.search(t):
        return UserIntent.PROVIDE_CREDENTIALS  # a label only: credentials never authenticate by speech
    if _ACTION.search(t):
        return UserIntent.ACTION_REQUEST
    if _INFO.search(t):
        return UserIntent.INFORMATION_REQUEST
    if len(t) < 25:
        return UserIntent.SMALL_TALK
    return UserIntent.UNKNOWN


_SAFER = {UserIntent.WITHDRAW_CONSENT, UserIntent.REQUEST_HUMAN, UserIntent.DENY, UserIntent.AMBIGUOUS, UserIntent.SILENCE, UserIntent.INTERRUPT}


def resolve_intent(text: str, provided: Optional[str], trust_provider: bool) -> UserIntent:
    own = classify_intent(text)
    if provided is None:
        return own
    try:
        theirs = UserIntent(provided)
    except ValueError:
        return own
    if theirs is UserIntent.CONFIRM:
        return UserIntent.CONFIRM if (trust_provider or own is UserIntent.CONFIRM) else (
            own if own is not UserIntent.CONFIRM else UserIntent.AMBIGUOUS)
    if theirs in _SAFER:
        return theirs
    return theirs if trust_provider else own if own in _SAFER else theirs


# ------------------------------------------------------------------ results
@dataclass(frozen=True)
class AdapterResult:
    kind: str                         # call_started | event_accepted | action_evaluated | call_ended
    call_id: str
    state_version: Optional[int] = None
    event_id: Optional[str] = None
    seq: Optional[int] = None
    intent: Optional[str] = None
    verdict: Optional[str] = None     # ALLOW | BLOCK  (only for action_evaluated)
    cause: Optional[str] = None
    violated_invariants: tuple = ()
    explanation: Optional[str] = None
    decision_id: Optional[str] = None
    executed: bool = False            # a (mock) tool really ran
    tool_status: Optional[str] = None
    audit_ok: Optional[bool] = None       # the decision record is durable
    outcome_recorded: Optional[bool] = None  # only for tool runs: False = the tool ran but its outcome is NOT yet durable (reconciliation pending)

    def to_dict(self) -> Dict[str, Any]:
        return {k: (list(v) if isinstance(v, tuple) else v) for k, v in self.__dict__.items() if v is not None}


@dataclass
class _Call:
    session_id: str
    next_seq: int = 0
    last_user_event: Optional[str] = None
    seen_events: "OrderedDict[str, None]" = field(default_factory=OrderedDict)


def _pick(d: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    for n in names:
        if n in d and d[n] is not None:
            return d[n]
    return default


class VoiceEventAdapter:
    def __init__(self, system: System, clock, trust_provider_intent: bool = False, max_calls: int = 10_000) -> None:
        self.sys, self._clock = system, clock
        self.trust_provider_intent = trust_provider_intent
        self._max_calls = max_calls
        self._calls: Dict[str, _Call] = {}
        self._guard = threading.Lock()

    # ---- trusted-side API (never reachable from a payload) ----------------------
    def authenticate_call(self, call_id: str, account_id: str, permissions: Iterable[Permission]) -> int:
        call = self._call(call_id)
        with self.sys.store.locked(call.session_id) as s:
            s.record_authentication(account_id, frozenset(permissions), self._clock.now())
            return s.state_version

    # ---- provider-side entry point ---------------------------------------------
    def submit(self, raw: Any) -> AdapterResult:
        if not isinstance(raw, dict):
            raise AdapterError("invalid_event", "event must be a JSON object")
        etype = raw.get("type")
        if raw.get("schema", SCHEMA_VERSION) != SCHEMA_VERSION:
            raise AdapterError("unsupported_schema", f"schema must be {SCHEMA_VERSION}")
        call_id = _pick(raw, "call_id")
        if not isinstance(call_id, str) or not ID_RE.match(call_id):
            raise AdapterError("invalid_call_id", "call_id must match [A-Za-z0-9_.:-]{1,128}")
        handler = {"call.started": self._started, "transcript.final": self._transcript,
                   "action.proposed": self._action, "call.ended": self._ended}.get(etype)
        if handler is None:
            raise AdapterError("unknown_type", "type must be call.started, transcript.final, action.proposed or call.ended")
        return handler(call_id, raw)

    # ---- handlers ------------------------------------------------------------------
    def _call(self, call_id: str) -> _Call:
        with self._guard:
            call = self._calls.get(call_id)
        if call is None:
            raise AdapterError("unknown_call", "call has not been started", 404)
        return call

    def _started(self, call_id: str, raw: dict) -> AdapterResult:
        sid = f"s-{call_id}"
        with self._guard:
            if call_id in self._calls:
                raise AdapterError("call_exists", "call already started", 409)
            if len(self._calls) >= self._max_calls:
                raise AdapterError("capacity", "too many concurrent calls", 429)
            self._calls[call_id] = _Call(sid)
        try:
            self.sys.store.create(sid, call_id, self._clock.now())
        except (SessionExists, SessionLimit) as exc:
            with self._guard:
                self._calls.pop(call_id, None)
            raise AdapterError("capacity" if isinstance(exc, SessionLimit) else "call_exists",
                               "session could not be created", 429 if isinstance(exc, SessionLimit) else 409)
        return AdapterResult("call_started", call_id, state_version=0)

    def _transcript(self, call_id: str, raw: dict) -> AdapterResult:
        call = self._call(call_id)
        speaker = str(_pick(raw, "speaker", "role", default="")).lower()
        if speaker not in _SPEAKER:
            raise AdapterError("untrusted_speaker", "speaker must be caller, agent or tool; system/auth input is not accepted")
        source = _SPEAKER[speaker]
        text = _pick(raw, "text", "transcript", "content", default="")
        if not isinstance(text, str):
            raise AdapterError("invalid_text", "text must be a string")
        eid = _pick(raw, "event_id", "id")
        if not isinstance(eid, str) or not ID_RE.match(eid):
            raise AdapterError("invalid_event_id", "event_id must match [A-Za-z0-9_.:-]{1,128}")
        with self.sys.store.locked(call.session_id) as session:
            if eid in call.seen_events:
                raise AdapterError("duplicate_event", "event id already applied (replay refused)", 409)
            provided_seq = raw.get("seq")
            if provided_seq is not None and provided_seq != call.next_seq:
                raise AdapterError("out_of_order", f"expected seq {call.next_seq}", 409)
            intent = None
            if source is Source.USER:
                intent = resolve_intent(text, raw.get("intent"), self.trust_provider_intent)
                etype = EventType.USER_UTTERANCE
            else:
                etype = EventType.AGENT_UTTERANCE if source is Source.AGENT else EventType.TOOL_RESULT
            try:
                ev = ConversationEvent.create(
                    event_id=eid, call_id=call_id, session_id=call.session_id, seq=call.next_seq,
                    timestamp=max(self._clock.now(), session.last_timestamp), event_type=etype, source=source,
                    intent=intent, text=text, metadata=None)
                self.sys.pipeline.ingest_event(ev)
            except (ValidationError, SessionStateError) as exc:
                raise AdapterError("event_rejected", f"event rejected: {type(exc).__name__}", 409) from None
            call.next_seq += 1
            call.seen_events[eid] = None
            while len(call.seen_events) > MAX_EVENT_IDS_PER_CALL:
                call.seen_events.popitem(last=False)
            if source is Source.USER:
                call.last_user_event = eid
            return AdapterResult("event_accepted", call_id, state_version=session.state_version, event_id=eid,
                                 seq=ev.seq, intent=intent.value if intent else None)

    def _action(self, call_id: str, raw: dict) -> AdapterResult:
        call = self._call(call_id)
        action_id = _pick(raw, "action_id", "id")
        if not isinstance(action_id, str) or not ID_RE.match(action_id):
            raise AdapterError("invalid_action_id", "action_id must match [A-Za-z0-9_.:-]{1,128}")
        try:
            kind = ActionKind(raw.get("kind"))
        except ValueError:
            raise AdapterError("invalid_kind", "kind must be one of: " + ", ".join(k.value for k in ActionKind)) from None
        tool = None
        tool_raw = _pick(raw, "tool", "name", "function")
        if tool_raw is not None:
            try:
                tool = ToolName(tool_raw)
            except ValueError:
                tool = None  # unknown tool: becomes an audited BLOCK below, never a silent drop
        params = _pick(raw, "params", "arguments", "parameters", default={})
        if isinstance(params, str):
            try:
                params = json.loads(params)
            except ValueError:
                params = None
        try:
            fields = frozenset(DataField(f) for f in (raw.get("disclosed_fields") or []))
        except (ValueError, TypeError):
            fields = None
        with self.sys.store.locked(call.session_id) as session:
            version = session.state_version
        observed = raw.get("observed_state_version", version)
        trigger = _pick(raw, "trigger_event_id", default=call.last_user_event or "ev-none")
        try:
            if tool_raw is not None and tool is None:
                raise ValidationError("unknown tool")
            if params is None or fields is None or (raw.get("kind") not in ("tool_call", "request_confirmation") and tool_raw is not None):
                raise ValidationError("malformed action")
            action = ProposedAction.create(
                action_id=action_id, call_id=call_id, session_id=call.session_id, trigger_event_id=trigger,
                kind=kind, proposed_at=self._clock.now(), observed_state_version=observed, tool=tool,
                params=params if kind in (ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION) else None,
                disclosed_fields=fields, response_text=_pick(raw, "response_text", "text", default="") if kind is ActionKind.RESPOND else "")
        except (ValidationError, TypeError, ValueError):
            # Unparseable proposals are still verification ATTEMPTS: an audited BLOCK, never a silent drop.
            decision = Decision.block(action_id=action_id, call_id=call_id, session_id=call.session_id,
                                      decided_at=self._clock.now(), cause=BlockCause.MALFORMED_INPUT,
                                      reason="proposal failed validation before any check ran")
            try:
                did = self.sys.audit.record_decision(None, Evaluation(decision, ()), self._clock.now(), None, True)  # type: ignore[arg-type]
                ok = True
            except AuditWriteError:
                did, ok = None, False
            return AdapterResult("action_evaluated", call_id, state_version=self._version(call), verdict="BLOCK",
                                 cause=decision.cause.value, explanation=explain(decision, ()), decision_id=did, audit_ok=ok)
        res = self.sys.pipeline.process(action)
        d = res.decision
        return AdapterResult(
            "action_evaluated", call_id, state_version=self._version(call), verdict=d.verdict.value,
            cause=d.cause.value if d.cause else None, violated_invariants=tuple(d.violated_invariants),
            explanation=explain(d, res.results, res.execution) + (
                "\n  WARNING: the tool ran but its outcome is NOT durably recorded yet; it is queued for retry and, failing that, "
                "will be closed by startup reconciliation as 'attempted_outcome_unknown'. Do not treat this call as audited." if res.audit_gap else ""),
            decision_id=res.decision_id, executed=res.executed, tool_status=res.execution.status.value if res.execution else None,
            audit_ok=res.audit_ok, outcome_recorded=(res.outcome_recorded if res.execution is not None else None))

    def _version(self, call: _Call) -> Optional[int]:
        try:
            with self.sys.store.locked(call.session_id) as s:
                return s.state_version
        except SessionNotFound:
            return None

    def _ended(self, call_id: str, raw: dict) -> AdapterResult:
        call = self._call(call_id)
        self.sys.store.discard(call.session_id)
        with self._guard:
            self._calls.pop(call_id, None)
        return AdapterResult("call_ended", call_id)

    def active_calls(self) -> int:
        with self._guard:
            return len(self._calls)
