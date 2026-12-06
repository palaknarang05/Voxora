"""SafePipeline: the one workflow that connects everything.

    agent proposes -> engine verifies -> audit decision -> (ALLOW) executor -> audit execution

The agent never touches the executor, the token authority or session state.
Per-session locking makes verify -> audit -> execute atomic with respect to
that session's events, which closes the verification-to-execution race.

Audit is write-AHEAD: the decision record is written before anything executes.
If it cannot be written, nothing executes (decision is converted to BLOCK with
cause AUDIT_FAILURE). If the later execution record fails, the action already
ran, so ProcessResult.audit_gap is set for manual reconciliation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Tuple

from src.clock import Clock, SystemClock
from src.models.actions import ActionKind, PROTECTED_FIELDS, ProposedAction
from src.models.common import ID_RE
from src.models.decisions import BlockCause, Decision, InvariantResult
from src.models.events import ConversationEvent, EventType, UserIntent
from src.models.session import ConfirmationStatus, SessionState, SessionStateError
from src.reporting.audit import AuditLog, AuditWriteError, MemorySink, Sink
from src.safety.engine import Evaluation, SafetyEngine
from src.safety.invariants import build_default_registry
from src.safety.ledger import ActionLedger
from src.safety.tokens import TokenAuthority
from src.sessions import SessionNotFound, SessionStore
from src.tools.catalog import ToolCatalog
from src.tools.executor import ExecutionResult, ExecutionStatus, ToolExecutor
from src.tools.mock_tools import MockBackend, build_default_catalog


@dataclass(frozen=True)
class ProcessResult:
    decision: Decision
    results: Tuple[InvariantResult, ...]
    execution: Optional[ExecutionResult]
    decision_id: Optional[str]
    audit_ok: bool  # decision record written
    audit_gap: bool = False  # the tool RAN (or may have) but its outcome record is not durably written: reconciliation required
    outcome_recorded: bool = True

    @property
    def executed(self) -> bool:
        return self.execution is not None and self.execution.executed


class SafePipeline:
    def __init__(self, store: SessionStore, engine: SafetyEngine, executor: ToolExecutor,
                 audit: AuditLog, catalog: ToolCatalog, clock: Clock) -> None:
        self._store, self._engine, self._executor = store, engine, executor
        self._audit, self._catalog, self._clock = audit, catalog, clock

    # ---- trusted event intake -------------------------------------------
    def ingest_event(self, event: ConversationEvent) -> None:
        """Apply an event to its session. Raises SessionNotFound / SessionStateError."""
        with self._store.locked(event.session_id) as session:
            session.apply_event(event)
            self._store.record_event(event.session_id, event)
            self._bind_confirmation(session, event)

    @staticmethod
    def _bind_confirmation(session: SessionState, event: ConversationEvent) -> None:
        """A user CONFIRM confirms the single pending request of the turn it answers.
        If two requests were made in the same turn the 'yes' is ambiguous and
        confirms neither (fail closed)."""
        if event.event_type is not EventType.USER_UTTERANCE or event.intent is not UserIntent.CONFIRM:
            return
        # Only requests that this very utterance could still confirm count. A request made under an
        # earlier state version (e.g. before a re-authentication) is already dead: session.confirm()
        # would reject it, so it must not make a later, unambiguous request look ambiguous.
        pending = [r for r in session.confirmations.values()
                   if r.status is ConfirmationStatus.PENDING
                   and r.requested_state_version + 1 == session.state_version]
        if not pending:
            return
        # All surviving requests belong to the same user turn (same state version). A tool result between
        # two requests does not start a new turn, so two live requests are ambiguous however they were
        # interleaved with non-user events: one 'yes' confirms neither.
        top = pending
        if len(top) != 1:
            return
        try:
            session.confirm(top[0].action_digest, event)
        except SessionStateError:
            pass  # stays unconfirmed

    # ---- the verified path ------------------------------------------------
    def process(self, action: ProposedAction) -> ProcessResult:
        sid = getattr(action, "session_id", None)
        try:
            with self._store.locked(sid) as session:
                return self._process_locked(action, session)
        except SessionNotFound:
            decision = Decision.block(
                action_id=self._sid(action, "action_id"), call_id=self._sid(action, "call_id"),
                session_id=self._sid(action, "session_id"), decided_at=self._clock.now(),
                cause=BlockCause.MALFORMED_INPUT, reason="unknown session",
            )
            ev = Evaluation(decision, ())
            return self._finish_blocked(action, ev, None)

    @staticmethod
    def _sid(obj: object, attr: str) -> str:
        v = getattr(obj, attr, None)
        return v if isinstance(v, str) and ID_RE.match(v) else "unknown"

    def _risk(self, action: ProposedAction) -> Optional[str]:
        if not isinstance(action, ProposedAction):
            return None
        spec = self._catalog.spec(action.tool) if action.tool is not None else None
        if spec is not None:
            return spec.risk.name
        return "PROTECTED_DATA" if action.disclosed_fields & PROTECTED_FIELDS else "NONE"

    def _finish_blocked(self, action, ev: Evaluation, _unused) -> ProcessResult:
        try:
            did = self._audit.record_decision(action, ev, self._clock.now(), self._risk(action), True)
            return ProcessResult(ev.decision, ev.results, None, did, True)
        except AuditWriteError:
            return ProcessResult(ev.decision, ev.results, None, None, False)

    def _process_locked(self, action: ProposedAction, session: SessionState) -> ProcessResult:
        trigger = None
        if isinstance(action, ProposedAction):
            trigger = self._store.find_event(session.session_id, action.trigger_event_id)
        ev = self._engine.evaluate(action, session, trigger)
        d = ev.decision
        try:
            decision_id = self._audit.record_decision(
                action, ev, self._clock.now(), self._risk(action), d.prevents_execution)
        except AuditWriteError:
            blocked = Decision.block(
                action_id=d.action_id, call_id=d.call_id, session_id=d.session_id,
                decided_at=d.decided_at, cause=BlockCause.AUDIT_FAILURE,
                reason="audit write failed; action not executed",
            )
            return ProcessResult(blocked, ev.results, None, None, False)

        if d.prevents_execution:
            return ProcessResult(d, ev.results, None, decision_id, True)

        execution: Optional[ExecutionResult] = None
        audit_gap = False
        if action.kind is ActionKind.TOOL_CALL:
            # Write-ahead INTENT: if it cannot be made durable the tool must not start (nothing ran, so this is a clean BLOCK).
            try:
                self._audit.record_intent(decision_id, action, self._clock.now())
            except AuditWriteError:
                blocked = Decision.block(
                    action_id=d.action_id, call_id=d.call_id, session_id=d.session_id, decided_at=d.decided_at,
                    cause=BlockCause.AUDIT_FAILURE, reason="execution intent could not be recorded; tool not started")
                return ProcessResult(blocked, ev.results, None, decision_id, True)
            execution = self._executor.execute(action, ev.token, session)
            audit_gap = not self._audit.record_execution(decision_id, action, execution, self._clock.now())
        elif action.kind is ActionKind.REQUEST_CONFIRMATION:
            session.request_confirmation(action.digest(), self._clock.now())
        return ProcessResult(d, ev.results, execution, decision_id, True, audit_gap, not audit_gap)


@dataclass
class System:
    """Everything wired together. For tests, the demo and the benchmark."""
    clock: Clock
    store: SessionStore
    backend: MockBackend
    catalog: ToolCatalog
    registry: object
    authority: TokenAuthority
    ledger: ActionLedger
    engine: SafetyEngine
    executor: ToolExecutor
    audit: AuditLog
    pipeline: SafePipeline
    durable: object = None  # SqliteStore when built with durable_path
    recovered_in_doubt: list = field(default_factory=list)  # intents closed by startup reconciliation


def build_system(sink: Optional[Sink] = None, clock: Optional[Clock] = None,
                 backend: Optional[MockBackend] = None, keep_audit_index: bool = False,
                 registry: Optional[object] = None, durable_path: Optional[str] = None,
                 durability: str = "normal", max_sessions: Optional[int] = None,
                 sink_wrapper=None) -> System:
    """`registry` exists so fault-injection tests can supply sabotaged checks; the default is the real one."""
    clock = clock or SystemClock()
    backend = backend or MockBackend()
    catalog = build_default_catalog(backend)
    registry = registry if registry is not None else build_default_registry()
    authority = TokenAuthority()
    store_db = None
    if durable_path is not None:
        # Durable mode: audit chain + replay ledger in one SQLite file. Opening re-verifies the chain
        # (raises AuditCorruption if it is broken) and resumes from the stored head after a restart.
        from src.reporting.sqlite_store import SqliteStore
        store_db = SqliteStore(durable_path, durability)
        sink = store_db
    ledger = ActionLedger(store_db)
    engine = SafetyEngine(registry, catalog, authority, ledger, clock)
    executor = ToolExecutor(catalog, authority, ledger, registry, clock)
    if store_db is not None:
        audit = AuditLog(sink_wrapper(store_db) if sink_wrapper else store_db, keep_index=False, store=store_db, resume=store_db.head())
    else:
        base = sink if sink is not None else MemorySink()
        audit = AuditLog(sink_wrapper(base) if sink_wrapper else base, keep_index=keep_audit_index)
    store = SessionStore(max_sessions)
    pipeline = SafePipeline(store, engine, executor, audit, catalog, clock)
    system = System(clock, store, backend, catalog, registry, authority, ledger, engine, executor, audit, pipeline, store_db)
    if store_db is not None:
        from src.reporting.reconcile import reconcile_in_doubt
        system.recovered_in_doubt = reconcile_in_doubt(audit, store_db, clock.now())   # startup crash recovery
    return system
