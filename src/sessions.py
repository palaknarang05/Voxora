"""Session store: one SessionState + one lock + a bounded event history per
session. The store is the only place that maps session_id -> state, so state
for one session is never reachable through another session's id."""
from __future__ import annotations

import threading
from collections import deque
from contextlib import contextmanager
from typing import Deque, Dict, Iterator, Optional, Tuple

from src.models.common import ValidationError, require_id
from src.models.events import ConversationEvent
from src.models.session import SessionState

HISTORY_LIMIT = 256


class SessionNotFound(KeyError):
    pass


class SessionExists(Exception):
    pass


class SessionLimit(Exception):
    """The store is at max_sessions."""


class SessionStore:
    def __init__(self, max_sessions: Optional[int] = None) -> None:
        self._max = max_sessions
        self._touched: Dict[str, float] = {}
        self._guard = threading.Lock()  # protects the dicts, not session contents
        self._sessions: Dict[str, SessionState] = {}
        self._locks: Dict[str, threading.RLock] = {}
        self._history: Dict[str, Deque[ConversationEvent]] = {}

    def create(self, session_id: str, call_id: str, now: float) -> SessionState:
        require_id("session_id", session_id)
        with self._guard:
            if session_id in self._sessions:
                raise SessionExists(session_id)
            if self._max is not None and len(self._sessions) >= self._max:
                raise SessionLimit(self._max)
            state = SessionState(session_id=session_id, call_id=call_id, created_at=now)
            self._sessions[session_id] = state
            self._locks[session_id] = threading.RLock()
            self._history[session_id] = deque(maxlen=HISTORY_LIMIT)
            self._touched[session_id] = now
            return state

    def discard(self, session_id: str) -> None:
        """Forget a finished call (state, lock, history). Ids are not reusable
        for confirmations: digests embed the session id and the ledger keeps
        spent action/token ids, so a later session with the same id is safe."""
        with self._guard:
            self._sessions.pop(session_id, None)
            self._locks.pop(session_id, None)
            self._history.pop(session_id, None)
            self._touched.pop(session_id, None)

    def sweep_idle(self, now: float, idle_seconds: float) -> int:
        """Discard sessions untouched for `idle_seconds` (abandoned calls). Returns how many were removed."""
        with self._guard:
            stale = [sid for sid, t in self._touched.items() if now - t > idle_seconds]
        for sid in stale:
            self.discard(sid)
        return len(stale)

    def touch(self, session_id: str, now: float) -> None:
        with self._guard:
            if session_id in self._touched:
                self._touched[session_id] = now

    def exists(self, session_id: str) -> bool:
        with self._guard:
            return session_id in self._sessions

    def __len__(self) -> int:
        with self._guard:
            return len(self._sessions)

    @contextmanager
    def locked(self, session_id: object) -> Iterator[SessionState]:
        """Hold the session's lock for the whole verify-then-execute sequence."""
        if not isinstance(session_id, str):
            raise SessionNotFound("invalid session id")
        with self._guard:
            lock = self._locks.get(session_id)
            state = self._sessions.get(session_id)
        if lock is None or state is None:
            raise SessionNotFound(session_id)
        with lock:
            yield state

    def record_event(self, session_id: str, event: ConversationEvent) -> None:
        """Caller must hold the session lock."""
        with self._guard:
            self._history[session_id].append(event)

    def latest_event(self, session_id: str) -> Optional[ConversationEvent]:
        with self._guard:
            h = self._history.get(session_id)
            return h[-1] if h else None

    def find_event(self, session_id: str, event_id: str) -> Optional[ConversationEvent]:
        """Look up a trigger event by id, in THIS session's history only."""
        with self._guard:
            for ev in reversed(self._history.get(session_id, ())):
                if ev.event_id == event_id:
                    return ev
        return None
