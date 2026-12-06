"""Thread-safe ledger for replay and duplicate protection.

Claims are atomic: when two threads race to claim the same id, exactly one
wins. This is what makes "verify then execute" safe against duplicates.
"""
from __future__ import annotations

import threading
from typing import Set


def scoped_key(session_id: str, action_id: str) -> str:
    """Replay keys are per SESSION: one client cannot pre-claim an id that another
    session will use. Ids cannot contain NUL (models.common.ID_RE), so the
    composite is unambiguous."""
    return f"{session_id}\x00{action_id}"


class ActionLedger:
    """In-memory by default. With `store` (a SqliteStore) claims are UNIQUE database rows instead:
    replay protection then survives restarts and the memory footprint is constant. If the store
    raises, the claim is REFUSED (fail closed): nothing may run on an id that could not be recorded."""

    def __init__(self, store=None) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._seen_actions: Set[str] = set()
        self._executed_actions: Set[str] = set()
        self._used_tokens: Set[str] = set()

    def claim_action(self, action_id: str) -> bool:
        """First evaluation of this action id wins; later ones are duplicates."""
        if self._store is not None:
            try:
                return self._store.claim("seen", action_id)
            except Exception:
                return False
        with self._lock:
            if action_id in self._seen_actions:
                return False
            self._seen_actions.add(action_id)
            return True

    def claim_execution(self, action_id: str, token_id: str) -> bool:
        """Atomically spend an action id AND a token id (both single use)."""
        if self._store is not None:
            try:
                return self._store.claim_many([("executed", action_id), ("token", token_id)])
            except Exception:
                return False
        with self._lock:
            if action_id in self._executed_actions or token_id in self._used_tokens:
                return False
            self._executed_actions.add(action_id)
            self._used_tokens.add(token_id)
            return True

    def executed_count(self) -> int:
        if self._store is not None:
            return self._store.claim_count("executed")
        with self._lock:
            return len(self._executed_actions)
