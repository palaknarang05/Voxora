"""Reconciliation of in-doubt executions.

The execution lifecycle in the audit chain is   decision(ALLOW) -> intent -> outcome      (the tool runs between intent and outcome).
A crash, or a storage failure that outlasts the retry queue, can leave an INTENT with no OUTCOME. We cannot know from the log alone whether
the tool ran, so we never write a success. We look at the one durable fact that is written BEFORE a tool handler starts: the executor's
single-use claim for that action id (ledger kind "executed").

  claim absent  -> status "not_started"                (the handler was never entered: safe to say the action did not run)
  claim present -> status "attempted_outcome_unknown"  (the handler was entered; it may or may not have finished: a person or the
                                                        backend's own records must settle it. The action id stays spent, so it
                                                        cannot be retried by replay.)

Reconciliation appends a `reconciliation` record that closes the intent. It runs automatically when a durable system is built.
"""
from __future__ import annotations

from typing import Any, Dict, List

from src.safety.ledger import scoped_key


def reconcile_in_doubt(audit, store, now: float) -> List[Dict[str, Any]]:
    """Close every open intent in a durable store. Returns what was done (empty list = nothing was in doubt)."""
    done = []
    for intent in store.in_doubt():
        claimed = store.has_claim("executed", scoped_key(intent["session_id"], intent["action_id"]))
        status = "attempted_outcome_unknown" if claimed else "not_started"
        evidence = ("executor claim present: tool handler was entered before the interruption" if claimed
                    else "no executor claim: tool handler was never entered")
        audit.record_reconciliation(intent["decision_id"], intent["action_id"], intent["session_id"], intent["call_id"], status, evidence, now)
        done.append({"decision_id": intent["decision_id"], "action_id": intent["action_id"], "status": status})
    return done
