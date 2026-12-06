# Failure handling: what is rejected, what is retried, what is reconciled

Principle: if safety verification or its evidence cannot be trusted, nothing consequential runs, and the system never reports an
audited success unless the durable record exists. "Rejected" = fails closed, nothing executed. Every row names a test.

## Record vocabulary (read this first)
| Term | Meaning |
|---|---|
| **Durable record** | Appended to the hash chain (SQLite commit / file append succeeded). Only these count as audit evidence. |
| **Failed write** | The sink raised. Nothing was appended; chain state does not advance. |
| **Retried write** | An outcome write that failed once is attempted once more immediately. |
| **Queued outcome** | After two failures the outcome record waits in a bounded (10,000) in-memory queue; it is flushed, in order, before the next audit write. Lost if the process dies; overflow is counted in `dropped_outcomes`. |
| **In-doubt action** | An `intent` record with no `execution` (outcome) and no `reconciliation` record. The tool may or may not have run. |
| **Reconciliation record** | Written at startup (`reporting/reconcile.py`) to close an in-doubt intent. Status `not_started` (no executor claim: the handler was never entered) or `attempted_outcome_unknown` (claim present: the handler was entered). It never states success. |
| **Unknown outcome** | `attempted_outcome_unknown`: only the downstream system's own records can settle it (manual). The action id stays spent, so it cannot be replayed. |

## Execution lifecycle
`decision(ALLOW)` → `intent` → tool handler → `execution` (outcome). Only tool calls have intent/outcome records.
| Failure point | Result | Evidence in the chain | Test |
|---|---|---|---|
| Decision write fails | BLOCK `audit_failure`, nothing runs. The decision record is **permanently absent** (never recovered). Applies to any proposal, including ones that would have been blocked anyway. | nothing | `test_audit_failure_prevents_execution_of_allowed_action` |
| Intent write fails | BLOCK `audit_failure`, **tool not started**, action id stays spent. | an `ALLOW` decision with **no intent**: means "approved but never started" (in a 3,000-call run, 17 intent failures = 17 such ALLOW decisions) | `test_intent_write_failure_means_tool_not_started` |
| Outcome write fails once | Retried; reported `outcome_recorded=true`. | normal | `test_single_failure_is_retried_and_reported_recorded` |
| Outcome write fails twice | Tool ran; result has `audit_gap=true`, `outcome_recorded=false`; adapter/API add an explicit "NOT durably recorded" warning; record queued. | open intent until flushed | `test_persistent_failure_is_never_reported_as_audited_success`, `test_adapter_surfaces_the_gap` |
| Storage recovers | Queue flushed in order; intent closed by the real outcome. | outcome precedes later intents | `test_pending_outcome_is_flushed_in_order_when_storage_recovers` |
| Queue overflows | Counted (`dropped_outcomes`); intent stays open for restart reconciliation. | open intent | `test_overflowing_retry_queue_is_counted_and_leaves_intent_open` |
| Process dies inside the tool handler | Restart: reconciliation `attempted_outcome_unknown`; replay of that action id blocked (INV-08). | reconciliation record | `test_crash_inside_tool_handler_is_reconciled_as_outcome_unknown` |
| Process dies after intent, before handler | Restart: reconciliation `not_started`. | reconciliation record | `test_crash_before_handler_entered_is_reconciled_as_not_started` |
| Outage outlasts the process (queue lost) | Restart closes the intent as `attempted_outcome_unknown`. | reconciliation record | `test_outcome_storage_outage_then_restart_closes_the_intent` |
| Second restart | Nothing left to reconcile (idempotent). | none added | same test |
| Threads + flaky outcome writes | All 150 reads run exactly once; every intent closed after flush; chain valid. | valid chain | `test_flaky_outcomes_across_threads_end_with_closed_intents_and_valid_chain` |
| Tool handler raises | `failed`; action id, token id and confirmation stay spent (no automatic retry). Manual check of the downstream system. | outcome `failed` | `test_handler_failure_is_contained_and_ids_stay_spent` |

## Other failures
| Situation | Outcome | Recovery |
|---|---|---|
| Unknown/closed session, bad parameters, unknown tool | audited BLOCK `malformed_input` / `unknown_tool` | send a corrected NEW proposal |
| Replay / out-of-order / duplicate event or action id | event rejected; duplicate action BLOCK INV-08 | none |
| Missing, ambiguous, expired, stale or reused confirmation | BLOCK INV-03; executor re-checks and spends it | ask again; explicit yes |
| An invariant check raises / is slow / returns garbage | BLOCK `verification_error` / `verification_timeout` (post-hoc) / `invalid_check_result` | fix the check |
| Forged, edited, expired, foreign or reused token | executor rejects | re-verify |
| Session changed after verification | executor rejects `state_changed` | re-propose |
| Audit chain edited, record deleted, torn file tail | `verify_chain`; opening a SQLite store with a broken chain raises `AuditCorruption`; `recover_jsonl` truncates only a torn final line and refuses mid-file corruption | investigate (manual) |
| Replay ledger store fails | claim refused (fail closed) | restore storage |
| Adapter: untrusted speaker, bad ids, unknown call | 4xx, nothing applied | fix the integration |
| API: bad/missing admin key, oversized body, invalid JSON | 401/503, 413, 400 | operator action |

## Remaining limitations
* Decision records lost to a failed write are not recoverable, and a lost decision on a proposal that would have been blocked is indistinguishable
  afterwards from one that would have been allowed (the result reports `audit_failure`, not the original reason).
* Reconciliation cannot tell whether a handler that was entered completed; that needs the downstream system.
* The retry queue is in memory: it protects against transient storage errors, not process death (reconciliation covers that).
* Check timeouts are post-hoc; a check that never returns would hang its thread.
* Sessions and tokens are in memory (the token key is per process); only audit chain and replay claims are durable.
