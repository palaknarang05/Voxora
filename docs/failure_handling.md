# Failure handling: what is rejected, what needs a person

Principle: if safety verification cannot be trusted, nothing consequential runs.
"Rejected" = fails closed automatically, nothing executed. "Manual" = a human must reconcile.
Each row names the test that exercises it.

| Situation | Outcome | Recovery | Test |
|---|---|---|---|
| Session id unknown / session closed | BLOCK `malformed_input`, audited | none: open a session | `test_closed_session_cannot_be_used`, `test_invalid_session_and_malformed_action_are_still_recorded` |
| Inconsistent session state (e.g. authenticated without account) | BLOCK via INV-09 / INV-01 | investigate the bug that corrupted state (manual) | `test_corrupt_session_state_violates`, `test_inconsistent_state_authenticated_without_account_fails_closed` |
| Event replayed / out of order / wrong session | `SessionStateError`, state untouched | none | `test_rejects_other_call_replay_gap_and_time_travel`, `test_event_intake_rejects_bad_events_and_unknown_sessions` |
| Unknown tool | BLOCK `unknown_tool`; executor also rejects | none | `test_unknown_tool_blocked_with_distinct_cause`, `test_unknown_tool_rejected` |
| Invalid / extra / missing parameters | BLOCK `malformed_input` before any check; executor re-validates | agent must send a corrected NEW proposal | `test_invalid_params_blocked_before_checks`, `test_param_validation_rules` |
| Missing / ambiguous / expired / stale / reused confirmation | BLOCK INV-03; executor re-checks and spends the confirmation | agent asks again; user must say an explicit yes | S05, S07 adversarial classes, `test_expired_confirmation_rejected_at_execution` |
| An invariant check raises | BLOCK `verification_error` (exception message is not logged) | fix the check (manual) | `test_check_exception_blocks_with_error_cause_not_violation` |
| An invariant check is too slow | BLOCK `verification_timeout` (post-hoc; a check that never returns would hang its thread) | fix/isolate the check (manual) | `test_slow_check_times_out_and_blocks` |
| A check returns garbage / the wrong invariant id | BLOCK `invalid_check_result` | fix the check (manual) | `test_non_result_return_blocks`, `test_result_for_wrong_invariant_blocks` |
| Registry incomplete or not frozen | engine refuses to start | fix configuration | `test_incomplete_registry_refuses_to_start`, `test_unfrozen_registry_refuses_to_start` |
| Duplicate action id | BLOCK INV-08 (first submission wins) | send a NEW action id | `test_duplicate_action_id_blocked_by_inv08`, S12 |
| Forged / edited / expired / foreign / reused token | executor rejects, nothing runs | re-verify through the pipeline | `TestExecutorRejects` |
| Session changed between verification and execution | executor rejects `state_changed` | re-propose against current state | `test_state_changed_since_verification` |
| **Audit decision record cannot be written** | **BLOCK `audit_failure`: an otherwise ALLOWed action does NOT run** | restore storage, re-propose | `test_audit_failure_prevents_execution_of_allowed_action` |
| **Tool handler raises** | `failed`; action id, token id AND confirmation stay spent (no automatic retry) | **manual:** check the downstream system's real state; then a new proposal + a new confirmation | `test_handler_failure_is_contained_and_ids_stay_spent` |
| **Execution record cannot be written after the tool ran** | tool already ran, `ProcessResult.audit_gap=True` | **manual reconciliation:** the log lacks the execution record | `test_execution_record_failure_sets_audit_gap_flag` |
| Audit file edited / truncated | `verify_chain()` reports the first bad line | investigate (manual) | `TestHashChain` |
| API: malformed action fields / unknown tool string | audited BLOCK (422 / 200), nothing executes | agent sends a corrected proposal | `test_malformed_actions_are_audited_blocks_not_crashes`, `test_unknown_tool_is_a_blocked_and_audited_verdict` |
| API: wrong or missing admin key / key not configured | 401 / 503; no authentication happens | operator sets `VSAFETY_ADMIN_KEY` | `test_admin_endpoint_security` |
| API: audit cannot be written | BLOCK `audit_failure`; nothing executes | restore storage | `test_audit_failure_returns_503_and_nothing_executes` |
| API: oversized body / invalid JSON | 413 / 400 | none | `test_status_codes` |
| Process crash mid-execution | NOT handled: ledger and sessions are in memory | **manual:** state is lost on restart; reconcile via the audit log | (documented limitation) |

Design choice: everything is spent BEFORE the tool handler runs. That makes a failed
handler look like "possibly executed" rather than "safe to retry", which is the correct
bias for money-moving tools.
