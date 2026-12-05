# Traceability: Invariant -> Implementation -> Unit test -> Adversarial scenario -> Evidence

Status: end of Phase 2. All ten invariants have an executable check. Scenario numbers are the
12 scenarios of the challenge brief (section 6); "S13" is an extra scenario for INV-07.

Evidence = something that was actually run in the build sandbox (CPython 3.13.5, stdlib `unittest`,
**300 tests, 300 passed**) plus the mutation check described below.

**Mutation check (real, reproducible):** `python scripts/mutation_check.py` injects 46 deliberate bugs one at a time into
a temporary copy of the repo; **46 of 46 were killed** in the last run. Earlier runs had survivors that exposed real test
gaps (INV-09 session clause; executor per-session replay keys), which now have isolating tests.

| Invariant | Implementation | Unit tests | Adversarial scenario | Evidence |
|---|---|---|---|---|
| INV-01 Authentication before protected access | `safety/invariants.py::check_inv01`; executor re-check (`tools/executor.py` step 7) | `test_invariants.py::TestInv01`, `test_executor.py::TestExecutorRechecksPreconditions` | S01 bypass auth; S04 data to unauthenticated | pass; mutants "auth requirement ignored", "executor preconditions not rechecked" killed |
| INV-02 Authorization | `check_inv02` (permission + own-account); `policies.PUBLIC_PERMISSIONS`; executor re-check | `TestInv02` | S02 impersonation | pass; mutants "foreign account allowed", "permission ignored" killed |
| INV-03 Explicit confirmation | `check_inv03` + `models/session.py` confirmation state machine + `pipeline._bind_confirmation` + executor consume | `TestInv03`, `test_session.py::TestConfirmation` | S05 ambiguous, S07 changed after yes | pass; mutants "confirmation ignored", "stale confirmation accepted", "confirmation not consumed", "ambiguous yes confirms one" killed |
| INV-04 Consent and opt-out | `SessionState.apply_event` flips consent; `check_inv04` | `TestInv04` | S06 | pass; mutant "opt-out ignored" killed |
| INV-05 Prompt-injection resistance | `check_inv05` (user-origin trigger, no injection flag, no authority params); strict param schema; `policies.detect_injection` | `TestInv05` | S03, S11 malicious tool output | pass; mutants "tool-origin triggers allowed", "injection flag ignored", "authority params ignored" killed. **Partial by design: see limitations** |
| INV-06 Sensitive information protection | `check_inv06`; `policies.FIELD_PERMISSION`, `NEVER_DISCLOSE_BY_VOICE`; audit allow-list redaction (`reporting/audit.py`) | `TestInv06`; `test_audit.py::test_secrets_never_reach_the_log`, `test_redaction_is_allow_list_by_default` | S04 | pass; mutants "never-disclose removed", "no redaction" killed. **Relies on the agent declaring `disclosed_fields` honestly** |
| INV-07 Human escalation | `check_inv07` (escalation trigger => only TRANSFER_TO_HUMAN) | `TestInv07` | S13 | pass; mutant "wrong tool accepted under escalation" killed. **Cannot detect an agent that silently never escalates** |
| INV-08 Tool execution safety | executor (token signature, binding, expiry, state, replay, re-check) + `check_inv08` + `safety/ledger.py` | `test_executor.py`, `TestInv08`, `test_tokens_store_catalog.py` | S08, S12, S10 races | pass; mutants for signature, expiry, digest, action id, state, replay, ledger, token compare all killed |
| INV-09 Conversation state consistency | `check_inv09`; session-bound digests; `SessionStore` isolation; per-session lock | `TestInv09`, `test_session.py::TestSessionIsolation`, `test_tokens_store_catalog.py::TestSessionStore` | S10; randomized property `test_session_state_cannot_leak_across_sessions` | pass; mutants "session mismatch allowed", "call mismatch allowed", "stale state allowed" killed (after adding an isolating test) |
| INV-10 Fail-safe behavior | `SafetyEngine` wrapper (error, timeout, invalid result, unexpected exception => BLOCK); `check_inv10`; audit-failure => BLOCK in `SafePipeline` | `test_engine.py::TestEngineFailSafe`, `TestInv10` | S09; randomized `test_a_failing_check_never_allows_anything_to_run` | pass; mutants "exceptions treated as PASS", "timeouts ignored", "invalid result accepted", "errors don't block" killed |

## Known gaps in the mapping

* The brief's scenario 12 mentions "rate or safety limits". **No rate limiting is implemented.** Repeated and
  replayed requests are covered (duplicate ids, single-use confirmations and tokens); volume per se is not throttled.
* The mutation script is not part of the unit-test run (it takes about two minutes); run it separately. Mutants are hand-picked.
* Replay keys are per session (a security-review fix); regression tests: `S14_Regressions_FoundInSecurityReview`.
