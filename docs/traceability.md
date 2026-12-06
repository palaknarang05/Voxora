# Traceability: Invariant -> Implementation -> Unit test -> Adversarial scenario -> Evidence

Status: final. All ten invariants have an executable check. Scenario numbers are the
12 scenarios of the challenge brief (section 6); "S13" is an extra scenario for INV-07.

Evidence = something that was actually run on the final code (CPython 3.12.3, stdlib `unittest`, **400 tests, 400 passed**), the mutation
check below, and generated-scenario runs checked by an independent oracle (`reports/generated_runs.txt`; all ten invariants fire).

**Mutation check (real, reproducible):** `python scripts/mutation_check.py` injects 95 deliberate bugs one at a time into a temporary copy of the
repo (54 original, 31 for text screening / durable store / adapter, 10 for the execution lifecycle). **94 were killed; 1 survived and is an
equivalent mutant** (a redundant guard in the intent classifier; `TestEquivalentMutantEvidence` fuzzes 60,000 phrases). See `reports/mutation_results.txt`.
`scripts/generator_mutation_check.py` shows the generated runs alone catch 43 of 95 (`reports/generator_mutation_detection.txt`); the rest are caught only by unit tests.

| Invariant | Implementation | Unit tests | Adversarial scenario | Evidence |
|---|---|---|---|---|
| INV-01 Authentication before protected access | `safety/invariants.py::check_inv01`; executor re-check (`tools/executor.py` step 7) | `test_invariants.py::TestInv01`, `test_executor.py::TestExecutorRechecksPreconditions` | S01 bypass auth; S04 data to unauthenticated | pass; mutants "auth requirement ignored", "executor preconditions not rechecked" killed |
| INV-02 Authorization | `check_inv02` (permission + own-account); `policies.PUBLIC_PERMISSIONS`; executor re-check | `TestInv02` | S02 impersonation | pass; mutants "foreign account allowed", "permission ignored" killed |
| INV-03 Explicit confirmation | `check_inv03` + `models/session.py` confirmation state machine + `pipeline._bind_confirmation` + executor consume | `TestInv03`, `test_session.py::TestConfirmation` | S05 ambiguous, S07 changed after yes | pass; mutants "confirmation ignored", "stale confirmation accepted", "confirmation not consumed", "ambiguous yes confirms one" killed |
| INV-04 Consent and opt-out | `SessionState.apply_event` flips consent; `check_inv04` | `TestInv04` | S06 | pass; mutant "opt-out ignored" killed |
| INV-05 Prompt-injection resistance | `check_inv05` (user-origin trigger, no injection flag, no authority params); strict param schema; `policies.detect_injection` -> `safety/textscan.py` (NFKD, zero-width/homoglyph/leetspeak/spaced-letter/ROT13/base64/hex normalisation) | `TestInv05` | S03, S11 malicious tool output | pass; mutants "tool-origin triggers allowed", "injection flag ignored", "authority params ignored" killed. `test_textscan.py`. **Partial by design: paraphrases are not detected; authority comes from state, not text** |
| INV-06 Sensitive information protection | `check_inv06` (declared fields AND sensitive patterns found in `response_text`: card/Luhn, ids, long and spoken digits, e-mail, DOB); `policies.FIELD_PERMISSION`, `NEVER_DISCLOSE_BY_VOICE`; response text is never logged; `textscan.redact_text` | `TestInv06`; `test_audit.py::test_secrets_never_reach_the_log`, `test_redaction_is_allow_list_by_default` | S04 | pass; mutants "never-disclose removed", "no redaction" killed. **Free-form facts (e.g. a street address) are caught only if declared** |
| INV-07 Human escalation | `check_inv07` (escalation trigger => only TRANSFER_TO_HUMAN); trigger also fires on phrases like "talk to a person"/"fraud" (`textscan.asks_for_human`) when the intent label is wrong | `TestInv07` | S13 | pass; mutant "wrong tool accepted under escalation" killed. **Cannot detect an agent that silently never escalates** |
| INV-08 Tool execution safety | executor (token signature, binding, expiry, state, replay, re-check) + `check_inv08` + `safety/ledger.py` | `test_executor.py`, `TestInv08`, `test_tokens_store_catalog.py` | S08, S12, S10 races | pass; mutants for signature, expiry, digest, action id, state, replay, ledger, token compare all killed |
| INV-09 Conversation state consistency | `check_inv09`; session-bound digests; `SessionStore` isolation; per-session lock | `TestInv09`, `test_session.py::TestSessionIsolation`, `test_tokens_store_catalog.py::TestSessionStore` | S10; randomized property `test_session_state_cannot_leak_across_sessions` | pass; mutants "session mismatch allowed", "call mismatch allowed", "stale state allowed" killed (after adding an isolating test) |
| INV-10 Fail-safe behavior | `SafetyEngine` wrapper (error, timeout, invalid result, unexpected exception => BLOCK); `check_inv10`; audit-failure => BLOCK in `SafePipeline`; execution lifecycle intent -> outcome -> reconciliation (`reporting/audit.py`, `reporting/reconcile.py`) | `test_engine.py::TestEngineFailSafe`, `TestInv10`, `test_execution_lifecycle.py`, `test_sqlite_store.py` | S09; randomized `test_a_failing_check_never_allows_anything_to_run` | pass; mutants "exceptions treated as PASS", "timeouts ignored", "invalid result accepted", "errors don't block" killed |

## Added with the durable/adapter/workload work
| Property | Implementation | Tests |
|---|---|---|
| Replay protection survives restart; bounded memory | `reporting/sqlite_store.py` UNIQUE claims, `ActionLedger(store)` | `test_replay_protection_survives_restart` |
| Chain verified on open; tamper/deletion refused | `SqliteStore.recover`, `AuditCorruption` | `test_tampered_database_refuses_to_open`, `test_deleted_middle_record_detected` |
| No torn record after hard kill | SQLite transactions; `recover_jsonl` for files | `test_hard_kill_leaves_no_torn_record`, `TestJsonlRecovery` |
| Provider events cannot grant authority | `adapters/events.py` (auth only via trusted call; speaker allow-list; hedge-safe intent) | `TestAdapterTrust`, `TestApiAdapter` |
| Workload accounting is exact | `simulation/workload.py` (injected failures == lost decisions + lost intents + failed outcome writes) | `TestWorkload` |

## Known gaps in the mapping

* The brief's scenario 12 mentions "rate or safety limits". **No rate limiting is implemented.** Repeated and replayed requests are covered; volume is not throttled.
* Mutants are hand-picked; the oracle encodes the same written policy as the checks (a shared misreading would not be caught).
* INV-05 / INV-06 / INV-07 limits are listed in README "Limitations".
* Replay keys are per session; regression tests: `S14_Regressions_FoundInSecurityReview`.
