# Submission: Voice Agent Safety & Invariant Verification

> **Headings are PROVISIONAL.** The official eight-section structure and the original challenge text were not available to me. Replace the headings after checking the real instructions, and check the requirement mapping in section 1 against them.

## 1. What was built
A verification layer between a simulated voice agent and its tools. The agent proposes actions; a deterministic engine checks ten explicit invariants and returns ALLOW or BLOCK; only ALLOWed tool calls reach a hardened executor; every decision goes to a hash-chained JSONL audit log. Surfaces: Python API, CLI/demo (17 scenarios), REST API (stdlib `http.server`), benchmark. Mapping to the brief: simulator and mock agent (scripted `Driver`; no generated simulator), ten invariants (`safety/invariants.py`), ALLOW/BLOCK engine, permissioned tool catalog with mock tools, audit and report, adversarial suite, 100,000-request benchmark. Tools are mocks; there is no speech, telephony or LLM.

## 2. Why this architecture
Safety must not depend on the agent, so verification is a separate component (`ProposedAction` in, `Decision` out). The executor does not trust the engine either: an ALLOW is an HMAC-signed token bound to action id, action digest, session and session state version, valid 5 s, single use, and the executor re-checks authentication, authorization, confirmation and consent on live state. Trade-off: some duplicated checks and more code, in exchange for no single point of failure.

## 3. Safety guarantees enforced
All ten invariants are executable (`docs/traceability.md`). Authentication and authorization are separate. A confirmation is bound to the exact tool, parameters and session, must be the user's next turn, is single use and expires; changed requests, opt-out or auth changes invalidate it. Check errors, timeouts and garbage results block, with a different cause from a real violation. If the audit record cannot be written, nothing executes. Replayed ids, forged or edited tokens and substituted actions are rejected. Guarantees are **partial** for INV-05, INV-06, INV-07 (section 7).

## 4. How correctness was tested
300 `unittest` tests pass: per-invariant unit tests (including corrupt state), engine fail-safe tests, executor tests with forged, expired, replayed and substituted tokens, audit tests (redaction, tampering, write failure), API tests including a real socket, thread races, seeded randomized property tests. Assertions use the mock backend's call log (what really ran). A reproducible script injects 46 bugs into security-critical lines: 46 killed; earlier runs exposed two real test gaps, now fixed. Hypothesis, pytest and Docker were **not run** (offline sandbox).

## 5. How adversarial inputs were handled
The brief's 12 scenarios plus escalation and normal-flow counterparts are in `tests/adversarial/`; the demo runs 17 (17/17 match). Injected text and malicious tool output cannot change permissions or start actions; "maybe" is not a confirmation; a crashing verifier blocks everything. Normal flows are tested as ALLOW so blocking everything cannot pass.

## 6. Performance measurements
Regenerated on CPython 3.13.5, Linux x86_64, Intel Xeon Platinum 8573C (3 CPUs visible), one thread/process; 100,000 requests per mode, seed 42 (`reports/`). Engine only: median 123.01 µs, p95 192.80 µs, p99 290.89 µs, 7,621 req/s. Full pipeline (verify, hash-chained audit without disk, mock execution): median 255.45 µs, p95 353.42 µs, p99 508.73 µs, 3,998.9 req/s. Both runs recorded zero unsafe cases allowed and zero safe cases blocked. This is a micro-benchmark with no real agent, disk or network; **not** evidence of production readiness.

## 7. Known limitations
Injection resistance is structural, not complete: speech manipulation and the intent classifier are outside the verifier; INV-06 trusts declared disclosures; INV-07 cannot detect silent non-escalation. Timeouts are post-hoc; the token key is in process memory; state is in memory (crash recovery is manual). No rate limiting or session cap; the API has no TLS or per-client identity; no pending-human-review queue; FastAPI and Pydantic are not used. Docker, pytest and Hypothesis paths are untested.

## 8. AI tool usage and audit
**Tool:** Claude (Anthropic) wrote the code and tests. **Developer decisions:** executor must verify signature, session, digest and reuse (not HMAC alone); distinguish BLOCK from verification error; bind confirmation to exact action and state; replay and race protection; synchronous baseline benchmark before multiprocessing; honest INV-05 limits; traceability mapping; provisional headings.

**Real AI-introduced defects, found and fixed:** (1) `check_inv07` flagged ordinary speech (self-review); (2) error causes inferred from message text; (3) INV-09 session clause untested (surviving mutant); (4) `percentile()` off by one (harness test; benchmarks regenerated); (5) replay ledger shared across sessions, enabling cross-session denial of service (security review, reproduced first); (6) audit log leaked client-chosen parameter names (security review, a second leak path was found by the new test). Smaller slips: a shell brace-expansion bug created a stray directory; some expectations were too narrow and were corrected.
