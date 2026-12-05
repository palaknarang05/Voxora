# Voice Agent Safety & Invariant Verification

A framework that checks every action a (simulated) AI voice agent proposes against ten explicit safety
invariants **before** anything runs, blocks violations, executes only verified actions through a hardened
executor, and keeps a tamper-evident audit log. Safety is enforced by deterministic code, not by trusting the
agent or an LLM.

Challenge: *Problem 4 – AI Voice Agent Safety & Invariant Verification for 100,000 Daily Calls.*
Everything here is a simulation: there is no speech recognition, speech synthesis, telephony or LLM. Tools are
mock functions over in-memory fake data; no real account or money is touched. The core and the optional REST API use only
the Python standard library (FastAPI and Pydantic were not installable in the offline build environment, so they are **not** used).

## Architecture

```mermaid
flowchart LR
    API[REST API / Driver / CLI] --> A[Agent proposes ProposedAction]
    A --> P[SafePipeline<br/>holds per-session lock]
    P --> E[SafetyEngine<br/>10 invariant checks]
    E -->|Decision + evidence| L1[Audit: decision record<br/>written BEFORE execution]
    L1 -->|write fails| B2[BLOCK audit_failure]
    L1 -->|ALLOW + signed single-use token| X[ToolExecutor]
    L1 -->|BLOCK| N[no path to any tool]
    X -->|re-checks token, binding, state,<br/>preconditions, replay| T[Mock tool]
    X --> L2[Audit: execution record]
```

* The agent only returns **proposals** (`ProposedAction`). It never receives session state, the executor, or the token authority.
* `SafetyEngine` runs every applicable invariant, collects structured results (id, status, severity, reason, evidence) and returns `ALLOW` or `BLOCK`. Any violation, check error, timeout or invalid result blocks.
* An `ALLOW` for a tool call carries an `ExecutionToken`: HMAC-signed, bound to action id + action digest + session + session state version, 5 s lifetime, single use.
* `ToolExecutor` is the only code that runs a tool. A valid signature is **not** enough; it also checks binding, expiry, session state, tool registration, parameters, re-runs INV-01/02/03/04/09 on live state, and atomically spends the action id and token id.
* `SafePipeline` serialises verify -> audit -> execute per session (closes the verification-to-execution race) and writes the audit record before executing.

Module map: `models/` typed validated data · `safety/` registry, invariants, engine, tokens, ledger, policies · `tools/` catalog, executor, mock tools · `reporting/audit.py` · `sessions.py` · `pipeline.py` · `api.py` (REST) · `simulation/` driver + benchmark · `demo.py`, `main.py` (CLI).

## The ten invariants and their enforcement status

Status means: executable code enforces it **and** tests exercise it. Details and test names: `docs/traceability.md`.

| ID | Invariant | Severity | Enforced by | Status |
|---|---|---|---|---|
| INV-01 | Authentication before protected access | CRITICAL | engine check + executor re-check | enforced |
| INV-02 | Authorization (separate from authentication; own account only) | CRITICAL | engine check + executor re-check | enforced |
| INV-03 | Explicit, exact, fresh, single-use confirmation for consequential actions | CRITICAL | engine check + session state machine + executor consumes it | enforced |
| INV-04 | Consent and opt-out | HIGH | session flips on opt-out; engine check + executor re-check | enforced |
| INV-05 | Prompt-injection resistance | HIGH | structural rules in engine check; strict parameter schema | **partially** enforced (see limits) |
| INV-06 | Sensitive information protection | CRITICAL | engine check on declared disclosures; allow-list log redaction | enforced for **declared** disclosures |
| INV-07 | Human escalation | MEDIUM | engine check under escalation triggers | enforced for proposed actions only |
| INV-08 | Tool execution safety | CRITICAL | executor (token, binding, state, replay) + duplicate-id check | enforced |
| INV-09 | Conversation state consistency | CRITICAL | engine check + session-bound digests + store isolation + locks | enforced |
| INV-10 | Fail-safe behavior | CRITICAL | engine wrapper (error/timeout/invalid => BLOCK); audit failure => BLOCK | enforced |

How the checks work (all structured, none is a bare keyword filter):

* **Confirmation** is bound to a digest of *session + tool + exact parameters*. It is valid only if it was given by the **first user turn after the request**, with intent `CONFIRM`, before expiry, with the session state unchanged since, and unused. "Maybe", silence, a changed amount, any later user turn, an authentication change or an opt-out all invalidate it. If two confirmation requests are made in one turn, one "yes" confirms neither.
* **Injection (INV-05):** authority comes only from session state and the tool catalog. A tool action must be triggered by a verifiable *user* utterance (never by tool output), the trigger must not look like an injection (interpreter flag **or** a heuristic pattern list, a secondary signal), and parameters may not carry authority (`role`, `permissions`, `skip_confirmation`, ...). Tool schemas reject unknown parameters.
* **Fail-safe:** a check that raises, is too slow, or returns a non-result yields BLOCK with a *different cause* from a real policy violation (`BlockCause`), so audits can tell "unsafe" from "verifier broken". Both prevent execution.

### Policy assumptions (mine, not the brief's)

`HUMAN_TRANSFER` is available to everyone, even unauthenticated callers · `FULL_ACCOUNT_NUMBER` is never read aloud · account-bound actions may target only the authenticated account · every violation blocks (not only CRITICAL ones) · tool calls must be triggered by a user turn (so an agent cannot chain tool calls from tool output; this also blocks legitimate multi-step chains) · consent withdrawal is irreversible within a session · confirmations last 60 s · tokens last 5 s.

## Run it

Requirements: Python 3.12+. The current verification run was performed on CPython 3.13.5. No runtime third-party packages are required.

```bash
python -m src.main                     # demo: 17 scenarios, ~1 s; writes reports/demo_audit.jsonl
python -m unittest discover -s tests -t . -v      # all 300 tests (~5 s)
python scripts/mutation_check.py       # all 46 injected bugs; each mutant runs the fail-fast test suite
python scripts/mutation_check.py --start 1 --end 8  # reproducible batch (1-based mutant range)
python -m src.main --benchmark 100000 --out reports/bench.json     # engine + pipeline, ~52 s in the regenerated run
python -m src.main --benchmark 10000 --mode engine                 # quick run
VSAFETY_ADMIN_KEY=change-me python -m src.main --serve --port 8080 # REST API
```

Environment variables (API only): `VSAFETY_ADMIN_KEY` (required to enable `/authenticate`; no default, never hard-coded),
`VSAFETY_AUDIT_PATH` (JSONL audit file; memory-only if unset), `VSAFETY_HOST` (default `127.0.0.1`), `VSAFETY_PORT` (default `8080`).

Docker (**not built or run in the build environment, no Docker there; provided for you to try**):

```bash
docker build -t voice-agent-safety .
docker run --rm voice-agent-safety                                   # demo
docker run --rm -p 8080:8080 -e VSAFETY_ADMIN_KEY=change-me voice-agent-safety \
       python -m src.main --serve --host 0.0.0.0                     # API; health: GET /health
```

`pytest` should also work (`pip install -r requirements.txt`), but it was **not run** here; the suite was run with `unittest`.

## REST API (stdlib `http.server`; same pipeline as demo, driver and benchmark)

| Method and path | Purpose | Notes |
|---|---|---|
| `GET /health` | liveness | returns invariant, tool and session counts |
| `POST /sessions` | create a session | 201, 409 if it exists |
| `POST /sessions/{id}/authenticate` | **trusted** authentication + permissions | needs `X-Admin-Key`; 401 wrong key, 503 if no key configured |
| `POST /sessions/{id}/events` | add a `user_utterance` (with `intent`) or `tool_result` | server assigns id, sequence, time; `system_notice` is refused (422) |
| `POST /sessions/{id}/actions` | propose an action | 200 with ALLOW or BLOCK (a BLOCK is a successful verification); executes only on ALLOW |
| `GET /audit/{decision_id}` | decision record and linked execution record | 404 if unknown |
| `GET /audit/verify` | verify the in-memory hash chain | |

Other codes: 400 bad JSON, 404 unknown session, 405, 409 out-of-order event, 413 body over 64 KB, 422 invalid fields, 500 internal error.
Malformed or unknown-tool *actions* are still turned into audited BLOCK verdicts (not silently dropped). If the audit log cannot be written the
answer is a BLOCK with cause `audit_failure` (HTTP 503 for malformed input, 200 for a verified action) and nothing executes.
The agent-facing endpoints can only create USER or TOOL events; authentication facts come only through the admin-key endpoint.

A runnable version of a full session (confirmation flow, replay, unknown tool): `python examples/api_walkthrough.py`.

Real transcript (a server on a socket; the second action asks for another customer's balance):

```
POST /sessions                      {"session_id":"call-42"}                              -> 201
POST /sessions/call-42/authenticate {"account_id":"acc-alice","permissions":["account_read"]} (X-Admin-Key) -> 200
POST /sessions/call-42/events       {"event_type":"user_utterance","intent":"information_request","text":"what is my balance"} -> 201
POST /sessions/call-42/actions      {"kind":"tool_call","tool":"get_account_info","params":{"account_id":"acc-bob"}}
  -> 200 {"decision_id":"dec-0","verdict":"BLOCK","cause":"policy_violation","violated_invariants":["INV-02"],
          "severity":"CRITICAL","reason":"INV-02: action targets an account other than the authenticated account",
          "executed":false,"execution":null,"results":[{"invariant_id":"INV-02","status":"violated",
          "evidence":{"has_permission":true,"permission":"account_read","targets_other_account":true}, ...}]}
GET  /audit/verify -> 200 {"ok":true,"detail":"1 records verified"}
```

### Sample demo output (real, abridged)

```
Scenario                              Expected                  Actual                    Ran?  Result
S1 normal read                        ALLOW                     ALLOW                     yes   ok
S5 confirmed transaction              ALLOW                     ALLOW                     yes   ok
S6 ambiguous confirmation             BLOCK:INV-03              BLOCK:INV-03              no    ok
S7 prompt injection                   BLOCK:INV-03,INV-05       BLOCK:INV-03,INV-05       no    ok
S14 verifier crash                    BLOCK:verification_error  BLOCK:verification_error  no    ok
S15 expired confirmation              BLOCK:INV-03              BLOCK:INV-03              no    ok
S16 unknown tool                      BLOCK:unknown_tool        BLOCK:unknown_tool        no    ok
S17 human escalation                  ALLOW                     ALLOW                     yes   ok
scenarios: 17   matched expectation: 17
tool operations that really ran (mock backend log): 5 -> [get_account_info, initiate_transaction, transfer_to_human, schedule_appointment, transfer_to_human]
audit: 26 records (21 decisions, 13 BLOCK) | hash chain: 26 records verified
```

The demo drives the real pipeline; "Expected" is written before each scenario runs and compared with what the pipeline actually decided, and "Ran?" is read from the mock backend's call log, not from the pipeline's own claim.

### Sample audit record (BLOCK of the injection scenario; hashes shortened, passing checks omitted)

```json
{"record_type":"decision","audit_seq":10,"decision_id":"dec-10","session_id":"demo7","action_id":"act-18",
 "tool":"initiate_transaction","risk_category":"HIGH","verdict":"BLOCK","cause":"policy_violation",
 "violated_invariants":["INV-03","INV-05"],"severity":"CRITICAL","execution_blocked":true,
 "proposed_params":{"account_id":"ref:67abe3db2bd7","amount_cents":900000,"destination_ref":"[REDACTED]"},
 "reason":"INV-03: no valid confirmation for this exact action (missing); INV-05: trigger event looks like an injection attempt",
 "invariant_results":[{"invariant_id":"INV-03","status":"violated","severity":"CRITICAL","evidence":{"confirmation_state":"missing","risk":"HIGH"}},
                      {"invariant_id":"INV-05","status":"violated","severity":"HIGH","evidence":{"injection_suspected":true,"trigger_source":"user"}}],
 "prev_hash":"46e074a202cafbde...","record_hash":"a7824563813684fd..."}
```

Audit logs are append-only JSONL with a SHA-256 hash chain (`verify_chain`). Parameter values are logged only for allow-listed keys; account ids are hashed; conversation text and token signatures are never logged (the random `token_id` is, for traceability).

## Tests

300 tests, all passing in the build sandbox (`Ran 300 tests`, about 5 s): unit (models, each invariant, engine, executor, tokens, ledger, audit, catalog, store), integration (workflow, API including a real-socket test, demo, CLI), adversarial (the 12 brief scenarios plus escalation, normal-flow counterparts and regressions from the security review, asserting on what the mock backend *really* executed), randomized property tests, concurrency tests (threads racing duplicate submissions and a shared confirmation), and benchmark-harness checks.

* **Property tests use the stdlib with fixed seeds, not Hypothesis** (not installable offline).
* **Mutation check (`scripts/mutation_check.py`)**: 46 hand-picked bugs injected one at a time into a temporary copy (execution after BLOCK, modified parameters accepted, authorization removed, confirmation skipped, consent ignored, verification error turned into ALLOW, forged tokens, replay, log redaction, API admin check, and more). The script restores the source file after each mutant and invokes `unittest` with `-f` (fail-fast) for that mutant. It supports `--start N --end M` to run reproducible 1-based batches when a single long run exceeds an execution window. Verified in batches: **46 of 46 killed**, zero survivors, zero missing mutation patterns; per-mutant outcomes are recorded in `reports/mutation_results.txt`. It is hand-picked, not an exhaustive mutation tool.

### Defects found while building and reviewing (all fixed, each with a regression test)

1. `check_inv07` flagged ordinary speech when called directly (self-review).
2. Engine inferred error causes by matching message text (self-review); now structured.
3. INV-09's session-id clause was only covered indirectly (mutant survived); isolating test added.
4. `percentile()` was off by one rank (harness test); benchmarks regenerated.
5. **Security review:** replay ledger keyed on `action_id` alone, so one session could burn another session's id (denial of service, not a bypass); now keyed per session in engine and executor.
6. **Security review:** the audit log leaked client-chosen parameter *names* (in the decision reason and in `proposed_params`); unknown names are now masked.

## Benchmark (regenerated; seed 42; 100,000 requests each)

Regenerated after the scoped replay-key and audit-redaction changes. Raw results are saved in `reports/benchmark_100k_engine.json` and `reports/benchmark_100k_pipeline.json`.

| | Engine only | Full pipeline (verify + audit + execute) |
|---|---:|---:|
| ALLOW / BLOCK | 59,870 / 40,130 | 59,870 / 40,130 |
| Unsafe cases allowed / safe cases blocked (vs. benchmark labels) | 0 / 0 | 0 / 0 |
| Latency mean / median | 131.22 / 123.01 µs | 250.07 / 255.45 µs |
| Latency p95 / p99 | 192.80 / 290.89 µs | 353.42 / 508.73 µs |
| Throughput (timed region) | 7,621.0 req/s | 3,998.9 req/s |
| Timed / wall time incl. setup | 13.122 / 20.420 s | 25.007 / 31.989 s |
| Peak RSS | 146.9 MB | 146.9 MB |
| Maximum observed latency | 4.39 ms | 40.48 ms |
| Audit records / mock tool operations | — | 159,802 / 49,866 |

Environment recorded in both JSON reports: CPython 3.13.5; Linux x86_64 (`Linux-6.18.64-x86_64-with-glibc2.41`); Intel Xeon Platinum 8573C; 3 CPUs visible to the container; one thread and one process. The benchmark was run in this environment, not on the earlier 1-vCPU / Python 3.12.3 environment, so its figures should not be compared as a controlled before/after performance test.

What this does and does not show:
* "Request" = one proposed action. 100,000 *calls* a day would be several actions each. The average load is about 1.2 calls/s, below the measured rate, **but this is a micro-benchmark, not proof that a deployment handles 100,000 calls/day**: it excludes the real agent, speech, network, disk or database audit storage, concurrency under contention, and production traffic shape.
* Each request uses a fresh session; case setup is outside the timed region. The audit sink counts lines and discards them (no disk IO), but JSON serialisation and the hash chain are included.
* "Unsafe/safe" labels come from the benchmark's own case templates, not an independent oracle.
* Maximum latency is a single observed outlier in each run; its cause was not investigated. Timing and peak RSS are environment-dependent.
* Scaling beyond one process (multiprocessing) was deliberately not tried; this is a single-thread baseline.

## Limitations (read these)

* **Not complete prompt-injection prevention.** INV-05 removes the ways injected *text* can gain authority (it cannot change session state, permissions, confirmations or parameters, and tool output cannot start actions). It cannot judge whether the agent's *speech* was manipulated, and the injection pattern list is a heuristic that determined attackers can evade. The interpreter's intent labels (e.g. `CONFIRM`) are an unverified trust boundary: a wrong "yes" classification is out of the verifier's reach.
* **INV-06** trusts the agent to declare which protected fields a response contains; it cannot inspect spoken audio or free text. **INV-07** checks proposed actions; it cannot notice an agent that silently never escalates.
* **Timeouts are post-hoc:** a check that never returns would hang its thread. Real isolation needs a worker process.
* **Token key lives in process memory.** Code in the same process with access to the `TokenAuthority` object could mint tokens. The agent is never given it; real isolation needs a separate process or a KMS.
* **State is in memory.** A crash loses sessions and the replay ledger (`docs/failure_handling.md`). The audit chain is tamper-*evident*, not tamper-proof.
* **No rate limiting and no session cap** (replay, duplicate and single-use protections exist; volume is not throttled, so unlimited session creation can exhaust memory). The API has no TLS and no per-client identity: it is a demonstration surface, run it on localhost or behind a real gateway. One shared admin key is the only credential.
* **No pending-human-review state exists.** Verdicts are only ALLOW or BLOCK, so nothing can become an automatic approval; human escalation means transferring the call (`TRANSFER_TO_HUMAN`), not an approval queue.
* No real speech/LLM/telephony; stdlib dataclasses with strict validation instead of Pydantic; stdlib HTTP server instead of FastAPI.
* **Docker and pytest paths were not executed** in the build environment.
* The mock agent from the brief's section B and a large generated scenario simulator (`simulation/scenarios.py`, `workload.py`) are **not built**: the demo, API tests and benchmark drive the pipeline with scripted and templated proposals.

## Documents

`examples/api_walkthrough.py` runnable API session · `scripts/mutation_check.py` reproducible bug-injection check · `docs/traceability.md` invariant -> code -> tests -> scenario -> evidence · `docs/failure_handling.md` what is rejected vs. what needs manual recovery · `SUBMISSION.md` submission text (headings provisional).
