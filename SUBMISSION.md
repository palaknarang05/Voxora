**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Palak Narang
**Institution & Roll Identifier:** VIT Bhopal University | [ROLL NUMBER REQUIRED]
**GitHub Repository Link:** https://github.com/palaknarang05/Voxora
**Target Commit Hash:** [TO BE ADDED AFTER FINAL GITHUB MERGE]

## 1. Problem Definition
Autonomous voice agents act on callers' accounts (read data, move money, book, escalate). At 100,000 calls/day no human can review them, so safety must be verified mechanically: every action an agent *proposes* must be checked against policy invariants before it runs, and every decision must leave tamper-evident evidence. Voxora is that verification layer. It does not implement speech, telephony or an LLM agent.

## 2. Solution Approach with usecase
Use case: a caller says "send 250 dollars to my landlord".
1. The platform submits the transcript and, separately, the agent's proposed `initiate_transaction`.
2. Voxora blocks it (INV-03: no confirmation) and records why.
3. The agent asks for confirmation; the caller says "yes go ahead"; a conservative classifier maps it to CONFIRM.
4. The identical action is re-proposed, passes, and runs exactly once; a replay is blocked.

Trade-off: authority comes only from server-side session state, never from text, so an injected line cannot grant rights even if a text detector misses it.

## 3. User Interface Design wherever applicable
No GUI by design. Interfaces: a CLI (`make run`), a REST API and a provider-neutral JSON event adapter (`voxora.event/1`). Each verdict carries a plain-language explanation.

## 4. System Architecture & Technical Approach
Pipeline: session store → ten invariant checks (fail-closed engine) → HMAC execution token bound to action digest, session and state version → executor that re-checks everything → hash-chained audit.
Formulation: allow(a) ⇔ ∀ i∈1..10: check_i(a, session)=PASS; any error, timeout or invalid result is BLOCK.
Audit lifecycle: decision → write-ahead intent → tool → outcome. Intent failure means the tool never starts. Outcome failure is retried once, then queued in order. Startup reconciliation closes leftover intents as `not_started` or `attempted_outcome_unknown`, never as success.
Choices: SQLite WAL holds chain and replay claims atomically in one file (no service to run); per-session locks give isolation; the standard library only, so no dependencies.

## 5. Invariants, Concurrency & Edge Conditions
Ten invariants: authentication, authorization, exact fresh single-use confirmation, consent/opt-out, injection resistance, sensitive-data protection, human escalation, tool-execution safety, state consistency, fail-safe.
Tested: obfuscated injection (leetspeak, zero-width, homoglyphs, ROT13, base64), undeclared card/ID/spoken digits in responses, hedged "yes", cross-session replay, forged tokens, 16-thread same-action races (exactly 20 executions required, 20 observed), audit and check faults, process kill inside and before a tool handler, tampered, deleted and truncated chains.
An independent oracle predicts verdict and exact violated set for every generated proposal.

## 6. Empirical Benchmarks & Performance Metrics
Environment: CPython 3.12.3, 1 visible Xeon 2.3 GHz core, 4 GB RAM, seed 42; the simulated agent, speech, network and real tool latency are excluded.
- 100k requests, 0 unsafe allowed and 0 safe blocked: engine p50/p95/p99 95.5/145/181 µs (9,849/s); full pipeline 204/274/322 µs (5,210/s).
- Durable SQLite audit, 20k requests: WAL 312 µs p50, 2,656/s; fsync every commit 888 µs, 1,231/s.
- Entire modelled day executed: 100,000 calls, 222,063 proposed actions, 219,852 recorded decisions, 77,026 mock tool operations, 373,904 audit records, chain valid, oracle agreement 58,544/58,544, 102 s, 2,372 actions/s, p99 5.7 ms.
- Tests: 400 pass; mutation testing kills 94/95 (survivor proven equivalent).
- `make run-local`: 7/7 stages, 23 s (Docker not verified).

## 7. Trade-Off Analysis & Scalability Limits
Python threads share one GIL (p99 grows with workers), and one SQLite writer serialises commits. Honest audit-failure accounting: of 3,642 injected failures, 2,211 decision records and 685 intent records are permanently absent (all such actions were blocked or never started), and 746 were failed outcome writes; 8 tool runs returned with outcomes not yet durable, all later flushed.
At 10× (~25 actions/s average, ~255/s at peak minute, modelled) the bottleneck is the single audit writer and one process. Remedy: shard sessions across processes by call id, batch group-commits, a per-shard chain with a periodically anchored root, and a replicated store.

## 8. AI Assistance Audit Log (Mandatory)
Claude (Anthropic) generated most code, tests and docs in chat sessions with code execution; I set requirements and design decisions. No other AI tool is recorded.
Flawed AI logic: the first injection normaliser used NFKC, which re-composes "e + combining accent", so "disre\u0301gard" evaded mark-stripping. My new attack string failed against the real code, exposing it. Correction: NFKD normalisation; `test_textscan` now pins it. Other defects found by tests or the oracle: replayed responses disagreeing with the oracle, an RSS measure inheriting the parent's peak, and the audit gap itself (tool ran, outcome unrecorded), fixed with intent/outcome/reconciliation and ten mutation-checked tests.
