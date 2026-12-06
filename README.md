# Voxora — AI Voice Agent Safety & Invariant Verification

Yubi Engineering Campus Challenge, **Problem 4**. Voxora is a verification layer that sits between an autonomous voice agent and the tools it
can call. The agent only *proposes* actions; Voxora checks each one against ten safety invariants, executes it only if every check passes, and
writes a tamper-evident audit trail. Scale target: 100,000 calls/day.

**What this is not:** there is no speech recognition, speech synthesis, telephony or LLM agent here, and no vendor integration. Tools are
in-memory mocks. A provider-neutral event adapter lets an external platform submit structured events; that is an interface, not an integration.

## One command
```bash
make run          # docker build + run the whole demonstration inside the container (needs Docker)
make run-local    # the same stages without Docker (Python 3.12, standard library only)
```
`make run-local` was run on the final code: 7/7 stages passed in **23.4 s** (1 CPU). `make run` (Docker) is **NOT VERIFIED**: no Docker
was available where this was built, so the image has never been built or run. Exit code is non-zero if any stage fails (checked by breaking INV-03 on purpose: the run failed).

Stages: scripted demo (17 scenarios) · invariant/adversarial tests · generated hostile agent vs independent oracle (+ audit/check faults, 8- and 16-thread races) ·
100k-calls/day workload sample (memory and durable SQLite) · crash recovery (writer killed with `os._exit`) · event adapter · benchmark.

## Setup and dependencies
No third-party runtime dependencies (verified from imports: `sqlite3, hashlib, hmac, threading, http.server, unicodedata, ...`). Python is pinned to 3.12 (`pyproject.toml`
`requires-python`, Dockerfile `python:3.12.3-slim`). The base image is pinned by **tag, not digest** (the registry was unreachable when this was built).
`requirements-dev.txt` pins optional pytest (not run; tests use `unittest`).
```bash
make test         # python -m unittest discover -s tests -t .      (400 tests)
make mutation     # 95 hand-written mutants, several minutes (run with --start/--end in batches)
make bench        # scripts/benchmark_suite.py --requests 20000 --repeats 3
python -m src.main --workload 2000 --workers 4              # daily-traffic simulation
python -m src.main --generate 3000 --seed 1                 # hostile agent vs oracle
python -m src.main --serve                                  # REST API on 127.0.0.1:8080 (no TLS, no rate limiting)
python examples/adapter_example.py                          # runnable adapter walkthrough
```

## Architecture
```
proposed action ─► session store (per-session lock) ─► 10 invariant checks (fail-closed engine)
      ─► decision record ─► [ALLOW + tool call] intent record ─► executor (re-checks everything, HMAC token, single-use claims)
      ─► mock tool ─► outcome record          audit = SHA-256 hash chain (memory / JSONL / SQLite WAL)
```
Invariants: INV-01 authentication · 02 authorization/account isolation · 03 exact, fresh, single-use confirmation · 04 consent/opt-out · 05 prompt-injection
resistance · 06 sensitive-data protection · 07 human escalation · 08 tool-execution safety (token, replay) · 09 state consistency · 10 fail-safe.
Authority comes from server-side session state only. Text (user, agent or tool) is never a source of authority; an injection detector is a secondary signal
(`src/safety/textscan.py`: Unicode, zero-width, homoglyph, leetspeak, spaced letters, ROT13, base64/hex; paraphrases are *not* detected).
INV-06 checks declared disclosures and scans response text for undeclared cards (Luhn), ids, long/spoken digit runs, e-mail and dates of birth; response text is never logged.

### Audit lifecycle and recovery
`decision(ALLOW) → intent → tool → outcome`. Intent is written **before** the tool may start; if it cannot be written the tool does not run and the action id stays spent.
A failed outcome write is retried once, then queued (bounded, ordered) and the result reports `audit_gap=true, outcome_recorded=false`. On startup a durable system
closes any intent without an outcome with a `reconciliation` record (`not_started` / `attempted_outcome_unknown`), never as success. SQLite store: chain verified on open
(corruption refuses to open), replay claims are unique rows that survive restarts. Details and every failure mode: `docs/failure_handling.md`; invariant → code → test map: `docs/traceability.md`.

### API and adapter
REST: `GET /health`, `POST /sessions`, `/sessions/{id}/authenticate` (admin key), `/sessions/{id}/events`, `/sessions/{id}/actions`, `DELETE /sessions/{id}`, `GET /audit/{decision_id}`, `/audit/verify`, `/decisions`, plus `POST /adapter/events` and
`POST /adapter/calls/{call_id}/authenticate` (admin key). Adapter schema `voxora.event/1`: `call.started`, `transcript.final`, `action.proposed`, `call.ended`.
Authentication is never accepted from a payload; speakers other than caller/agent/tool are refused; provider "confirm" is honoured only if the adapter's conservative classifier agrees;
duplicate and out-of-order events are rejected. See `examples/adapter_example.py`.

## Workload methodology (`src/simulation/workload.py`)
The full day (100,000 calls) is *modelled*: hourly traffic profile, 3 bursts (6×), log-normal durations (median 210 s), giving arrival rate and concurrent calls for all calls.
A stratified sample (or all 100,000 with `python scripts/benchmark_suite.py --full-day`) is *executed* through the real pipeline: 92% scripted normal calls with fixed expected outcomes, 8% hostile calls checked by an independent oracle,
injected tool failures (after commit, 2%) and audit write failures (1%). Reports keep separate counts of calls, proposed actions, safety evaluations (recorded decisions) and mock tool operations.

## Verified results (final code, CPython 3.12.3, 1 visible Xeon 2.3 GHz core, 4 GB RAM, seed 42)
| Check | Result |
|---|---|
| Unit/integration/adversarial tests | 400 / 400 pass |
| Mutation testing | 94 / 95 killed; survivor is an equivalent mutant (fuzz-documented). Generated runs alone catch 43 / 95 |
| Oracle agreement (3000 episodes, seeds 1–3) | 16,419/16,419 · 16,811/16,811 · 16,525/16,525 |
| With audit faults / check faults / 8 threads | 8,288/8,288 · 8,075/8,075 · 11,261/11,261; every faulted proposal blocked, nothing ran |
| Same-action race (16 threads) | executed exactly 20 times, as required |
| Engine, 100k requests | p50/p95/p99 95.5/145/181 µs, 9,849/s, 0 unsafe allowed, 0 safe blocked |
| Full pipeline, 100k requests | 204/274/322 µs, 5,210/s |
| Durable SQLite, 20k requests | WAL (`synchronous=NORMAL`): p50 312 µs, 2,656/s, p99 5.9 ms · fsync every commit: p50 888 µs, 1,231/s |
| **Full day executed (100,000 calls, SQLite WAL)** | 222,063 proposed · 219,852 recorded decisions · 77,026 mock tool operations · 373,904 audit records · chain valid · oracle 58,544/58,544 · 102 s · 2,372 actions/s · p99 5.7 ms · peak RSS 95 MB |
| Concurrency (4,000 calls, 1 core) | throughput flat (~3.3–3.8k/s) but p99 rises 0.4 → 20 ms from 1 to 8 threads: GIL queueing, not speed-up |
| Memory | 48 MB after 2,000 calls vs 54 MB after 8,000 (separate processes) |

### What the full-day failure counts mean (3,642 injected audit write failures)
* **2,211 decision records permanently lost** — the proposal was blocked (`audit_failure`) and no record exists; never recovered.
* **685 intent records lost** — the decision was recorded as ALLOW but the tool **never started** (an ALLOW with no intent). Not recovered; not harmless evidence-wise.
* **746 failed outcome write attempts** — most were fixed by the immediate retry; **8** tool runs returned with `outcome_recorded=false` and were queued; all 8 were flushed when storage recovered (0 in doubt afterwards).
* The identity 3,642 = 2,211 + 685 + 746 is asserted by the workload run itself.

Capacity projection (a model, not a measurement of a deployment): 220,700 actions/day, ≈2.6/s average, ≈25.5/s in the peak minute, versus ≈2,240/s measured single-process durable capacity.

## Limitations and bottlenecks
* One process, one GIL, one SQLite writer. At 10× (≈25/s average, ≈255/s peak minute) the audit writer and tail latency under bursts are the first limits; remedy: shard sessions by call id across processes, group-commit, per-shard chains with an anchored root.
* Sessions and the token key are in memory; a restart loses sessions (audit chain and replay claims survive).
* INV-05 misses paraphrased injection; INV-06 misses undeclared free-form facts; INV-07 cannot detect an agent that never escalates.
* Check timeouts are post-hoc. No TLS, authentication of the API beyond one admin key, or rate limiting.
* The oracle and the checks encode the same written policy; the generator is hostile but synthetic.
* Docker image build/run, registry digest pinning, and pytest were **not verified**.
