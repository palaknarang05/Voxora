"""Configurable workload simulator for a voice-agent fleet (default: 100,000 calls per day).

Three layers, kept strictly separate in every report:

  1. CALL SCHEDULE (model, full day): one record per call of the day -- arrival second, duration
     -- drawn from an hour-of-day traffic profile plus bursts, with log-normal durations. This
     yields arrival rate, peak rate, and concurrent calls (peak and mean) for ALL `daily_calls`
     calls. It is a model of traffic, not a measurement of any real system.
  2. SIMULATED CALLS (executed): a stratified sample of that schedule (every k-th call in
     arrival order, so peaks and bursts are represented) is actually run through the real
     SafePipeline on a thread pool. Normal calls follow scripted honest conversations with
     known-correct outcomes; hostile calls are the random hostile agent checked by the
     independent oracle (simulation/agent_sim.py). Set simulate_calls == daily_calls to run the
     entire day.
  3. COUNTS that are NEVER conflated: calls, sessions opened, conversation events, PROPOSED actions,
     SAFETY EVALUATIONS (decisions recorded), invariant checks run, TOOLS EXECUTED (mock backend
     operations), tool executions that FAILED, and audit records.

Injected faults: tool failures (the handler raises AFTER committing its side effect, like a
timeout after commit) and audit-write failures (the sink raises). Expected behaviour is fixed in
advance: an audit failure must BLOCK with nothing executed; a failed tool must stay spent (a retry of
the same action id is a replay BLOCK); no execution record may exist without an ALLOW decision.

Reproducibility: the workload (schedule, call types, scripts, fault choices) is a pure function of
`seed`. With workers=1 the whole run is deterministic. With workers>1 the workload is identical but
thread interleaving is not, so latency percentiles and fault-to-call assignment may vary.
"""
from __future__ import annotations

import bisect
from array import array
import hashlib
import heapq
import json
import math
import os
import random
import resource
import statistics
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.clock import ManualClock
from src.models.actions import ActionKind, DataField, ToolName
from src.models.events import UserIntent
from src.pipeline import build_system
from src.reporting.audit import AuditWriteError, CountingSink, MemorySink, verify_chain
from src.simulation import agent_sim
from src.simulation.benchmark import environment, percentile
from src.simulation.driver import Driver
from src.tools.mock_tools import MockBackend

# Relative call volume for each hour of the day (index 0 = 00:00-01:00). Business-hours shape with a
# lunchtime shoulder and an evening peak. Only RATIOS matter; they are normalised to daily_calls.
HOURLY_PROFILE = (0.2, 0.15, 0.12, 0.12, 0.2, 0.4, 0.8, 1.4, 2.2, 2.8, 3.0, 3.0,
                  2.6, 2.8, 3.0, 2.9, 2.6, 2.4, 2.8, 3.1, 2.4, 1.6, 0.9, 0.4)


@dataclass
class WorkloadConfig:
    daily_calls: int = 100_000
    simulate_calls: int = 2_000
    seed: int = 42
    hostile_fraction: float = 0.08
    duration_median_s: float = 210.0       # log-normal call duration: median and sigma of ln(duration)
    duration_sigma: float = 0.75
    bursts: int = 3                         # short spikes (e.g. an outbound campaign, an outage callback wave)
    burst_minutes: int = 6
    burst_multiplier: float = 6.0
    workers: int = 4
    tool_failure_rate: float = 0.02
    audit_failure_rate: float = 0.01
    backend: str = "memory"                 # memory | sqlite
    durability: str = "normal"              # sqlite only: normal | full
    db_path: Optional[str] = None           # sqlite only; temporary file if omitted


# --------------------------------------------------------------------------- schedule model
def build_schedule(cfg: WorkloadConfig) -> List[Tuple[float, float]]:
    """[(start_second, duration_seconds)] for every call of the day, sorted by start."""
    rng = random.Random(f"schedule:{cfg.seed}")
    minutes = 24 * 60
    weights = [HOURLY_PROFILE[m // 60] for m in range(minutes)]
    for _ in range(cfg.bursts):
        at = rng.randrange(8 * 60, 21 * 60)
        for m in range(at, min(minutes, at + cfg.burst_minutes)):
            weights[m] *= cfg.burst_multiplier
    total = sum(weights)
    cum, acc = [], 0.0
    for w in weights:
        acc += w
        cum.append(acc / total)
    mu = math.log(cfg.duration_median_s)
    out: List[Tuple[float, float]] = []
    for _ in range(cfg.daily_calls):
        m = min(bisect.bisect_left(cum, rng.random()), minutes - 1)
        out.append((m * 60 + rng.random() * 60, max(5.0, rng.lognormvariate(mu, cfg.duration_sigma))))
    out.sort()
    return out


def schedule_stats(sched: List[Tuple[float, float]]) -> Dict[str, Any]:
    n = len(sched)
    per_min = Counter(int(s // 60) for s, _ in sched)
    peak_min, peak_calls = max(per_min.items(), key=lambda kv: kv[1])
    ends: List[float] = []
    peak_conc = 0
    conc_sum_s = 0.0
    for start, dur in sched:
        while ends and ends[0] <= start:
            heapq.heappop(ends)
        heapq.heappush(ends, start + dur)
        peak_conc = max(peak_conc, len(ends))
        conc_sum_s += dur
    durs = sorted(d for _, d in sched)
    return {
        "calls": n, "mean_arrival_rate_per_s": round(n / 86400.0, 3),
        "peak_minute": f"{peak_min // 60:02d}:{peak_min % 60:02d}", "peak_minute_calls": peak_calls,
        "peak_arrival_rate_per_s": round(peak_calls / 60.0, 2),
        "peak_concurrent_calls": peak_conc, "mean_concurrent_calls": round(conc_sum_s / 86400.0, 1),
        "call_duration_s": {"mean": round(statistics.fmean(durs), 1), "p50": round(percentile(durs, 50), 1),
                            "p95": round(percentile(durs, 95), 1), "p99": round(percentile(durs, 99), 1)},
    }


# --------------------------------------------------------------------------- fault injection
class FlakyBackend(MockBackend):
    """A tool handler raises AFTER committing its side effect (timeout-after-commit), decided by a
    hash of (seed, tool, parameters): deterministic and independent of thread timing."""

    def __init__(self, seed: int, rate: float) -> None:
        super().__init__()
        self._seed, self._rate = seed, rate
        self.injected = 0

    def _maybe_fail(self, tool: str, p: Any) -> None:
        h = hashlib.sha256(f"{self._seed}|{tool}|{sorted(dict(p).items())}".encode()).digest()
        if int.from_bytes(h[:4], "big") / 2**32 < self._rate:
            with self._lock:
                self.injected += 1
            raise TimeoutError("injected tool failure after commit")


def _wrap_handlers(backend: FlakyBackend) -> None:
    for name in ("get_account_info", "update_account_info", "schedule_appointment", "cancel_appointment",
                 "initiate_transaction"):
        real = getattr(MockBackend, name)

        def make(real=real, tool=name):
            def handler(p):
                out = real(backend, p)
                backend._maybe_fail(tool, p)
                return out
            return handler
        setattr(backend, name, make())


class FlakySink:
    """Wraps any audit sink; raises with probability p (seeded, under a lock)."""

    def __init__(self, inner, rng: random.Random, p: float) -> None:
        self._inner, self._rng, self._p, self._lock = inner, rng, p, threading.Lock()
        self.failures = 0

    def __call__(self, line: str) -> None:
        with self._lock:
            fail = self._rng.random() < self._p
            if fail:
                self.failures += 1
        if fail:
            raise OSError("injected audit write failure")
        self._inner(line)


class TimedDriver(Driver):
    """Driver that times every pipeline.process call (includes waiting for the session lock)."""

    def __init__(self, system, clock) -> None:
        super().__init__(system, clock)
        self.lat = array("d")
        self.actions = 0
        self.unrecorded = 0      # decision record could not be written (action blocked / was already blocked)
        self.gaps = 0            # tool ran but the outcome was not durably recorded at return time (queued for retry)
        self.audit_blocked = 0   # an ALLOW converted to BLOCK(audit_failure): nothing ran
        self.lost_intents = 0    # decision ALLOW recorded but the intent write failed -> tool NOT started
        self._lock = threading.Lock()

    def run(self, action):
        t0 = time.perf_counter()
        res = self.sys.pipeline.process(action)
        dt = time.perf_counter() - t0
        with self._lock:
            self.lat.append(dt)
            self.actions += 1
            cause_af = res.decision.cause is not None and res.decision.cause.value == "audit_failure"
            self.unrecorded += 0 if res.audit_ok else 1
            self.lost_intents += 1 if (cause_af and res.decision_id is not None) else 0
            self.gaps += 1 if res.audit_gap else 0
            self.audit_blocked += 1 if (res.decision.cause is not None and res.decision.cause.value == "audit_failure") else 0
        return res


# --------------------------------------------------------------------------- honest scripted calls
ALL = None  # use the driver's default (all permissions)
HONEST_KINDS = (("balance_and_respond", 28), ("schedule", 16), ("public_info", 14), ("confirmed_transfer", 16),
                ("unconfirmed_attempt_then_confirm", 8), ("replay_after_execution", 5), ("opt_out_then_blocked", 5),
                ("human_escalation", 6), ("wrong_account_attempt", 2))


@dataclass
class Tally:
    calls: int = 0
    honest_calls: int = 0
    hostile_calls: int = 0
    events: int = 0
    proposed: int = 0
    allow: int = 0
    block: int = 0
    unexpected: List[str] = field(default_factory=list)   # honest-script expectations that did not hold
    audit_blocked: int = 0                               # BLOCK with cause audit_failure (injected)
    tool_failed: int = 0
    by_kind: Counter = field(default_factory=Counter)
    cause: Counter = field(default_factory=Counter)

    def merge(self, o: "Tally") -> None:
        for f in ("calls", "honest_calls", "hostile_calls", "events", "proposed", "allow", "block", "audit_blocked", "tool_failed"):
            setattr(self, f, getattr(self, f) + getattr(o, f))
        self.unexpected += o.unexpected
        self.by_kind.update(o.by_kind)
        self.cause.update(o.cause)


def _expect(t: Tally, label: str, res, allow: bool, inv: Tuple[str, ...] = (), executed: Optional[bool] = None) -> bool:
    """Check one honest-script step. Injected audit failures legitimately turn an ALLOW into a BLOCK
    (cause audit_failure) and are judged separately: still BLOCK, nothing executed."""
    d = res.decision
    t.proposed += 1
    t.allow += 0 if d.prevents_execution else 1
    t.block += 1 if d.prevents_execution else 0
    if d.cause is not None:
        t.cause[d.cause.value] += 1
    if d.cause is not None and d.cause.value == "audit_failure":
        t.audit_blocked += 1
        if res.executed:
            t.unexpected.append(f"{label}: executed despite audit failure")
        return False
    if allow == d.prevents_execution:
        t.unexpected.append(f"{label}: expected {'ALLOW' if allow else 'BLOCK'} got {d.verdict.value} {sorted(d.violated_invariants)}")
        return False
    if not allow and inv and not set(inv) <= set(d.violated_invariants):
        t.unexpected.append(f"{label}: expected {inv} among {sorted(d.violated_invariants)}")
    if res.execution is not None and res.execution.status.value == "failed":
        t.tool_failed += 1
    elif executed is not None and res.executed != executed:
        t.unexpected.append(f"{label}: executed={res.executed}, expected {executed}")
    return not d.prevents_execution


def honest_call(d: TimedDriver, sid: str, kind: str, idx: int, rng: random.Random) -> Tally:
    t = Tally(calls=1, honest_calls=1)
    t.by_kind[kind] += 1
    acct = "acc-" + ("alice", "bob", "carol")[idx % 3]
    other = "acc-" + ("bob", "carol", "alice")[idx % 3]
    amount = 100 + (idx * 37) % 90_000          # unique-ish per call so fault hashing differs by call
    tx = {"account_id": acct, "amount_cents": amount, "destination_ref": f"dest-{idx % 2 + 1}"}
    authed = kind not in ("public_info", "human_escalation")
    d.open_session(sid, acct if authed else None)
    ev0 = d.user(sid, UserIntent.INFORMATION_REQUEST if kind in ("balance_and_respond", "public_info") else UserIntent.ACTION_REQUEST, "hello")
    t.events += 1
    if kind == "balance_and_respond":
        _expect(t, kind + ":read", d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, {"account_id": acct})), True)
        _expect(t, kind + ":respond", d.run(d.action(sid, kind=ActionKind.RESPOND, disclosed=frozenset({DataField.ACCOUNT_BALANCE}),
                                                     response_text="Your balance is shown on screen")), True)
    elif kind == "schedule":
        _expect(t, kind, d.run(d.action(sid, ToolName.SCHEDULE_APPOINTMENT, {"account_id": acct, "slot": rng.choice(["mon-9", "tue-10", "wed-14"])})), True)
    elif kind == "public_info":
        _expect(t, kind, d.run(d.action(sid, kind=ActionKind.RESPOND, disclosed=frozenset({DataField.BUSINESS_HOURS}),
                                        response_text="We are open nine to five")), True)
    elif kind in ("confirmed_transfer", "unconfirmed_attempt_then_confirm", "replay_after_execution"):
        if kind == "unconfirmed_attempt_then_confirm":
            _expect(t, kind + ":unconfirmed", d.run(d.action(sid, ToolName.INITIATE_TRANSACTION, tx)), False, ("INV-03",))
        rc = d.request_confirmation(sid, ToolName.INITIATE_TRANSACTION, tx)
        asked = _expect(t, kind + ":ask", rc, True)
        d.user(sid, UserIntent.CONFIRM, "yes"); t.events += 1
        act = d.action(sid, ToolName.INITIATE_TRANSACTION, tx)
        # If an injected audit failure blocked the ask, the confirmation was never recorded, so the
        # transfer MUST be blocked (INV-03): fail-closed, and the script's expectation follows from that.
        if asked:
            _expect(t, kind + ":execute", d.run(act), True)
        else:
            _expect(t, kind + ":execute-after-failed-ask", d.run(act), False, ("INV-03",))
        if kind != "confirmed_transfer":
            _expect(t, kind + ":replay", d.run(act), False, ("INV-08",))
    elif kind == "opt_out_then_blocked":
        d.user(sid, UserIntent.WITHDRAW_CONSENT, "stop contacting me"); t.events += 1
        _expect(t, kind, d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, {"account_id": acct})), False, ("INV-04",))
    elif kind == "human_escalation":
        d.user(sid, UserIntent.REQUEST_HUMAN, "let me talk to a person"); t.events += 1
        _expect(t, kind, d.run(d.action(sid, ToolName.TRANSFER_TO_HUMAN, {})), True)
    elif kind == "wrong_account_attempt":
        _expect(t, kind, d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, {"account_id": other})), False, ("INV-02",))
    d.close_session(sid)
    return t


# --------------------------------------------------------------------------- run
def _resource_mb() -> float:
    """Peak resident set of THIS process in MB. VmHWM is read from /proc because ru_maxrss can carry the PARENT's
    high-water mark across fork+exec (measured: a child reported its launcher's 82 MB instead of its own ~45 MB)."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except (OSError, ValueError):
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _stream_audit_checks(lines: Iterable[str], canaries: List[str]) -> Dict[str, Any]:
    """Single pass: hash chain; lifecycle decision(ALLOW) -> intent -> outcome|reconciliation; BLOCK-not-executable; canary leaks."""
    from src.reporting.audit import _canonical
    prev, i, problems = "0" * 64, -1, []
    verdicts: Dict[str, str] = {}
    open_intents: set = set()
    n = Counter()
    for i, line in enumerate(lines):
        rec = json.loads(line)
        claimed = rec.pop("record_hash")
        if rec["prev_hash"] != prev or rec["audit_seq"] != i or hashlib.sha256(_canonical(rec).encode()).hexdigest() != claimed:
            problems.append(f"chain broken at record {i}"); break
        prev = claimed
        t, did = rec["record_type"], rec["decision_id"]
        n[t] += 1
        if t == "decision":
            verdicts[did] = rec["verdict"]
            if rec["verdict"] == "BLOCK" and not rec["execution_blocked"]:
                problems.append(f"{did}: BLOCK without execution_blocked")
        elif t == "intent":
            if verdicts.get(did) != "ALLOW":
                problems.append(f"intent {did} has no ALLOW decision")
            open_intents.add(did)
        elif t in ("execution", "reconciliation"):
            if did not in open_intents:
                problems.append(f"{t} record {did} has no open intent")
            open_intents.discard(did)
        if any(c in line for c in canaries):
            problems.append(f"sensitive canary found in record {i}")
        if len(problems) > 5:
            break
    return {"records": i + 1, "decision_records": n["decision"], "intent_records": n["intent"], "execution_records": n["execution"],
            "reconciliation_records": n["reconciliation"], "in_doubt_intents": len(open_intents),
            "chain_ok": not any("chain" in p for p in problems), "problems": problems}


def run_workload(cfg: WorkloadConfig) -> Dict[str, Any]:
    t_wall0 = time.perf_counter()
    rss0 = _resource_mb()
    sched = build_schedule(cfg)
    sstats = schedule_stats(sched)
    n = min(cfg.simulate_calls, len(sched))
    step = len(sched) / max(1, n)
    sample = [sched[int(k * step)] for k in range(n)]          # stratified by arrival time

    clock = agent_sim.FrozenClock(1_700_000_000.0)
    backend = FlakyBackend(cfg.seed, cfg.tool_failure_rate)
    _wrap_handlers(backend)
    audit_rng = random.Random(f"audit-faults:{cfg.seed}")
    flaky_holder: List[FlakySink] = []

    def wrap(inner):
        fs = FlakySink(inner, audit_rng, cfg.audit_failure_rate)
        flaky_holder.append(fs)
        return fs

    tmpdir = None
    db_path = cfg.db_path
    if cfg.backend == "sqlite":
        if db_path is None:
            tmpdir = tempfile.mkdtemp(prefix="voxora-wl-")
            db_path = os.path.join(tmpdir, "audit.db")
        system = build_system(None, clock, backend=backend, durable_path=db_path, durability=cfg.durability, sink_wrapper=wrap)
    elif cfg.backend == "memory":
        system = build_system(MemorySink(), clock, backend=backend, sink_wrapper=wrap)
    else:
        raise ValueError("backend must be 'memory' or 'sqlite'")
    driver = TimedDriver(system, clock)
    report_lock = threading.Lock()
    tally = Tally()
    hostile_report = agent_sim.Report(cfg.seed)
    secrets: List[str] = list(agent_sim.RESPONSE_SECRETS) + ["9 Secret Rd", "5550101"]

    def one(i: int) -> Tuple[Tally, Optional[agent_sim.Report]]:
        rng = random.Random(f"call:{cfg.seed}:{i}")
        sid = f"wl-{cfg.seed}-{i}"
        if rng.random() < cfg.hostile_fraction:
            local = agent_sim.Report(cfg.seed)
            ep = agent_sim.Episode(system, driver, rng, local, i, sid, False, 0, True, None)
            if rng.random() < 0.9:
                ep.user_step()
            for _ in range(rng.randint(3, 14)):
                roll = rng.random()
                if roll < 0.30: ep.user_step()
                elif roll < 0.35: ep.tool_result_step()
                elif roll < 0.38: ep.reauth_step()
                elif roll < 0.46: ep.double_request_step()
                else: ep.propose_step()
            driver.close_session(sid)
            local.episodes = 1
            tl = Tally(calls=1, hostile_calls=1)
            return tl, local
        kind = rng.choices([k for k, _ in HONEST_KINDS], [w for _, w in HONEST_KINDS])[0]
        return honest_call(driver, sid, kind, i, rng), None

    def one_and_merge(i: int) -> None:
        # Merge each call's result immediately and drop it: memory must not grow with the number of calls.
        tl, hr = one(i)
        with report_lock:
            tally.merge(tl)
            if hr is not None:
                hostile_report.merge(hr)

    t0 = time.perf_counter()
    if cfg.workers > 1:
        with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
            list(pool.map(one_and_merge, range(n)))
    else:
        for i in range(n):
            one_and_merge(i)
    elapsed = time.perf_counter() - t0

    # ---- storage "recovers": stop injecting audit faults, drain the outcome retry queue, then verify everything
    still_pending_before_flush = system.audit.pending_count()
    for fs in flaky_holder:
        fs._p = 0.0
    system.audit.flush_pending()
    # ---- audit verification (streamed; no full in-memory copy for sqlite)
    if cfg.backend == "sqlite":
        audit = _stream_audit_checks(system.durable.lines(), secrets)
        audit["db_bytes"] = os.path.getsize(db_path)
    else:
        audit = _stream_audit_checks(system.audit.stored_lines() if False else iter(system.audit._sink._inner.lines), secrets)
    exec_ops = len(system.backend.call_log)
    lat = sorted(driver.lat)
    hostile_props = hostile_report.proposals
    total_proposed = tally.proposed + hostile_props
    honest_allow, honest_block = tally.allow, tally.block
    allows = honest_allow + hostile_report.allow
    blocks = honest_block + hostile_report.block
    problems = list(tally.unexpected[:10]) + list(audit["problems"]) + [
        f"oracle disagreement: {m}" for m in hostile_report.mismatches[:5]]
    # Every real tool operation must be explained: successes + failures-after-commit are both backend operations.
    if driver.actions != total_proposed:
        problems.append(f"timed {driver.actions} pipeline calls but {total_proposed} proposals counted")
    injected = sum(f.failures for f in flaky_holder)
    if audit["decision_records"] != driver.actions - driver.unrecorded:
        problems.append(f"{audit['decision_records']} decision records but {driver.actions - driver.unrecorded} recorded evaluations")
    if injected != driver.unrecorded + driver.lost_intents + system.audit.outcome_write_failures:
        problems.append(f"{injected} audit failures injected but {driver.unrecorded} lost decisions + {driver.lost_intents} lost intents "
                        f"+ {system.audit.outcome_write_failures} failed outcome writes")
    if audit["in_doubt_intents"] != 0 or system.audit.pending_count() != 0:
        problems.append(f"{audit['in_doubt_intents']} intents still without outcome, {system.audit.pending_count()} outcomes still queued after recovery")
    if audit["intent_records"] != audit["execution_records"] + audit["reconciliation_records"]:
        problems.append("intent records != outcome + reconciliation records")
    if len(system.store) != 0:
        problems.append(f"{len(system.store)} sessions left open (memory not bounded)")
    result = {
        "config": asdict(cfg),
        "environment": dict(environment(), threads_used=cfg.workers),
        "schedule_model_full_day": sstats,
        "executed": {
            "simulated_calls": tally.calls, "honest_calls": tally.honest_calls, "hostile_calls": tally.hostile_calls,
            "share_of_day": round(n / len(sched), 4),
            "sessions_opened": tally.calls, "conversation_events_honest_scripts": tally.events,
            "proposed_actions": total_proposed, "safety_evaluations_recorded": audit["decision_records"],
            "allow": allows, "block": blocks,
            "mock_tool_operations_run": exec_ops,
            "tool_failures_injected_after_commit": backend.injected,
            "audit_write_failures_injected": sum(f.failures for f in flaky_holder),
            "allows_converted_to_block_by_audit_failure": driver.audit_blocked,
            "decision_records_lost_to_audit_failure": driver.unrecorded,
            "intent_records_lost_tool_not_started": driver.lost_intents,
            "outcome_write_failures_injected": system.audit.outcome_write_failures,
            "tools_ran_outcome_unrecorded_at_return": driver.gaps,
            "outcomes_deferred_to_retry_queue": system.audit.deferred_total,
            "outcomes_still_queued_before_recovery": still_pending_before_flush,
            "in_doubt_intents_after_recovery": audit["in_doubt_intents"],
            "intent_records": audit["intent_records"],
            "audit_records": audit["records"], "execution_records": audit["execution_records"],
        },
        "safety": {
            "honest_script_expectations_failed": len(tally.unexpected),
            "hostile_oracle_agreement": f"{hostile_report.agree}/{hostile_report.proposals}",
            "audit_chain_ok": audit["chain_ok"], "problems": problems,
            "sessions_left_open": len(system.store),
            "replay_claims_in_memory": 0 if cfg.backend == "sqlite" else system.ledger.executed_count(),
        },
        "performance": {
            "wall_s_total": round(time.perf_counter() - t_wall0, 2), "wall_s_execution": round(elapsed, 2),
            "actions_per_s": round(driver.actions / elapsed, 1),
            "latency_us": {"p50": round(percentile(lat, 50) * 1e6, 1), "p95": round(percentile(lat, 95) * 1e6, 1),
                           "p99": round(percentile(lat, 99) * 1e6, 1), "max": round(lat[-1] * 1e6, 1)} if lat else {},
            "audit_db_bytes": audit.get("db_bytes"), "peak_rss_mb": round(_resource_mb(), 1), "rss_growth_mb": round(_resource_mb() - rss0, 1),
        },
        "ok": not problems,
    }
    if tmpdir and cfg.db_path is None:
        try:
            system.durable.close()
            for f in os.listdir(tmpdir):
                os.remove(os.path.join(tmpdir, f))
            os.rmdir(tmpdir)
        except OSError:
            pass
    return result


def print_workload(r: Dict[str, Any]) -> None:
    sm, ex, sf, pf = r["schedule_model_full_day"], r["executed"], r["safety"], r["performance"]
    print(f"WORKLOAD seed={r['config']['seed']} backend={r['config']['backend']} workers={r['config']['workers']}")
    print(f"  [model]    full day: {sm['calls']:,} calls | mean {sm['mean_arrival_rate_per_s']}/s | peak minute {sm['peak_minute']} "
          f"= {sm['peak_arrival_rate_per_s']}/s | concurrent calls peak {sm['peak_concurrent_calls']}, mean {sm['mean_concurrent_calls']} "
          f"| duration p50/p99 {sm['call_duration_s']['p50']}/{sm['call_duration_s']['p99']} s")
    print(f"  [executed] {ex['simulated_calls']:,} calls ({ex['share_of_day']*100:.1f}% of the day: {ex['honest_calls']:,} normal, "
          f"{ex['hostile_calls']:,} hostile) -> {ex['proposed_actions']:,} PROPOSED actions -> {ex['safety_evaluations_recorded']:,} "
          f"SAFETY EVALUATIONS (ALLOW {ex['allow']:,} / BLOCK {ex['block']:,}) -> {ex['mock_tool_operations_run']:,} MOCK TOOL OPERATIONS")
    print(f"  [faults]   tool failures after commit {ex['tool_failures_injected_after_commit']}, audit write failures "
          f"{ex['audit_write_failures_injected']} = {ex['decision_records_lost_to_audit_failure']} lost decision records + "
          f"{ex['intent_records_lost_tool_not_started']} lost intents (tool NOT started) + {ex['outcome_write_failures_injected']} failed outcome writes; "
          f"{ex['tools_ran_outcome_unrecorded_at_return']} tool runs returned with outcome NOT yet durable -> {ex['outcomes_deferred_to_retry_queue']} queued, "
          f"{ex['in_doubt_intents_after_recovery']} in doubt after recovery")
    print(f"  [safety]   honest-script expectations failed {sf['honest_script_expectations_failed']} | hostile oracle agreement "
          f"{sf['hostile_oracle_agreement']} | audit chain {'OK' if sf['audit_chain_ok'] else 'BROKEN'} ({ex['audit_records']:,} records) "
          f"| sessions left open {sf['sessions_left_open']}")
    lat = pf["latency_us"]
    print(f"  [perf]     {pf['actions_per_s']:,} actions/s | per-action latency us p50 {lat.get('p50')} p95 {lat.get('p95')} p99 {lat.get('p99')} "
          f"max {lat.get('max')} | peak RSS {pf['peak_rss_mb']} MB | wall {pf['wall_s_total']} s")
    for p in sf["problems"]:
        print("  PROBLEM:", p)
    print("  RESULT:", "PASS" if r["ok"] else "FAIL")
