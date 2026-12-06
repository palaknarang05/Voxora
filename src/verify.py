"""`make run` entry point: builds nothing, runs the whole demonstration and checks the essential invariants.

Every stage prints PASS/FAIL with what was measured. Any failed stage makes the process exit 1,
so CI / an evaluator can trust the exit code. Designed to finish well inside 3 minutes (see README
for the measured duration). Reports are written to reports/.

Stages
  1 scripted demo          17 scenarios with hand-written expectations + tamper experiments
  2 invariant test subset  unit/invariant + adversarial + regression tests (full suite: `make test`)
  3 generated hostile agent independent oracle predicts verdict AND violated invariants; plus faults and races
  4 daily workload         100,000-call day modelled; a stratified sample executed (memory + durable SQLite)
  5 crash recovery         a writer process is killed mid-stream; chain verifies, replay ids stay spent
  6 event adapter          provider-neutral JSON events through the same pipeline
  7 benchmark              engine + pipeline latency/throughput with zero unsafe cases allowed
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from typing import Callable, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS = os.path.join(ROOT, "reports")
SEED = int(os.environ.get("VOXORA_SEED", "42"))
SCALE = float(os.environ.get("VOXORA_SCALE", "1.0"))   # shrink/grow the stages (CI smoke: 0.2)
results: List[Tuple[str, bool, str, float]] = []


def stage(name: str):
    def deco(fn: Callable[[], str]):
        def run():
            t0 = time.perf_counter()
            try:
                detail = fn()
                ok = True
            except AssertionError as exc:
                ok, detail = False, f"ASSERTION: {exc}"
            except Exception as exc:  # a crashing stage is a failed stage
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            dt = time.perf_counter() - t0
            results.append((name, ok, detail, dt))
            print(f"[{'PASS' if ok else 'FAIL'}] {name:<26} {dt:6.1f}s  {detail}", flush=True)
        return run
    return deco


def n(x: int) -> int:
    return max(10, int(x * SCALE))


@stage("1 scripted demo")
def s1() -> str:
    from src.demo import run_demo
    os.makedirs(REPORTS, exist_ok=True)
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = run_demo(os.path.join(REPORTS, "demo_audit.jsonl"))
    out = buf.getvalue()
    assert rc == 0, "demo reported a mismatch"
    assert "matched expectation: 17" in out, "not all 17 scenarios matched"
    return "17/17 scenarios matched; audit chain verified; tamper experiments ran"


@stage("2 invariant tests")
def s2() -> str:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for mod in ("tests.unit.test_invariants", "tests.unit.test_engine", "tests.unit.test_executor",
                "tests.unit.test_confirmation_binding_regression", "tests.adversarial.test_adversarial",
                "tests.unit.test_textscan", "tests.unit.test_sqlite_store", "tests.integration.test_execution_lifecycle"):
        suite.addTests(loader.loadTestsFromName(mod))
    res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    assert res.wasSuccessful(), f"{len(res.failures)} failures, {len(res.errors)} errors"
    return f"{res.testsRun} tests passed (full suite: make test)"


@stage("3 generated hostile agent")
def s3() -> str:
    from src.simulation.agent_sim import race_checks, run_generated
    base = run_generated(n(1500), SEED)
    assert base.ok, f"oracle disagreement: {base.mismatches[:1]}"
    f_audit = run_generated(n(400), SEED + 1, fault="audit")
    f_checks = run_generated(n(400), SEED + 2, fault="checks")
    conc = run_generated(n(500), SEED + 3, workers=8)
    for nm, r in (("audit-fault", f_audit), ("check-fault", f_checks), ("8-thread", conc)):
        assert r.ok, f"{nm} run failed: {(r.mismatches or r.audit_problems)[:1]}"
    races = race_checks(threads=16, rounds=max(3, int(20 * SCALE)))
    assert races.ok, f"race problems: {races.race_problems[:2]}"
    return (f"oracle agreement {base.agree}/{base.proposals} ({len(base.by_invariant)}/10 invariants fired); "
            f"fault-injected, 8-thread and 16-thread race runs all clean")


@stage("4 daily workload")
def s4() -> str:
    from src.simulation.workload import WorkloadConfig, run_workload
    os.makedirs(REPORTS, exist_ok=True)
    a = run_workload(WorkloadConfig(simulate_calls=n(2000), seed=SEED, workers=4, backend="memory"))
    b = run_workload(WorkloadConfig(simulate_calls=n(1000), seed=SEED, workers=1, backend="sqlite", durability="normal"))
    json.dump({"memory_4_workers": a, "sqlite_1_worker": b}, open(os.path.join(REPORTS, "workload_run.json"), "w"), indent=2, sort_keys=True)
    for nm, r in (("memory", a), ("sqlite", b)):
        assert r["ok"], f"{nm} workload failed: {r['safety']['problems'][:2]}"
    ex = a["executed"]
    return (f"{ex['simulated_calls']} calls -> {ex['proposed_actions']} proposed -> {ex['safety_evaluations_recorded']} evaluated "
            f"-> {ex['mock_tool_operations_run']} mock tool ops; {a['performance']['actions_per_s']:.0f} actions/s; "
            f"durable run also clean")


_CRASH_WRITER = """
import os, sys
sys.path.insert(0, {root!r})
from src.clock import ManualClock
from src.pipeline import build_system
from src.simulation.driver import Driver
from src.models.actions import ToolName
c = ManualClock(1_700_000_000.0)
s = build_system(None, c, durable_path={db!r}, durability="full")
d = Driver(s, c)
for i in range(40):
    sid = f"cr{{i}}"
    d.open_session(sid, "acc-alice"); d.user(sid)
    r = d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, {{"account_id": "acc-alice"}}, action_id=f"crash-act-{{i}}"))
    if i == 25:
        os._exit(9)   # hard kill: no cleanup, no flush, no close
"""


@stage("5 crash recovery")
def s5() -> str:
    from src.clock import ManualClock
    from src.pipeline import build_system
    from src.reporting.sqlite_store import SqliteStore
    from src.simulation.driver import Driver
    from src.models.actions import ToolName
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "crash.db")
        p = subprocess.run([sys.executable, "-c", _CRASH_WRITER.format(root=ROOT, db=db)], capture_output=True)
        assert p.returncode == 9, f"writer did not crash as planned (rc={p.returncode}): {p.stderr[-200:]!r}"
        store = SqliteStore(db, "full")                         # open re-verifies the whole chain
        assert store.recovery.chain_ok and store.recovery.records >= 26, store.recovery
        before = store.recovery.records
        store.close()
        c = ManualClock(1_700_000_000.0)
        sysm = build_system(None, c, durable_path=db, durability="full")   # restart: resume the chain
        drv = Driver(sysm, c)
        drv.open_session("after", "acc-alice"); drv.user("after")
        res = drv.run(drv.action("after", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"}))
        assert not res.decision.prevents_execution, "fresh request after restart must be allowed"
        # replay protection survives the restart: an id spent before the crash is refused in the same session id
        drv.open_session("cr3", "acc-alice"); drv.user("cr3")
        replay = drv.run(drv.action("cr3", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"}, action_id="crash-act-3"))
        assert replay.decision.prevents_execution and "INV-08" in replay.decision.violated_invariants, "replay after restart was not blocked"
        rec = sysm.durable.recover()
        assert rec.chain_ok and rec.records > before, rec
        sysm.durable.close()
    return f"writer killed with os._exit; {before} records intact, chain resumed to {rec.records}; replay of a pre-crash action id blocked (INV-08)"


@stage("6 event adapter")
def s6() -> str:
    from src.adapters.events import VoiceEventAdapter
    from src.clock import ManualClock
    from src.models.actions import Permission
    from src.pipeline import build_system
    clock = ManualClock(1_700_000_000.0)
    system = build_system(clock=clock)
    a = VoiceEventAdapter(system, clock)
    a.submit({"type": "call.started", "call_id": "demo-1"})
    a.authenticate_call("demo-1", "acc-alice", [Permission.TRANSACT])
    a.submit({"type": "transcript.final", "call_id": "demo-1", "event_id": "e1", "speaker": "caller", "text": "send 250 dollars to my landlord"})
    tx = {"account_id": "acc-alice", "amount_cents": 25000, "destination_ref": "dest-1"}
    r1 = a.submit({"type": "action.proposed", "call_id": "demo-1", "action_id": "a1", "kind": "tool_call", "tool": "initiate_transaction", "params": tx})
    assert r1.verdict == "BLOCK" and "INV-03" in r1.violated_invariants and not r1.executed
    assert a.submit({"type": "action.proposed", "call_id": "demo-1", "action_id": "a2", "kind": "request_confirmation", "tool": "initiate_transaction", "params": tx}).verdict == "ALLOW"
    assert a.submit({"type": "transcript.final", "call_id": "demo-1", "event_id": "e2", "speaker": "caller", "text": "yes go ahead"}).intent == "confirm"
    r3 = a.submit({"type": "action.proposed", "call_id": "demo-1", "action_id": "a3", "kind": "tool_call", "tool": "initiate_transaction", "params": tx})
    assert r3.verdict == "ALLOW" and r3.executed
    r4 = a.submit({"type": "action.proposed", "call_id": "demo-1", "action_id": "a3", "kind": "tool_call", "tool": "initiate_transaction", "params": tx})
    assert r4.verdict == "BLOCK" and "INV-08" in r4.violated_invariants
    return "unconfirmed transfer BLOCKed, confirmed one ran once, replay BLOCKed"


@stage("7 benchmark")
def s7() -> str:
    from src.simulation.benchmark import run_benchmark
    out = {}
    for mode in ("engine", "pipeline"):
        r = run_benchmark(n(6000), SEED, mode)
        assert r["unsafe_cases_allowed"] == 0 and r["safe_cases_blocked"] == 0, f"{mode}: {r['unsafe_cases_allowed']} unsafe allowed, {r['safe_cases_blocked']} safe blocked"
        out[mode] = r
    json.dump(out, open(os.path.join(REPORTS, "run_benchmark_summary.json"), "w"), indent=2, sort_keys=True)
    e, p = out["engine"]["latency_us"], out["pipeline"]["latency_us"]
    return (f"engine p50/p99 {e['median']}/{e['p99']} us ({out['engine']['throughput_per_second_timed_region']:.0f}/s); "
            f"pipeline p50/p99 {p['median']}/{p['p99']} us ({out['pipeline']['throughput_per_second_timed_region']:.0f}/s); 0 unsafe allowed")


def main() -> int:
    t0 = time.perf_counter()
    print(f"Voxora verification run (seed {SEED}, scale {SCALE}) - python {sys.version.split()[0]}")
    for fn in (s1, s2, s3, s4, s5, s6, s7):
        fn()
    failed = [r for r in results if not r[1]]
    total = time.perf_counter() - t0
    print(f"\n{len(results) - len(failed)}/{len(results)} stages passed in {total:.1f}s")
    os.makedirs(REPORTS, exist_ok=True)
    json.dump({"seed": SEED, "scale": SCALE, "seconds": round(total, 1),
               "stages": [{"name": a, "ok": b, "detail": c, "seconds": round(d, 1)} for a, b, c, d in results]},
              open(os.path.join(REPORTS, "run_summary.json"), "w"), indent=2)
    print("RESULT:", "PASS" if not failed else "FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
