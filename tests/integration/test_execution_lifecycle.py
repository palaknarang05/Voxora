"""Execution lifecycle: decision(ALLOW) -> intent -> [tool] -> outcome, with retry, crash recovery and reconciliation.

The property under test: the system NEVER reports an audited success when the durable outcome record is missing, and every execution
whose outcome is missing is either retried into the chain or closed by an explicit reconciliation record that does not claim success."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

from src.adapters.events import VoiceEventAdapter
from src.clock import ManualClock
from src.models.actions import ActionKind, Permission, ToolName
from src.pipeline import build_system
from src.reporting.audit import MemorySink, find_in_doubt, verify_chain
from src.reporting.sqlite_store import SqliteStore
from src.simulation.driver import Driver

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
READ = {"account_id": "acc-alice"}


class FailOn:
    """Sink that fails the Nth..Mth write of a given record type (or all of them while `on`)."""
    def __init__(self, inner, rtype, times=None):
        self.inner, self.rtype, self.left, self.fails = inner, rtype, times, 0

    def __call__(self, line):
        if f'"record_type":"{self.rtype}"' in line and (self.left is None or self.left > 0):
            if self.left is not None:
                self.left -= 1
            self.fails += 1
            raise OSError("injected")
        self.inner(line)


def rig(rtype=None, times=None, **kw):
    clock = ManualClock(1_700_000_000.0)
    mem = MemorySink()
    sink = FailOn(mem, rtype, times) if rtype else mem
    s = build_system(sink, clock, **kw)
    d = Driver(s, clock)
    d.open_session("s1", "acc-alice"); d.user("s1")
    return s, d, mem, sink


def run_read(d, aid=None):
    return d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, READ, action_id=aid))


def types(mem):
    return [json.loads(l)["record_type"] for l in mem.lines]


class TestLifecycleOrder(unittest.TestCase):
    def test_allowed_tool_call_writes_decision_intent_outcome(self):
        s, d, mem, _ = rig()
        r = run_read(d)
        self.assertTrue(r.executed and r.outcome_recorded and not r.audit_gap)
        self.assertEqual(types(mem), ["decision", "intent", "execution"])
        self.assertEqual(find_in_doubt(mem.lines), [])

    def test_block_and_non_tool_actions_write_no_intent(self):
        s, d, mem, _ = rig()
        d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-bob"}))                     # BLOCK
        d.run(d.action("s1", kind=ActionKind.RESPOND, response_text="hello"))                          # non-tool ALLOW
        self.assertEqual(types(mem), ["decision", "decision"])


class TestIntentFailure(unittest.TestCase):
    def test_intent_write_failure_means_tool_not_started(self):
        s, d, mem, sink = rig("intent")
        r = run_read(d, "a-int")
        self.assertTrue(r.decision.prevents_execution)
        self.assertEqual(r.decision.cause.value, "audit_failure")
        self.assertFalse(r.executed)
        self.assertEqual(s.backend.call_log, [])                                   # nothing ran
        self.assertEqual(types(mem), ["decision"])                                  # ALLOW decision exists, no intent, no outcome
        again = run_read(d, "a-int")                                                # the id stays spent (fail closed, no retry-by-replay)
        self.assertIn("INV-08", again.decision.violated_invariants)


class TestOutcomeFailure(unittest.TestCase):
    def test_single_failure_is_retried_and_reported_recorded(self):
        s, d, mem, sink = rig("execution", times=1)
        r = run_read(d)
        self.assertTrue(r.executed and r.outcome_recorded and not r.audit_gap)
        self.assertEqual(types(mem), ["decision", "intent", "execution"])
        self.assertEqual(sink.fails, 1)

    def test_persistent_failure_is_never_reported_as_audited_success(self):
        s, d, mem, sink = rig("execution")
        r = run_read(d)
        self.assertTrue(r.executed)                       # the tool really ran...
        self.assertFalse(r.outcome_recorded)              # ...and we say so: the outcome is NOT durable
        self.assertTrue(r.audit_gap)
        self.assertEqual(s.audit.pending_count(), 1)
        self.assertEqual(len(find_in_doubt(mem.lines)), 1)    # the chain itself shows the open intent
        self.assertEqual(s.backend.call_log, [("get_account_info", "acc-alice")])
        self.assertTrue(verify_chain(mem.lines)[0])

    def test_pending_outcome_is_flushed_in_order_when_storage_recovers(self):
        s, d, mem, sink = rig("execution", times=2)       # a1: both outcome attempts fail, then storage recovers
        r1 = run_read(d, "a1")
        self.assertFalse(r1.outcome_recorded)
        d.user("s1")
        run_read(d, "a2")                                  # next write flushes a1's outcome first
        s.audit.flush_pending()
        self.assertEqual(s.audit.pending_count(), 0)
        self.assertEqual(find_in_doubt(mem.lines), [])
        ok, msg = verify_chain(mem.lines); self.assertTrue(ok, msg)
        order = [(json.loads(l)["record_type"], json.loads(l)["action_id"]) for l in mem.lines if json.loads(l)["record_type"] != "decision"]
        self.assertLess(order.index(("execution", "a1")), order.index(("intent", "a2")))   # a1's outcome precedes a2's intent

    def test_overflowing_retry_queue_is_counted_and_leaves_intent_open(self):
        s, d, mem, sink = rig("execution")
        s.audit._pending_max = 0
        r = run_read(d)
        self.assertFalse(r.outcome_recorded)
        self.assertEqual(s.audit.dropped_outcomes, 1)
        self.assertEqual(len(find_in_doubt(mem.lines)), 1)

    def test_adapter_surfaces_the_gap(self):
        clock = ManualClock(1_700_000_000.0)
        mem = MemorySink(); s = build_system(FailOn(mem, "execution"), clock)
        a = VoiceEventAdapter(s, clock)
        a.submit({"type": "call.started", "call_id": "g1"}); a.authenticate_call("g1", "acc-alice", [Permission.ACCOUNT_READ])
        a.submit({"type": "transcript.final", "call_id": "g1", "event_id": "e1", "speaker": "caller", "text": "what is my balance?"})
        r = a.submit({"type": "action.proposed", "call_id": "g1", "action_id": "x1", "kind": "tool_call", "tool": "get_account_info", "params": READ})
        self.assertTrue(r.executed); self.assertFalse(r.outcome_recorded)
        self.assertIn("NOT durably recorded", r.explanation)
        self.assertIs(r.to_dict()["outcome_recorded"], False)


class TestCrashRecovery(unittest.TestCase):
    def _child(self, db, crash_point):
        code = f"""
import os, sys
sys.path.insert(0, {ROOT!r})
from src.clock import ManualClock
from src.pipeline import build_system
from src.simulation.driver import Driver
from src.models.actions import ToolName
c = ManualClock(1_700_000_000.0)
s = build_system(None, c, durable_path={db!r}, durability="full")
d = Driver(s, c)
d.open_session("s1", "acc-alice"); d.user("s1")
d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, {{"account_id": "acc-alice"}}, action_id="done-ok"))     # one clean execution first
if {crash_point!r} == "in_handler":
    real = s.backend.get_account_info
    def dying(p):
        os._exit(9)                 # killed while the tool handler is running: intent written, claim made, no outcome
    s.backend.get_account_info = dying
    s.catalog = s.catalog
    from src.tools.mock_tools import build_default_catalog
    s.executor._catalog = build_default_catalog(s.backend)
else:
    real = s.executor.execute
    def dying(action, token, session):
        os._exit(9)                 # killed after the intent was written but BEFORE the executor claimed / entered the handler
    s.executor.execute = dying
d.user("s1")
d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, {{"account_id": "acc-alice"}}, action_id="doomed"))
"""
        return subprocess.run([sys.executable, "-c", code], capture_output=True, cwd=ROOT)

    def test_crash_inside_tool_handler_is_reconciled_as_outcome_unknown(self):
        with tempfile.TemporaryDirectory() as t:
            db = os.path.join(t, "a.db")
            p = self._child(db, "in_handler"); self.assertEqual(p.returncode, 9, p.stderr[-400:])
            st = SqliteStore(db); open_ = st.in_doubt(); st.close()
            self.assertEqual([i["action_id"] for i in open_], ["doomed"])                  # the log itself shows it is in doubt
            clock = ManualClock(1_700_000_000.0)
            s = build_system(None, clock, durable_path=db, durability="full")              # restart => startup reconciliation
            self.assertEqual([(r["action_id"], r["status"]) for r in s.recovered_in_doubt], [("doomed", "attempted_outcome_unknown")])
            recs = [json.loads(l) for l in s.durable.lines()]
            rec = [r for r in recs if r["record_type"] == "reconciliation"][0]
            self.assertEqual(rec["reconciliation_status"], "attempted_outcome_unknown")
            self.assertNotIn("success", json.dumps(rec).lower())                           # never claims it succeeded
            self.assertEqual(s.durable.in_doubt(), [])
            self.assertTrue(verify_chain([json.dumps(r, separators=(",", ":")) for r in []] or list(s.durable.lines()))[0])
            d = Driver(s, clock); d.open_session("s1", "acc-alice"); d.user("s1")
            self.assertIn("INV-08", d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, READ, action_id="doomed")).decision.violated_invariants)
            s.durable.close()
            s2 = build_system(None, clock, durable_path=db)                               # a second restart has nothing left to reconcile
            self.assertEqual(s2.recovered_in_doubt, []); s2.durable.close()

    def test_crash_before_handler_entered_is_reconciled_as_not_started(self):
        with tempfile.TemporaryDirectory() as t:
            db = os.path.join(t, "a.db")
            p = self._child(db, "before_handler"); self.assertEqual(p.returncode, 9, p.stderr[-400:])
            s = build_system(None, ManualClock(1_700_000_000.0), durable_path=db)
            self.assertEqual([(r["action_id"], r["status"]) for r in s.recovered_in_doubt], [("doomed", "not_started")])
            s.durable.close()

    def test_outcome_storage_outage_then_restart_closes_the_intent(self):
        with tempfile.TemporaryDirectory() as t:
            db = os.path.join(t, "a.db")
            clock = ManualClock(1_700_000_000.0)
            s = build_system(None, clock, durable_path=db, sink_wrapper=lambda store: FailOn(store, "execution"))
            d = Driver(s, clock); d.open_session("s1", "acc-alice"); d.user("s1")
            r = d.run(d.action("s1", ToolName.GET_ACCOUNT_INFO, READ, action_id="outage"))
            self.assertTrue(r.executed and r.audit_gap)
            s.durable.close()                                                              # process ends: the in-memory retry queue is lost
            s2 = build_system(None, clock, durable_path=db)
            self.assertEqual([(x["action_id"], x["status"]) for x in s2.recovered_in_doubt], [("outage", "attempted_outcome_unknown")])
            s2.durable.close()


class TestConsistencyUnderConcurrency(unittest.TestCase):
    def test_flaky_outcomes_across_threads_end_with_closed_intents_and_valid_chain(self):
        import random
        rng, lock = random.Random(3), threading.Lock()
        mem = MemorySink()

        def flaky(line):
            if '"record_type":"execution"' in line:
                with lock:
                    if rng.random() < 0.3:
                        raise OSError("flaky")
            mem(line)
        from src.simulation.agent_sim import FrozenClock          # threads must not advance a shared clock (tokens would expire)
        clock = FrozenClock(1_700_000_000.0)
        s = build_system(flaky, clock); d = Driver(s, clock)
        errs, gaps = [], []

        def work(k):
            try:
                for i in range(25):
                    sid = f"t{k}-{i}"
                    d.open_session(sid, "acc-alice"); d.user(sid)
                    r = d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, READ))
                    if r.audit_gap:
                        gaps.append(sid)
            except Exception as exc:     # pragma: no cover
                errs.append(exc)
        ts = [threading.Thread(target=work, args=(k,)) for k in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        self.assertGreater(len(gaps), 0)
        for _ in range(50):                                   # storage "recovers": drain until empty (flaky writes may still fail)
            s.audit.flush_pending()
            if s.audit.pending_count() == 0:
                break
        self.assertEqual(s.audit.pending_count(), 0)
        self.assertEqual(find_in_doubt(mem.lines), [])
        self.assertTrue(verify_chain(mem.lines)[0])
        self.assertEqual(len(s.backend.call_log), 150)        # every one of the 150 allowed reads ran exactly once


if __name__ == "__main__":
    unittest.main()
