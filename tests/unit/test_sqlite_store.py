"""Durable audit + replay ledger: atomicity, crash recovery, tamper refusal, concurrency, bounded memory."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

from src.clock import ManualClock
from src.models.actions import ToolName
from src.pipeline import build_system
from src.reporting.audit import AuditLog, GENESIS_HASH, recover_jsonl, verify_chain
from src.reporting.sqlite_store import AuditCorruption, SqliteStore
from src.safety.ledger import ActionLedger
from src.simulation.driver import Driver

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
READ = {"account_id": "acc-alice"}


def _read(p):
    with open(p) as f:
        return [l for l in f.read().splitlines() if l]


def _append(p, l):
    with open(p, "a") as f:
        f.write(l + "\n")


def make(path, durability="normal"):
    clock = ManualClock(1_700_000_000.0)
    s = build_system(None, clock, durable_path=path, durability=durability)
    return s, Driver(s, clock)


def read_once(d, sid, aid=None):
    d.open_session(sid, "acc-alice"); d.user(sid)
    return d.run(d.action(sid, ToolName.GET_ACCOUNT_INFO, READ, action_id=aid))


class TestDurableAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.db = os.path.join(self.tmp.name, "a.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_chain_survives_restart_and_continues(self):
        s, d = make(self.db)
        for i in range(5):
            read_once(d, f"s{i}")
        n1, head1 = s.durable.head(); s.durable.close()
        s2, d2 = make(self.db)
        self.assertEqual(s2.durable.head(), (n1, head1))
        read_once(d2, "after")
        lines = list(s2.durable.lines())
        ok, msg = verify_chain(lines)
        self.assertTrue(ok, msg)
        self.assertEqual(len(lines), n1 + 3)           # decision + intent + execution
        self.assertEqual(json.loads(lines[n1])["prev_hash"], head1)
        s2.durable.close()

    def test_replay_protection_survives_restart(self):
        s, d = make(self.db)
        self.assertFalse(read_once(d, "x1", "same-id").decision.prevents_execution)
        s.durable.close()
        s2, d2 = make(self.db)
        d2.open_session("x1", "acc-alice"); d2.user("x1")          # same session id AND action id after a restart
        res = d2.run(d2.action("x1", ToolName.GET_ACCOUNT_INFO, READ, action_id="same-id"))
        self.assertTrue(res.decision.prevents_execution)
        self.assertIn("INV-08", res.decision.violated_invariants)
        s2.durable.close()

    def test_tampered_database_refuses_to_open(self):
        s, d = make(self.db)
        for i in range(3):
            read_once(d, f"t{i}")
        s.durable.close()
        con = sqlite3.connect(self.db)
        line = con.execute("SELECT line FROM audit WHERE seq=1").fetchone()[0]
        self.assertIn("ALLOW", line)
        con.execute("UPDATE audit SET line=? WHERE seq=1", (line.replace("ALLOW", "BLOCK"),)); con.commit(); con.close()
        with self.assertRaises(AuditCorruption):
            SqliteStore(self.db)

    def test_deleted_middle_record_detected(self):
        s, d = make(self.db)
        for i in range(3):
            read_once(d, f"m{i}")
        s.durable.close()
        con = sqlite3.connect(self.db); con.execute("DELETE FROM audit WHERE seq=3"); con.commit(); con.close()
        with self.assertRaises(AuditCorruption):
            SqliteStore(self.db)

    def test_hard_kill_leaves_no_torn_record(self):
        code = ("import os,sys\nsys.path.insert(0,%r)\nfrom tests.unit.test_sqlite_store import make, read_once\n"
                "s,d=make(%r,'full')\nfor i in range(30):\n    read_once(d,'k%%d'%%i)\n    if i==17: os._exit(7)\n") % (ROOT, self.db)
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, cwd=ROOT)
        self.assertEqual(p.returncode, 7, p.stderr[-300:])
        store = SqliteStore(self.db)
        self.assertTrue(store.recovery.chain_ok)
        self.assertGreaterEqual(store.recovery.records, 18)          # everything committed before the kill is there
        store.close()

    def test_concurrent_writers_keep_one_valid_chain(self):
        s, d = make(self.db)
        errs = []

        def work(k):
            try:
                for i in range(40):
                    read_once(d, f"c{k}-{i}")
            except Exception as exc:  # pragma: no cover
                errs.append(exc)
        ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        lines = list(s.durable.lines())
        self.assertEqual(len(lines), 8 * 40 * 3)
        self.assertTrue(verify_chain(lines)[0])
        s.durable.close()

    def test_lookup_and_recent_served_from_disk_not_memory(self):
        s, d = make(self.db)
        r = read_once(d, "q1")
        recs = s.audit.lookup(r.decision_id)
        self.assertEqual([x["record_type"] for x in recs], ["decision", "intent", "execution"])
        self.assertEqual(s.audit.recent(1)[0]["decision_id"], r.decision_id)
        self.assertEqual(len(s.audit._by_decision), 0)               # nothing retained in memory
        s.durable.close()

    def test_claims_are_atomic_all_or_nothing(self):
        st = SqliteStore(self.db)
        self.assertTrue(st.claim_many([("executed", "a"), ("token", "t1")]))
        self.assertFalse(st.claim_many([("executed", "b"), ("token", "t1")]))       # token already spent
        self.assertTrue(st.claim("executed", "b"))                                   # 'b' was NOT consumed by the failed batch
        st.close()

    def test_store_failure_fails_closed(self):
        class Broken:
            def claim(self, *a): raise OSError("disk gone")
            claim_many = claim
        led = ActionLedger(Broken())
        self.assertFalse(led.claim_action("s\x00a"))
        self.assertFalse(led.claim_execution("s\x00a", "tok"))

    def test_bad_durability_rejected(self):
        with self.assertRaises(ValueError):
            SqliteStore(self.db, "yolo")


class TestJsonlRecovery(unittest.TestCase):
    def _log(self, path, n):
        lines = []
        log = AuditLog(lambda l: (lines.append(l), _append(path, l)))
        from src.models.decisions import Decision, BlockCause
        from src.safety.engine import Evaluation
        for i in range(n):
            dec = Decision.block(action_id=f"a{i}", call_id="c", session_id="s", decided_at=1.0, cause=BlockCause.MALFORMED_INPUT, reason="x")
            log.record_decision(None, Evaluation(dec, ()), 1.0, None, True)  # type: ignore[arg-type]
        return lines

    def test_torn_tail_truncated_and_chain_resumes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl"); self._log(p, 5)
            with open(p, "a") as f:
                f.write('{"record_type":"decision","audit_se')             # crash mid-write
            n, head, removed = recover_jsonl(p)
            self.assertEqual(n, 5); self.assertGreater(removed, 0)
            ok, _ = verify_chain(_read(p)); self.assertTrue(ok)
            log = AuditLog(lambda l: _append(p, l), resume=(n, head))
            from src.models.decisions import Decision, BlockCause
            from src.safety.engine import Evaluation
            log.record_decision(None, Evaluation(Decision.block(action_id="z", call_id="c", session_id="s", decided_at=1.0, cause=BlockCause.MALFORMED_INPUT, reason="x"), ()), 1.0, None, True)  # type: ignore[arg-type]
            self.assertTrue(verify_chain(_read(p))[0])

    def test_corruption_before_tail_is_not_auto_repaired(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl"); self._log(p, 5)
            lines = _read(p); lines[1] = lines[1].replace("malformed_input", "xxxx_input")
            open(p, "w").write("\n".join(lines) + "\n")
            with self.assertRaises(ValueError):
                recover_jsonl(p)

    def test_missing_file_is_empty_chain(self):
        self.assertEqual(recover_jsonl("/nonexistent/x.jsonl"), (0, GENESIS_HASH, 0))


class TestBoundedMemory(unittest.TestCase):
    def test_index_limit_evicts_oldest(self):
        from src.models.decisions import Decision, BlockCause
        from src.safety.engine import Evaluation
        log = AuditLog(lambda l: None, keep_index=True, index_limit=10)
        for i in range(100):
            dec = Decision.block(action_id=f"a{i}", call_id="c", session_id="s", decided_at=1.0, cause=BlockCause.MALFORMED_INPUT, reason="x")
            log.record_decision(None, Evaluation(dec, ()), 1.0, None, True)  # type: ignore[arg-type]
        self.assertLessEqual(len(log._by_decision), 10)
        self.assertLessEqual(len(log.stored_lines()), 20)

    def test_session_cap_and_idle_sweep(self):
        from src.sessions import SessionLimit, SessionStore
        st = SessionStore(max_sessions=3)
        for i in range(3):
            st.create(f"s{i}", f"c{i}", 100.0)
        with self.assertRaises(SessionLimit):
            st.create("s3", "c3", 100.0)
        st.touch("s2", 500.0)
        self.assertEqual(st.sweep_idle(now=600.0, idle_seconds=300.0), 2)
        self.assertEqual(len(st), 1)


if __name__ == "__main__":
    unittest.main()
