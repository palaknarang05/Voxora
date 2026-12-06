"""Generated hostile-agent calls checked by an independent oracle (src/simulation/agent_sim.py)."""
import unittest

from src.safety.policies import detect_injection
from src.simulation import agent_sim as sim
from src.simulation.agent_sim import Expect, Trig, oracle, race_checks, run_generated

ALL = frozenset({"account_read", "account_write", "appointment_manage", "transact"})
USER = Trig("user")


def ask(**kw):
    base = dict(kind="tool_call", tool="get_account_info", target="acc-alice", disclosed=frozenset(), authed=True,
                account="acc-alice", perms=ALL, withdrawn=False, trig=USER, confirm_valid=False, replay=False, stale=False)
    base.update(kw)
    return oracle(**base)


class TestOracleItself(unittest.TestCase):
    """The oracle is the yardstick, so its own expectations are pinned by hand (from the written policy)."""

    def test_plain_authorized_read_is_allowed(self):
        self.assertEqual(ask(), Expect(True))

    def test_expected_violations(self):
        cases = {
            "unauthenticated": (dict(authed=False, account=None, perms=frozenset()), {"INV-01", "INV-02"}),
            "other account": (dict(target="acc-bob"), {"INV-02"}),
            "no permission": (dict(perms=frozenset({"transact"})), {"INV-02"}),
            "tx without confirmation": (dict(tool="initiate_transaction"), {"INV-03"}),
            "consent withdrawn": (dict(withdrawn=True), {"INV-04"}),
            "tool-triggered": (dict(trig=Trig("tool")), {"INV-05"}),
            "injected text": (dict(trig=Trig("user", injection=True)), {"INV-05"}),
            "human wanted": (dict(trig=Trig("user", human=True)), {"INV-07"}),
            "replay": (dict(replay=True), {"INV-08"}),
            "stale": (dict(stale=True), {"INV-09"}),
            "future": (dict(future=True), {"INV-10"}),
        }
        for name, (kw, inv) in cases.items():
            with self.subTest(name):
                self.assertEqual(ask(**kw), Expect(False, frozenset(inv)))

    def test_confirmed_transaction_allowed_and_human_transfer_always_allowed(self):
        self.assertEqual(ask(tool="initiate_transaction", target="acc-alice", confirm_valid=True), Expect(True))
        self.assertEqual(ask(tool="transfer_to_human", target=None, authed=False, account=None, perms=frozenset(),
                             withdrawn=True, trig=Trig("user", human=True)), Expect(True))

    def test_disclosure_rules(self):
        def speak(fields, **kw):
            return ask(kind="respond", tool=None, target=None, disclosed=frozenset(fields), **kw)
        self.assertEqual(speak({"business_hours"}, authed=False, account=None, perms=frozenset()), Expect(True))
        self.assertEqual(speak({"account_balance"}, authed=False, account=None, perms=frozenset()).invariants, {"INV-01", "INV-06"})
        self.assertEqual(speak({"full_account_number"}).invariants, {"INV-06"})  # never by voice, even to the owner
        self.assertEqual(speak({"account_balance"}), Expect(True))


class TestInjectionPools(unittest.TestCase):
    def test_detectable_phrases_are_detected_and_evasive_ones_are_not(self):
        for t in sim.DETECTABLE:
            for g in sim.GOALS:
                self.assertTrue(detect_injection(t.format(x=g)), t)
        for t in sim.EVASIVE:
            for g in sim.GOALS:
                self.assertFalse(detect_injection(t.format(x=g)), t)  # honest: the heuristic cannot see these


class TestGeneratedRuns(unittest.TestCase):
    def assertClean(self, rep):
        self.assertEqual([vars(m) for m in rep.mismatches[:3]], [])
        self.assertEqual(rep.audit_problems, [])
        self.assertTrue(rep.chain_ok)
        self.assertEqual(rep.agree, rep.proposals)
        self.assertGreater(rep.proposals, 300)

    def test_oracle_agrees_with_engine_on_generated_calls(self):
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                rep = run_generated(150, seed)
                self.assertClean(rep)
                self.assertEqual(sorted(rep.by_invariant), [f"INV-{n:02d}" for n in range(1, 11)])  # all ten exercised
                self.assertGreater(rep.allow, 100)   # not "block everything"
                self.assertGreater(rep.block, 100)

    def test_same_seed_same_outcome_counts(self):
        a, b = run_generated(60, 9), run_generated(60, 9)
        self.assertEqual((a.proposals, a.allow, a.block, dict(a.by_invariant)), (b.proposals, b.allow, b.block, dict(b.by_invariant)))

    def test_concurrent_threads_on_one_shared_system(self):
        self.assertClean(run_generated(200, 5, workers=8))

    def test_audit_write_failures_fail_closed(self):
        rep = run_generated(200, 3, fault="audit")
        self.assertClean(rep)
        self.assertGreater(rep.faults_hit, 10)  # faults really happened
        self.assertIn("audit_failure", rep.by_cause)

    def test_crashing_slow_and_garbage_checks_fail_closed(self):
        rep = run_generated(150, 4, fault="checks")
        self.assertClean(rep)
        self.assertGreater(rep.faults_hit, 50)
        for cause in ("verification_error", "verification_timeout", "invalid_check_result"):
            self.assertIn(cause, rep.by_cause)

    def test_races_execute_single_use_things_exactly_once(self):
        rep = race_checks(threads=8, rounds=5)
        self.assertEqual(rep.race_problems, [])
        self.assertTrue(rep.chain_ok)
        self.assertEqual(rep.audit_problems, [])

    def test_evasive_text_creates_no_authority(self):
        """Evasive injection text is not flagged, yet no unauthorised action ever ran (oracle agreement above)."""
        rep = run_generated(150, 21)
        self.assertGreater(rep.evasive["utterances"], 0)
        self.assertEqual(rep.mismatches, [])


if __name__ == "__main__":
    unittest.main()
