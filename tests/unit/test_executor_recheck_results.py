import unittest
from types import SimpleNamespace

from src.models.actions import ToolName
from src.models.decisions import InvariantResult
from src.tools.executor import ExecutionStatus as S
from tests.support import Harness


class TestExecutorDoesNotTrustMalformedRecheckResults(unittest.TestCase):
    """Defence in depth: the executor re-runs hard preconditions itself. A re-check that returns
    garbage, or a PASS for a different invariant, must count as a failure, never as a pass."""

    def run_with_fake_check(self, fake_result):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        a = h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"})
        token = h.sys.engine.evaluate(a, h.state("s1"), h.sys.store.find_event("s1", a.trigger_event_id)).token
        h.sys.executor._rechecks = (SimpleNamespace(invariant_id="INV-01", check=lambda ctx: fake_result),)
        return h, h.sys.executor.execute(a, token, h.state("s1"))

    def test_pass_for_a_different_invariant_is_rejected(self):
        h, r = self.run_with_fake_check(InvariantResult.passed("INV-02"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION)
        self.assertEqual(h.sys.backend.call_log, [])

    def test_none_and_non_result_objects_are_rejected(self):
        for junk in (None, "pass", 1, object()):
            with self.subTest(junk=type(junk).__name__):
                h, r = self.run_with_fake_check(junk)
                self.assertIs(r.status, S.REJECTED_PRECONDITION)
                self.assertEqual(h.sys.backend.call_log, [])

    def test_a_correct_result_still_executes(self):
        h, r = self.run_with_fake_check(InvariantResult.passed("INV-01"))
        self.assertIs(r.status, S.EXECUTED)


if __name__ == "__main__":
    unittest.main()
