import unittest

from src.models.common import ValidationError
from src.models.decisions import (BlockCause, CheckStatus, Decision, InvariantResult,
                                  Severity, Verdict)

D = "a" * 64
BASE = dict(action_id="a1", call_id="c1", session_id="s1", decided_at=1.0)


class TestInvariantResult(unittest.TestCase):
    def test_violation_needs_reason(self):
        with self.assertRaises(ValidationError):
            InvariantResult("INV-01", CheckStatus.VIOLATED)
        self.assertEqual(InvariantResult.violated("INV-01", "no auth").status, CheckStatus.VIOLATED)

    def test_bad_id_rejected(self):
        for bad in ("inv-1", "INV-1", "X", "", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                InvariantResult.passed(bad)

    def test_severity_ordering(self):
        self.assertLess(Severity.LOW, Severity.CRITICAL)
        self.assertEqual(max([Severity.HIGH, Severity.CRITICAL, Severity.LOW]), Severity.CRITICAL)


class TestDecision(unittest.TestCase):
    def allow(self):
        return Decision.allow(**BASE, action_digest=D, state_version=1)

    def test_allow_does_not_prevent_execution(self):
        self.assertFalse(self.allow().prevents_execution)

    def test_every_block_cause_prevents_execution(self):
        for cause in BlockCause:
            ids = ("INV-01",) if cause is BlockCause.POLICY_VIOLATION else ()
            with self.subTest(cause=cause):
                d = Decision.block(**BASE, cause=cause, reason="r", violated_invariants=ids)
                self.assertTrue(d.prevents_execution)
                self.assertIs(d.verdict, Verdict.BLOCK)

    def test_policy_violation_must_name_invariant(self):
        with self.assertRaises(ValidationError):
            Decision.block(**BASE, cause=BlockCause.POLICY_VIOLATION, reason="r")

    def test_internal_error_block_must_not_pretend_to_be_a_violation(self):
        with self.assertRaises(ValidationError):
            Decision.block(**BASE, cause=BlockCause.VERIFICATION_ERROR, reason="r",
                           violated_invariants=("INV-01",))

    def test_allow_cannot_carry_block_fields(self):
        with self.assertRaises(ValidationError):
            Decision(**BASE, verdict=Verdict.ALLOW, reason="r", cause=BlockCause.POLICY_VIOLATION,
                     action_digest=D, state_version=1)
        with self.assertRaises(ValidationError):
            Decision(**BASE, verdict=Verdict.ALLOW, reason="r", violated_invariants=("INV-01",),
                     action_digest=D, state_version=1)

    def test_allow_must_be_bound_to_digest_and_version(self):
        with self.assertRaises(ValidationError):
            Decision(**BASE, verdict=Verdict.ALLOW, reason="r")

    def test_block_requires_cause_and_reason(self):
        with self.assertRaises(ValidationError):
            Decision(**BASE, verdict=Verdict.BLOCK, reason="r")
        with self.assertRaises(ValidationError):
            Decision.block(**BASE, cause=BlockCause.MALFORMED_INPUT, reason="")

    def test_verdict_is_only_allow_or_block(self):
        self.assertEqual({v.value for v in Verdict}, {"ALLOW", "BLOCK"})


if __name__ == "__main__":
    unittest.main()
