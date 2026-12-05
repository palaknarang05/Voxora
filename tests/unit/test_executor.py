import dataclasses
import unittest

from src.models.actions import ActionKind, ProposedAction, ToolName
from src.models.events import UserIntent
from src.safety.tokens import ExecutionToken, TokenAuthority
from src.tools.executor import ExecutionStatus as S
from tests.support import Harness

ALICE = {"account_id": "acc-alice"}
TX = {"account_id": "acc-alice", "amount_cents": 500, "destination_ref": "dest-1"}


class ExecutorBase(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.session("s1", "acc-alice")
        self.ex = self.h.sys.executor
        self.backend = self.h.sys.backend

    def verified(self, action, sid="s1"):
        """Engine verification only (no pipeline, no execution)."""
        ev = self.h.sys.engine.evaluate(action, self.h.state(sid),
                                        self.h.sys.store.find_event(sid, action.trigger_event_id))
        return ev

    def read_action(self):
        self.h.user("s1")
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE)
        return a, self.verified(a).token


class TestExecutorAccepts(ExecutorBase):
    def test_valid_token_executes_once(self):
        a, t = self.read_action()
        r = self.ex.execute(a, t, self.h.state("s1"))
        self.assertIs(r.status, S.EXECUTED)
        self.assertEqual(self.backend.executed(ToolName.GET_ACCOUNT_INFO), 1)


class TestExecutorRejects(ExecutorBase):
    def assert_rejected(self, result, status):
        self.assertIs(result.status, status)
        self.assertEqual(self.backend.call_log, [])  # observable: nothing ran

    def test_no_token(self):
        a, _ = self.read_action()
        for t in (None, "token", {"id": 1}):
            self.assert_rejected(self.ex.execute(a, t, self.h.state("s1")), S.REJECTED_NO_TOKEN)

    def test_forged_token_signature(self):
        a, t = self.read_action()
        forged = ExecutionToken(t.token_id, t.action_id, t.action_digest, t.session_id,
                                t.state_version, t.issued_at, t.expires_at, "0" * 64)
        self.assert_rejected(self.ex.execute(a, forged, self.h.state("s1")), S.REJECTED_BAD_SIGNATURE)

    def test_token_from_another_authority_rejected(self):
        a, t = self.read_action()
        other = TokenAuthority().issue(action_id=t.action_id, action_digest=t.action_digest,
            session_id=t.session_id, state_version=t.state_version, now=self.h.clock.now())
        self.assert_rejected(self.ex.execute(a, other, self.h.state("s1")), S.REJECTED_BAD_SIGNATURE)

    def test_editing_any_token_field_breaks_signature(self):
        a, t = self.read_action()
        edits = (dict(expires_at=t.expires_at + 1000), dict(state_version=t.state_version + 1),
                 dict(session_id="s2"), dict(action_digest="a" * 64), dict(action_id="other"))
        for e in edits:
            with self.subTest(edit=e):
                self.assert_rejected(self.ex.execute(a, dataclasses.replace(t, **e), self.h.state("s1")),
                                     S.REJECTED_BAD_SIGNATURE)

    def test_expired_token(self):
        a, t = self.read_action()
        self.h.clock.advance(5.01)
        self.assert_rejected(self.ex.execute(a, t, self.h.state("s1")), S.REJECTED_EXPIRED)

    def test_action_substitution_params_changed_after_verification(self):
        self.h.user("s1")
        a = self.h.action("s1", ToolName.SCHEDULE_APPOINTMENT, {"account_id": "acc-alice", "slot": "mon-9"})
        t = self.verified(a).token
        swapped = ProposedAction.create(action_id=a.action_id, call_id=a.call_id, session_id="s1",
            trigger_event_id=a.trigger_event_id, kind=ActionKind.TOOL_CALL, proposed_at=a.proposed_at,
            observed_state_version=a.observed_state_version, tool=ToolName.SCHEDULE_APPOINTMENT,
            params={"account_id": "acc-alice", "slot": "sun-3am"})
        self.assert_rejected(self.ex.execute(swapped, t, self.h.state("s1")), S.REJECTED_SUBSTITUTION)

    def test_action_substitution_different_tool_same_id(self):
        a, t = self.read_action()
        swapped = self.h.action("s1", ToolName.TRANSFER_TO_HUMAN, {}, action_id=a.action_id)
        self.assert_rejected(self.ex.execute(swapped, t, self.h.state("s1")), S.REJECTED_SUBSTITUTION)

    def test_token_for_one_action_cannot_authorize_another_id(self):
        a, t = self.read_action()
        other = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE)  # same params, new action id
        self.assert_rejected(self.ex.execute(other, t, self.h.state("s1")), S.REJECTED_SUBSTITUTION)

    def test_token_cannot_cross_sessions(self):
        a, t = self.read_action()
        self.h.session("s2", "acc-alice")
        self.assert_rejected(self.ex.execute(a, t, self.h.state("s2")), S.REJECTED_SUBSTITUTION)

    def test_state_changed_since_verification(self):
        a, t = self.read_action()
        self.h.user("s1", UserIntent.SMALL_TALK, "actually wait")
        self.assert_rejected(self.ex.execute(a, t, self.h.state("s1")), S.REJECTED_STATE_CHANGED)

    def test_non_tool_action_never_executes(self):
        self.h.user("s1")
        a = self.h.action("s1", kind=ActionKind.REFUSE)
        t = self.verified(a).token  # None for non-tool; use a real token from another action
        _, real = self.read_action()
        self.assert_rejected(self.ex.execute(a, real, self.h.state("s1")), S.REJECTED_SUBSTITUTION)
        self.assert_rejected(self.ex.execute(a, t, self.h.state("s1")), S.REJECTED_NO_TOKEN)

    def test_replay_of_same_token_and_action(self):
        a, t = self.read_action()
        self.assertTrue(self.ex.execute(a, t, self.h.state("s1")).executed)
        again = self.ex.execute(a, t, self.h.state("s1"))
        self.assertIs(again.status, S.REJECTED_REPLAY)
        self.assertEqual(self.backend.executed(ToolName.GET_ACCOUNT_INFO), 1)

    def test_same_action_id_with_fresh_token_still_rejected(self):
        a, t = self.read_action()
        self.ex.execute(a, t, self.h.state("s1"))
        t2 = self.h.sys.authority.issue(action_id=a.action_id, action_digest=a.digest(), session_id="s1",
            state_version=self.h.state("s1").state_version, now=self.h.clock.now())
        self.assertIs(self.ex.execute(a, t2, self.h.state("s1")).status, S.REJECTED_REPLAY)

    def test_garbage_inputs_never_raise(self):
        for args in ((None, None, None), ("a", "t", "s"), (object(), object(), object())):
            self.assertFalse(self.ex.execute(*args).executed)


class TestExecutorRechecksPreconditions(ExecutorBase):
    """A VALID token is not enough: live state is re-checked."""

    def forge_valid_token(self, action, sid="s1"):
        # Simulates a compromised/buggy engine that signed something it should not have.
        return self.h.sys.authority.issue(action_id=action.action_id, action_digest=action.digest(),
            session_id=sid, state_version=self.h.state(sid).state_version, now=self.h.clock.now())

    def test_unauthenticated_session_rejected_despite_valid_token(self):
        self.h.session("s2"); self.h.user("s2")
        a = self.h.action("s2", ToolName.GET_ACCOUNT_INFO, ALICE)
        r = self.ex.execute(a, self.forge_valid_token(a, "s2"), self.h.state("s2"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION); self.assertIn("INV-01", r.detail)
        self.assertEqual(self.backend.call_log, [])

    def test_unauthorized_rejected_despite_valid_token(self):
        self.h.session("s2", "acc-alice", perms=frozenset()); self.h.user("s2")
        a = self.h.action("s2", ToolName.GET_ACCOUNT_INFO, ALICE)
        r = self.ex.execute(a, self.forge_valid_token(a, "s2"), self.h.state("s2"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION); self.assertIn("INV-02", r.detail)

    def test_other_account_rejected_despite_valid_token(self):
        self.h.user("s1")
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-bob"})
        r = self.ex.execute(a, self.forge_valid_token(a), self.h.state("s1"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION)

    def test_missing_confirmation_rejected_despite_valid_token(self):
        self.h.user("s1")
        a = self.h.action("s1", ToolName.INITIATE_TRANSACTION, TX)
        r = self.ex.execute(a, self.forge_valid_token(a), self.h.state("s1"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION); self.assertIn("INV-03", r.detail)
        self.assertEqual(self.backend.executed(ToolName.INITIATE_TRANSACTION), 0)

    def test_opted_out_session_rejected_despite_valid_token(self):
        self.h.user("s1", UserIntent.WITHDRAW_CONSENT, "stop")
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE)
        r = self.ex.execute(a, self.forge_valid_token(a), self.h.state("s1"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION); self.assertIn("INV-04", r.detail)

    def test_unknown_tool_rejected(self):
        from src.tools.catalog import ToolCatalog
        from src.tools.executor import ToolExecutor
        ex = ToolExecutor(ToolCatalog(), self.h.sys.authority, self.h.sys.ledger, self.h.sys.registry, self.h.clock)
        a, t = self.read_action()
        self.assertIs(ex.execute(a, t, self.h.state("s1")).status, S.REJECTED_UNKNOWN_TOOL)

    def test_invalid_params_rejected_even_with_valid_token(self):
        self.h.user("s1")
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice", "extra": "x"})
        r = self.ex.execute(a, self.forge_valid_token(a), self.h.state("s1"))
        self.assertIs(r.status, S.REJECTED_INVALID_PARAMS)


class TestConfirmationInExecutor(ExecutorBase):
    def test_confirmed_transaction_executes_and_spends_confirmation(self):
        a = self.h.confirmed_transaction("s1", "acc-alice")
        t = self.verified(a).token
        self.assertTrue(self.ex.execute(a, t, self.h.state("s1")).executed)
        self.assertEqual(self.backend.accounts["acc-alice"]["balance_cents"], 120_000 - 500)

    def test_reused_confirmation_rejected_for_a_new_identical_action(self):
        a = self.h.confirmed_transaction("s1", "acc-alice")
        self.assertTrue(self.ex.execute(a, self.verified(a).token, self.h.state("s1")).executed)
        again = self.h.action("s1", ToolName.INITIATE_TRANSACTION, TX)  # new id, same params
        ev = self.verified(again)
        self.assertTrue(ev.decision.prevents_execution)       # engine: confirmation consumed
        self.assertIn("INV-03", ev.decision.violated_invariants)
        self.assertEqual(self.backend.executed(ToolName.INITIATE_TRANSACTION), 1)

    def test_expired_confirmation_rejected_at_execution(self):
        a = self.h.confirmed_transaction("s1", "acc-alice")
        t = self.verified(a).token
        self.h.clock.advance(4)      # token still valid (5s) ...
        self.h.state("s1").confirmations[a.digest()] = dataclasses.replace(
            self.h.state("s1").confirmations[a.digest()], expires_at=self.h.clock.now() - 1)  # ... confirmation not
        r = self.ex.execute(a, t, self.h.state("s1"))
        self.assertIs(r.status, S.REJECTED_PRECONDITION)
        self.assertEqual(self.backend.executed(ToolName.INITIATE_TRANSACTION), 0)

    def test_handler_failure_is_contained_and_ids_stay_spent(self):
        a = self.h.confirmed_transaction("s1", "acc-alice")
        t = self.verified(a).token
        orig = self.backend.initiate_transaction
        d = self.h.sys.catalog.get(ToolName.INITIATE_TRANSACTION)
        object.__setattr__(d, "handler", lambda p: (_ for _ in ()).throw(RuntimeError("db down password=hunter2")))
        try:
            r = self.ex.execute(a, t, self.h.state("s1"))
        finally:
            object.__setattr__(d, "handler", orig)
        self.assertIs(r.status, S.FAILED)
        self.assertNotIn("hunter2", r.detail)
        retry = self.ex.execute(a, t, self.h.state("s1"))                      # no silent retry:
        self.assertIn(retry.status, (S.REJECTED_PRECONDITION, S.REJECTED_REPLAY))  # confirmation is spent
        self.assertEqual(self.backend.executed(ToolName.INITIATE_TRANSACTION), 0)


if __name__ == "__main__":
    unittest.main()
