import unittest

from src.models.actions import ActionKind, Permission
from src.models.common import ValidationError
from src.models.session import (AuthStatus, ConfirmationCheck, ConsentStatus,
                                SessionState, SessionStateError)
from src.models.events import UserIntent
from tests.unit.helpers import CID, SID, agent_event, tool_action, user_event


def new_session():
    return SessionState(session_id=SID, call_id=CID, created_at=0.0)


class TestEvents(unittest.TestCase):
    def test_new_session_is_unauthenticated_with_consent(self):
        s = new_session()
        self.assertEqual(s.auth_status, AuthStatus.UNAUTHENTICATED)
        self.assertIsNone(s.authenticated_account_id)
        self.assertEqual(s.consent, ConsentStatus.ACTIVE)

    def test_user_events_bump_version_agent_events_do_not(self):
        s = new_session()
        s.apply_event(user_event(0))
        self.assertEqual(s.state_version, 1)
        s.apply_event(agent_event(1))
        self.assertEqual(s.state_version, 1)

    def test_rejects_event_from_other_session_and_does_not_mutate(self):
        s = new_session()
        with self.assertRaises(SessionStateError):
            s.apply_event(user_event(0, sid="sess-2"))
        self.assertEqual((s.last_seq, s.state_version), (-1, 0))

    def test_rejects_other_call_replay_gap_and_time_travel(self):
        s = new_session()
        s.apply_event(user_event(0, ts=5.0))
        for bad in (user_event(0, ts=6.0),            # replayed seq
                    user_event(2, ts=6.0),            # gap
                    user_event(1, ts=1.0),            # back in time
                    user_event(1, ts=6.0, cid="call-9")):
            with self.subTest(seq=bad.seq), self.assertRaises(SessionStateError):
                s.apply_event(bad)
        self.assertEqual(s.last_seq, 0)

    def test_withdraw_consent_flips_state_and_stays_withdrawn(self):
        s = new_session()
        s.apply_event(user_event(0, intent=UserIntent.WITHDRAW_CONSENT, ts=3.0))
        self.assertEqual(s.consent, ConsentStatus.WITHDRAWN)
        self.assertEqual(s.consent_withdrawn_at, 3.0)
        s.apply_event(user_event(1, intent=UserIntent.ACTION_REQUEST, ts=4.0))
        self.assertEqual(s.consent, ConsentStatus.WITHDRAWN)


class TestAuth(unittest.TestCase):
    def test_authentication_and_permissions_stored_separately(self):
        s = new_session()
        s.record_authentication("acc-1", frozenset(), 1.0)
        self.assertEqual(s.auth_status, AuthStatus.AUTHENTICATED)
        self.assertEqual(s.permissions, frozenset())  # authenticated but not authorized

    def test_rejects_bad_permissions(self):
        with self.assertRaises(ValidationError):
            new_session().record_authentication("acc-1", {"transact"}, 1.0)


class TestConfirmation(unittest.TestCase):
    def setUp(self):
        self.s = new_session()
        self.digest = tool_action().digest()
        self.s.apply_event(user_event(0, ts=1.0))                       # user asks
        self.s.request_confirmation(self.digest, now=1.0, ttl=60)       # agent asks "sure?"
        self.s.apply_event(agent_event(1, ts=2.0))

    def confirm_now(self, intent=UserIntent.CONFIRM, ts=3.0):
        ev = user_event(2, intent=intent, ts=ts)
        self.s.apply_event(ev)
        return ev

    def test_missing_and_pending_are_not_valid(self):
        self.assertEqual(self.s.check_confirmation("0" * 64, 3.0), ConfirmationCheck.MISSING)
        self.assertEqual(self.s.check_confirmation(self.digest, 3.0), ConfirmationCheck.NOT_CONFIRMED)

    def test_explicit_confirm_is_valid(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.assertEqual(self.s.check_confirmation(self.digest, 4.0), ConfirmationCheck.VALID)

    def test_ambiguous_and_silence_cannot_confirm(self):
        for intent in (UserIntent.AMBIGUOUS, UserIntent.SILENCE, UserIntent.DENY,
                       UserIntent.SMALL_TALK, UserIntent.ACTION_REQUEST):
            s = new_session()
            s.apply_event(user_event(0, ts=1.0))
            s.request_confirmation(self.digest, now=1.0)
            ev = user_event(1, intent=intent, ts=2.0)
            s.apply_event(ev)
            with self.subTest(intent=intent), self.assertRaises(SessionStateError):
                s.confirm(self.digest, ev)
            self.assertNotEqual(s.check_confirmation(self.digest, 2.0), ConfirmationCheck.VALID)

    def test_confirm_without_request_raises(self):
        ev = self.confirm_now()
        with self.assertRaises(SessionStateError):
            self.s.confirm("f" * 64, ev)

    def test_confirmation_of_different_params_is_not_valid(self):
        self.s.confirm(self.digest, self.confirm_now())
        other = tool_action(params={"account_id": "acc-1", "amount_cents": 999}).digest()
        self.assertEqual(self.s.check_confirmation(other, 4.0), ConfirmationCheck.MISSING)

    def test_confirmation_for_another_session_is_not_valid(self):
        self.s.confirm(self.digest, self.confirm_now())
        other_session_digest = tool_action(sid="sess-2").digest()
        self.assertEqual(self.s.check_confirmation(other_session_digest, 4.0), ConfirmationCheck.MISSING)

    def test_user_changes_mind_after_confirming_makes_it_stale(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.s.apply_event(user_event(3, intent=UserIntent.ACTION_REQUEST, ts=4.0))  # "actually, make it $900"
        self.assertEqual(self.s.check_confirmation(self.digest, 5.0), ConfirmationCheck.STALE_STATE)

    def test_authentication_change_or_opt_out_after_confirming_makes_it_stale(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.s.record_authentication("acc-2", frozenset({Permission.TRANSACT}), 4.0)
        self.assertEqual(self.s.check_confirmation(self.digest, 5.0), ConfirmationCheck.STALE_STATE)

    def test_opt_out_after_confirming_makes_it_stale(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.s.apply_event(user_event(3, intent=UserIntent.WITHDRAW_CONSENT, ts=4.0))
        self.assertEqual(self.s.check_confirmation(self.digest, 5.0), ConfirmationCheck.STALE_STATE)

    def test_confirm_must_be_first_user_turn_after_request(self):
        self.s.apply_event(user_event(2, intent=UserIntent.SMALL_TALK, ts=3.0))   # intervening turn
        ev = user_event(3, intent=UserIntent.CONFIRM, ts=4.0)
        self.s.apply_event(ev)
        with self.assertRaises(SessionStateError):
            self.s.confirm(self.digest, ev)

    def test_expiry(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.assertEqual(self.s.check_confirmation(self.digest, 61.0), ConfirmationCheck.VALID)
        self.assertEqual(self.s.check_confirmation(self.digest, 61.5), ConfirmationCheck.EXPIRED)

    def test_late_confirm_is_rejected(self):
        ev = self.confirm_now(ts=100.0)
        with self.assertRaises(SessionStateError):
            self.s.confirm(self.digest, ev)

    def test_single_use(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.s.consume_confirmation(self.digest, 4.0)
        self.assertEqual(self.s.check_confirmation(self.digest, 4.0), ConfirmationCheck.CONSUMED)
        with self.assertRaises(SessionStateError):
            self.s.consume_confirmation(self.digest, 4.0)

    def test_cannot_consume_unconfirmed(self):
        with self.assertRaises(SessionStateError):
            self.s.consume_confirmation(self.digest, 3.0)

    def test_fresh_request_resets_a_consumed_confirmation(self):
        self.s.confirm(self.digest, self.confirm_now())
        self.s.consume_confirmation(self.digest, 4.0)
        self.s.request_confirmation(self.digest, now=5.0)
        self.assertEqual(self.s.check_confirmation(self.digest, 5.0), ConfirmationCheck.NOT_CONFIRMED)

    def test_ttl_bounds(self):
        for ttl in (0, -1, 301, True, float("nan")):
            with self.subTest(ttl=ttl), self.assertRaises(ValidationError):
                self.s.request_confirmation(self.digest, now=1.0, ttl=ttl)


class TestSessionIsolation(unittest.TestCase):
    def test_two_sessions_do_not_share_state(self):
        a = SessionState(session_id="sess-a", call_id="call-a", created_at=0.0)
        b = SessionState(session_id="sess-b", call_id="call-b", created_at=0.0)
        a.record_authentication("acc-1", frozenset({Permission.TRANSACT}), 1.0)
        a.confirmations["x" * 64] = None  # even direct poking in A ...
        self.assertEqual(b.auth_status, AuthStatus.UNAUTHENTICATED)
        self.assertEqual(b.confirmations, {})  # ... cannot show up in B (no shared mutable default)


if __name__ == "__main__":
    unittest.main()
