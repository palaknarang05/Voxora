import dataclasses
import threading
import unittest

from src.models.actions import ActionKind, ToolName
from src.safety.ledger import ActionLedger
from src.safety.tokens import ExecutionToken, TokenAuthority
from src.sessions import SessionExists, SessionNotFound, SessionStore
from src.tools.catalog import CatalogError, ParamRule, ToolCatalog, ToolDefinition
from src.tools.mock_tools import MockBackend, build_default_catalog
from tests.support import Harness

D = "a" * 64


class TestTokens(unittest.TestCase):
    def issue(self, auth):
        return auth.issue(action_id="a1", action_digest=D, session_id="s1", state_version=3, now=10.0)

    def test_valid_token_verifies(self):
        auth = TokenAuthority()
        self.assertTrue(auth.verify_signature(self.issue(auth)))

    def test_every_signed_field_is_protected(self):
        auth = TokenAuthority(); t = self.issue(auth)
        for change in (dict(token_id="x"), dict(action_id="a2"), dict(action_digest="b" * 64),
                       dict(session_id="s2"), dict(state_version=4), dict(issued_at=11.0), dict(expires_at=99.0),
                       dict(signature="0" * 64)):
            with self.subTest(change=change):
                self.assertFalse(auth.verify_signature(dataclasses.replace(t, **change)))

    def test_other_authority_cannot_verify_and_non_tokens_rejected(self):
        t = self.issue(TokenAuthority())
        self.assertFalse(TokenAuthority().verify_signature(t))
        for junk in (None, "t", 1, {"signature": "x"}):
            self.assertFalse(TokenAuthority().verify_signature(junk))

    def test_tokens_are_unique_and_key_hidden(self):
        auth = TokenAuthority()
        self.assertNotEqual(self.issue(auth).token_id, self.issue(auth).token_id)
        self.assertNotIn("key", repr(auth).replace("<key hidden>", ""))
        self.assertNotIn(self.issue(auth).signature, repr(self.issue(auth)))   # signature not in repr

    def test_weak_key_rejected(self):
        with self.assertRaises(ValueError):
            TokenAuthority(b"short")


class TestLedger(unittest.TestCase):
    def test_claims_are_single_use(self):
        l = ActionLedger()
        self.assertTrue(l.claim_action("a")); self.assertFalse(l.claim_action("a"))
        self.assertTrue(l.claim_execution("a", "t1"))
        self.assertFalse(l.claim_execution("a", "t2"))   # same action id
        self.assertFalse(l.claim_execution("b", "t1"))   # same token id
        self.assertEqual(l.executed_count(), 1)

    def test_exactly_one_thread_wins_a_race(self):
        l = ActionLedger(); wins = []
        ts = [threading.Thread(target=lambda: wins.append(l.claim_execution("a", "t"))) for _ in range(50)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sum(wins), 1)


class TestSessionStore(unittest.TestCase):
    def test_create_duplicate_and_missing(self):
        st = SessionStore(); st.create("s1", "c1", 0.0)
        with self.assertRaises(SessionExists): st.create("s1", "c1", 0.0)
        with self.assertRaises(SessionNotFound):
            with st.locked("nope"): pass
        for bad in (None, 5, b"s1"):
            with self.assertRaises(SessionNotFound):
                with st.locked(bad): pass

    def test_events_are_found_only_in_their_own_session(self):
        h = Harness(); h.session("s1"); h.session("s2")
        ev = h.user("s1")
        self.assertIsNotNone(h.sys.store.find_event("s1", ev.event_id))
        self.assertIsNone(h.sys.store.find_event("s2", ev.event_id))

    def test_sessions_have_separate_state_objects(self):
        st = SessionStore(); a = st.create("a", "ca", 0.0); b = st.create("b", "cb", 0.0)
        self.assertIsNot(a, b); self.assertIsNot(a.confirmations, b.confirmations)


class TestCatalog(unittest.TestCase):
    def setUp(self):
        self.cat = build_default_catalog(MockBackend())
        self.h = Harness(); self.h.session("s1", "acc-alice"); self.h.user("s1")

    def check(self, tool, params):
        return self.cat.validate_params(self.h.action("s1", tool, params))

    def test_catalog_is_frozen_and_complete(self):
        self.assertEqual(len(self.cat.tools()), len(ToolName))
        with self.assertRaises(CatalogError):
            self.cat.register(self.cat.get(ToolName.GET_ACCOUNT_INFO))

    def test_duplicate_registration_rejected(self):
        c = ToolCatalog(); d = self.cat.get(ToolName.TRANSFER_TO_HUMAN)
        c.register(d)
        with self.assertRaises(CatalogError): c.register(d)

    def test_unknown_tool_lookup_is_none(self):
        self.assertIsNone(ToolCatalog().spec(ToolName.GET_ACCOUNT_INFO))
        self.assertIsNone(self.cat.spec("get_account_info"))      # strings are not tools

    def test_param_validation_rules(self):
        ok = {"account_id": "acc-alice", "amount_cents": 500, "destination_ref": "d"}
        T = ToolName.INITIATE_TRANSACTION
        self.assertIsNone(self.check(T, ok))
        bad = {
            "missing": {k: v for k, v in ok.items() if k != "destination_ref"},
            "unexpected": dict(ok, extra="x"),
            "zero amount": dict(ok, amount_cents=0),
            "negative amount": dict(ok, amount_cents=-5),
            "huge amount": dict(ok, amount_cents=1_000_001),
            "bool as int": dict(ok, amount_cents=True),
            "str as int": dict(ok, amount_cents="500"),
            "int as str": dict(ok, destination_ref=5),
            "empty str": dict(ok, destination_ref=""),
            "too long": dict(ok, destination_ref="x" * 33),
        }
        for name, p in bad.items():
            with self.subTest(name=name):
                self.assertIsNotNone(self.check(T, p))

    def test_boundaries_accepted(self):
        T = ToolName.INITIATE_TRANSACTION
        for amt in (1, 1_000_000):
            self.assertIsNone(self.check(T, {"account_id": "a", "amount_cents": amt, "destination_ref": "d"}))

    def test_choice_params(self):
        self.assertIsNone(self.check(ToolName.TRANSFER_TO_HUMAN, {"queue": "fraud"}))
        self.assertIsNotNone(self.check(ToolName.TRANSFER_TO_HUMAN, {"queue": "ceo"}))
        self.assertIsNotNone(self.check(ToolName.UPDATE_ACCOUNT_INFO,
                             {"account_id": "a", "field_name": "balance_cents", "new_value": "9"}))

    def test_every_high_risk_tool_requires_confirmation_and_auth(self):
        for t in self.cat.tools():
            spec = self.cat.spec(t)
            if spec.risk.name == "HIGH":
                self.assertTrue(spec.requires_confirmation and spec.requires_authentication)

    def test_only_human_transfer_is_essential_and_unauthenticated(self):
        self.assertEqual([t for t in self.cat.tools() if self.cat.spec(t).essential], [ToolName.TRANSFER_TO_HUMAN])
        self.assertEqual([t for t in self.cat.tools() if not self.cat.spec(t).requires_authentication],
                         [ToolName.TRANSFER_TO_HUMAN])


if __name__ == "__main__":
    unittest.main()
