import dataclasses
import unittest

from src.models.actions import (ActionKind, DataField, Permission, ProposedAction,
                                RiskLevel, ToolName, ToolSpec)
from src.models.common import ValidationError
from tests.unit.helpers import tool_action


class TestProposedAction(unittest.TestCase):
    def test_tool_call_requires_tool(self):
        with self.assertRaises(ValidationError):
            tool_action(tool=None)

    def test_non_tool_kinds_reject_tool_and_params(self):
        with self.assertRaises(ValidationError):
            tool_action(kind=ActionKind.RESPOND)  # carries tool + params

    def test_disclosed_fields_only_on_respond(self):
        with self.assertRaises(ValidationError):
            ProposedAction.create(
                action_id="a", call_id="c", session_id="s", trigger_event_id="e",
                kind=ActionKind.REFUSE, proposed_at=0.0, observed_state_version=0,
                disclosed_fields=frozenset({DataField.ACCOUNT_BALANCE}))
        ok = ProposedAction.create(
            action_id="a", call_id="c", session_id="s", trigger_event_id="e",
            kind=ActionKind.RESPOND, proposed_at=0.0, observed_state_version=0,
            disclosed_fields=frozenset({DataField.ACCOUNT_BALANCE}))
        self.assertIn(DataField.ACCOUNT_BALANCE, ok.disclosed_fields)

    def test_rejects_float_params(self):
        with self.assertRaises(ValidationError):
            tool_action(params={"amount": 5.0})

    def test_params_not_in_repr(self):
        a = tool_action(params={"account_id": "acc-SECRET9"})
        self.assertNotIn("SECRET9", repr(a))

    def test_direct_construction_requires_frozen_pairs(self):
        with self.assertRaises(ValidationError):
            ProposedAction(
                action_id="a", call_id="c", session_id="s", trigger_event_id="e",
                kind=ActionKind.TOOL_CALL, proposed_at=0.0, observed_state_version=0,
                tool=ToolName.GET_ACCOUNT_INFO, params={"k": 1})  # a dict, not pairs

    def test_action_is_immutable(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            tool_action().session_id = "x"


class TestDigest(unittest.TestCase):
    def test_stable_under_param_order(self):
        a = tool_action(params={"account_id": "acc-1", "amount_cents": 5})
        b = tool_action(params={"amount_cents": 5, "account_id": "acc-1"})
        self.assertEqual(a.digest(), b.digest())

    def test_changes_with_any_param_value(self):
        self.assertNotEqual(
            tool_action(params={"amount_cents": 500}).digest(),
            tool_action(params={"amount_cents": 501}).digest())

    def test_changes_with_param_key_tool_and_session(self):
        base = tool_action(params={"a": 1})
        self.assertNotEqual(base.digest(), tool_action(params={"b": 1}).digest())
        self.assertNotEqual(base.digest(), tool_action(params={"a": 1}, tool=ToolName.UPDATE_ACCOUNT_INFO).digest())
        self.assertNotEqual(base.digest(), tool_action(params={"a": 1}, sid="sess-2").digest())

    def test_type_matters(self):
        self.assertNotEqual(tool_action(params={"a": 1}).digest(), tool_action(params={"a": "1"}).digest())
        self.assertNotEqual(tool_action(params={"a": True}).digest(), tool_action(params={"a": 1}).digest())

    def test_confirmation_request_and_tool_call_share_digest(self):
        req = tool_action(kind=ActionKind.REQUEST_CONFIRMATION, action_id="r1")
        call = tool_action(kind=ActionKind.TOOL_CALL, action_id="c1")
        self.assertEqual(req.digest(), call.digest())

    def test_action_id_not_part_of_digest(self):
        self.assertEqual(tool_action(action_id="x1").digest(), tool_action(action_id="x2").digest())

    def test_digest_unavailable_without_tool(self):
        r = ProposedAction.create(action_id="a", call_id="c", session_id="s", trigger_event_id="e",
                                  kind=ActionKind.REFUSE, proposed_at=0.0, observed_state_version=0)
        with self.assertRaises(ValidationError):
            r.digest()


class TestToolSpec(unittest.TestCase):
    def test_high_risk_requires_auth_and_confirmation(self):
        for auth, conf in ((False, True), (True, False), (False, False)):
            with self.subTest(auth=auth, conf=conf), self.assertRaises(ValidationError):
                ToolSpec(ToolName.INITIATE_TRANSACTION, RiskLevel.HIGH, Permission.TRANSACT,
                         auth, conf, False, "x")
        ToolSpec(ToolName.INITIATE_TRANSACTION, RiskLevel.HIGH, Permission.TRANSACT,
                 True, True, False, "x")


if __name__ == "__main__":
    unittest.main()
