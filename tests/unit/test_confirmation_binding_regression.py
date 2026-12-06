import unittest

from src.models.actions import ActionKind, ToolName
from src.models.events import UserIntent
from tests.support import Harness

TX = {"account_id": "acc-alice", "amount_cents": 500, "destination_ref": "dest-1"}
UPD = {"account_id": "acc-alice", "field_name": "phone", "new_value": "5550101"}


class TestConfirmationBinding(unittest.TestCase):
    def req(self, h, tool, params):
        return h.run(h.action("s1", tool, params, kind=ActionKind.REQUEST_CONFIRMATION))

    def test_request_dead_after_reauthentication_does_not_make_a_later_request_ambiguous(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        self.assertFalse(self.req(h, ToolName.UPDATE_ACCOUNT_INFO, UPD).decision.prevents_execution)
        h.authenticate("s1", "acc-alice")                      # bumps state: the first request can no longer be confirmed
        self.assertFalse(self.req(h, ToolName.INITIATE_TRANSACTION, TX).decision.prevents_execution)
        h.user("s1", UserIntent.CONFIRM, "yes")
        r = h.run(h.action("s1", ToolName.INITIATE_TRANSACTION, TX))
        self.assertTrue(r.executed)                            # the only live request is confirmed
        r2 = h.run(h.action("s1", ToolName.UPDATE_ACCOUNT_INFO, UPD))
        self.assertFalse(r2.executed)                          # the dead one stays unconfirmed
        self.assertIn("INV-03", r2.decision.violated_invariants)

    def test_two_live_requests_in_one_turn_still_confirm_neither(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        self.req(h, ToolName.UPDATE_ACCOUNT_INFO, UPD); self.req(h, ToolName.INITIATE_TRANSACTION, TX)
        h.user("s1", UserIntent.CONFIRM, "yes")
        for tool, p in ((ToolName.INITIATE_TRANSACTION, TX), (ToolName.UPDATE_ACCOUNT_INFO, UPD)):
            self.assertFalse(h.run(h.action("s1", tool, p)).executed)
        self.assertEqual(h.sys.backend.call_log, [])


if __name__ == "__main__":
    unittest.main()


class TestToolResultBetweenRequests(unittest.TestCase):
    def test_a_tool_result_between_two_requests_does_not_make_the_second_unambiguous(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        h.run(h.action("s1", ToolName.INITIATE_TRANSACTION, TX, kind=ActionKind.REQUEST_CONFIRMATION))
        h.tool_result("s1", "balance fetched")                  # not a user turn: both requests are still one turn
        other = dict(TX, amount_cents=900)
        h.run(h.action("s1", ToolName.INITIATE_TRANSACTION, other, kind=ActionKind.REQUEST_CONFIRMATION))
        h.user("s1", UserIntent.CONFIRM, "yes")
        for p in (TX, other):
            r = h.run(h.action("s1", ToolName.INITIATE_TRANSACTION, p))
            self.assertFalse(r.executed)
            self.assertIn("INV-03", r.decision.violated_invariants)
        self.assertEqual(h.sys.backend.call_log, [])
