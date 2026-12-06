import contextlib
import io
import os
import tempfile
import unittest

from src.demo import run_demo
from src.main import main
from src.models.actions import ActionKind, ToolName
from src.models.events import UserIntent
from src.models.session import SessionStateError
from src.reporting.audit import read_lines, verify_chain
from src.sessions import SessionNotFound
from tests.support import Harness


class TestFullWorkflow(unittest.TestCase):
    def test_agent_to_executor_to_audit_flow(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        allowed = h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"}))
        blocked = h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-bob"}))
        self.assertTrue(allowed.executed)
        self.assertFalse(blocked.executed)
        self.assertEqual(h.sys.backend.call_log, [("get_account_info", "acc-alice")])
        kinds = [(r["record_type"], r.get("verdict")) for r in h.audit_records()]
        self.assertEqual(kinds, [("decision", "ALLOW"), ("intent", None), ("execution", None), ("decision", "BLOCK")])

    def test_confirmation_request_registers_state_only_when_allowed(self):
        h = Harness(); h.session("s1"); h.user("s1")           # unauthenticated
        tx = {"account_id": "acc-alice", "amount_cents": 5, "destination_ref": "d"}
        r = h.run(h.action("s1", ToolName.INITIATE_TRANSACTION, tx, kind=ActionKind.REQUEST_CONFIRMATION))
        self.assertTrue(r.decision.prevents_execution)
        self.assertEqual(h.state("s1").confirmations, {})       # a blocked request leaves no pending confirmation

    def test_event_intake_rejects_bad_events_and_unknown_sessions(self):
        h = Harness(); h.session("s1")
        h.user("s1")
        from src.models.events import ConversationEvent, EventType, Source
        replay = ConversationEvent.create(event_id="x1", call_id="call-s1", session_id="s1", seq=0, timestamp=99.0,
                                          event_type=EventType.USER_UTTERANCE, source=Source.USER, intent=UserIntent.CONFIRM)
        with self.assertRaises(SessionStateError):
            h.sys.pipeline.ingest_event(replay)                 # replayed sequence number
        ghost = ConversationEvent.create(event_id="x2", call_id="call-g", session_id="ghost", seq=0, timestamp=1.0,
                                         event_type=EventType.USER_UTTERANCE, source=Source.USER, intent=UserIntent.CONFIRM)
        with self.assertRaises(SessionNotFound):
            h.sys.pipeline.ingest_event(ghost)

    def test_closed_session_cannot_be_used(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        a = h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"})
        h.sys.store.discard("s1")
        r = h.run(a)
        self.assertTrue(r.decision.prevents_execution)
        self.assertEqual(h.sys.backend.call_log, [])


class TestExecutorIsOnlyCalledForAllow(unittest.TestCase):
    def test_executor_is_never_even_invoked_for_a_block(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        calls = []
        real = h.sys.executor.execute
        h.sys.executor.execute = lambda *a, **k: (calls.append(a), real(*a, **k))[1]
        for params in ({"account_id": "acc-bob"}, {"account_id": "acc-alice", "role": "admin"}):
            h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, params))
        self.assertEqual(calls, [])                       # BLOCK: executor not reached at all
        h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-alice"}))
        self.assertEqual(len(calls), 1)                   # ALLOW: reached exactly once


class TestDemoAndCli(unittest.TestCase):
    def test_demo_all_scenarios_match_and_audit_chain_verifies(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            path = os.path.join(d, "a.jsonl")
            self.assertEqual(run_demo(path), 0)
            self.assertTrue(verify_chain(read_lines(path))[0])
        text = out.getvalue()
        self.assertIn("matched expectation: 17", text)
        self.assertNotIn("MISMATCH", text)

    def test_demo_is_deterministic_apart_from_random_token_ids(self):
        def decisions():
            with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
                path = os.path.join(d, "a.jsonl"); run_demo(path)
                import json
                return [(r["action_id"], r["verdict"], r["violated_invariants"], r["reason"])
                        for r in map(json.loads, read_lines(path)) if r["record_type"] == "decision"]
        self.assertEqual(decisions(), decisions())

    def test_default_cli_runs_demo(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--audit-path", os.path.join(d, "x.jsonl")]), 0)


if __name__ == "__main__":
    unittest.main()
