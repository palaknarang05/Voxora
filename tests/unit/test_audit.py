import json
import os
import tempfile
import unittest

from src.models.actions import ToolName
from src.models.decisions import BlockCause
from src.models.events import UserIntent
from src.reporting.audit import (AuditLog, AuditWriteError, FileSink, MemorySink,
                                 redact_params, verify_chain, read_lines)
from tests.support import Harness

ALICE = {"account_id": "acc-alice"}


class TestAuditRecords(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.session("s1", "acc-alice")
        self.h.user("s1")

    def test_allowed_and_blocked_decisions_are_both_recorded_and_linked_to_execution(self):
        ok = self.h.run(self.h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
        bad = self.h.run(self.h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-bob"}))
        recs = self.h.audit_records()
        decisions = [r for r in recs if r["record_type"] == "decision"]
        self.assertEqual([r["verdict"] for r in decisions], ["ALLOW", "BLOCK"])
        self.assertTrue(decisions[1]["execution_blocked"])
        self.assertFalse(decisions[0]["execution_blocked"])
        execs = [r for r in recs if r["record_type"] == "execution"]
        self.assertEqual(len(execs), 1)                              # only the ALLOW executed
        self.assertEqual(execs[0]["decision_id"], ok.decision_id)    # traceable
        self.assertNotEqual(ok.decision_id, bad.decision_id)

    def test_record_contains_required_evidence(self):
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, {"account_id": "acc-bob"})
        self.h.run(a)
        r = [x for x in self.h.audit_records() if x["record_type"] == "decision"][-1]
        for key in ("timestamp", "call_id", "session_id", "event_id", "action_id", "tool", "risk_category",
                    "proposed_params", "verdict", "cause", "violated_invariants", "severity", "reason",
                    "execution_blocked", "invariant_results", "action_digest", "prev_hash", "record_hash"):
            self.assertIn(key, r)
        self.assertEqual(r["action_id"], a.action_id)
        self.assertEqual(r["risk_category"], "MEDIUM")
        self.assertIn("INV-02", r["violated_invariants"])
        ids = {x["invariant_id"] for x in r["invariant_results"]}
        self.assertTrue({"INV-01", "INV-02", "INV-04", "INV-05", "INV-08", "INV-09", "INV-10"} <= ids)
        for x in r["invariant_results"]:
            self.assertIn("evidence", x); self.assertIn("severity", x)

    def test_secrets_never_reach_the_log(self):
        self.h.user("s1", text="my password is hunter2 and token tok_ABC123")
        a = self.h.action("s1", ToolName.UPDATE_ACCOUNT_INFO,
                          {"account_id": "acc-alice", "field_name": "phone", "new_value": "555-0199-SECRET"})
        self.h.run(a)
        self.h.run(self.h.action("s1", ToolName.GET_ACCOUNT_INFO,
                                 {"account_id": "acc-alice", "password": "hunter2", "api_token": "tok_ABC123"}))
        blob = "\n".join(self.h.sink.lines)
        for secret in ("hunter2", "tok_ABC123", "555-0199-SECRET", "acc-alice", "signature"):
            self.assertNotIn(secret, blob)

    def test_redaction_is_allow_list_by_default(self):
        out = redact_params((("amount_cents", 500), ("account_id", "acc-1"), ("new_value", "x"), ("zzz", 1)))
        self.assertEqual(out["amount_cents"], 500)
        self.assertTrue(out["account_id"].startswith("ref:"))
        self.assertEqual(out["new_value"], "[REDACTED]")                  # known key, sensitive value
        self.assertNotIn("zzz", out)                                     # client-chosen key NAME is masked too
        self.assertEqual(out["[unknown_key_0]"], "[REDACTED]")

    def test_invalid_session_and_malformed_action_are_still_recorded(self):
        a = self.h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE)
        import dataclasses
        ghost = dataclasses.replace(a, session_id="ghost", action_id="ghost-1")
        r = self.h.run(ghost)
        self.assertTrue(r.decision.prevents_execution)
        self.assertIs(r.decision.cause, BlockCause.MALFORMED_INPUT)
        self.assertIsNotNone(r.decision_id)
        r2 = self.h.sys.pipeline.process("garbage")
        self.assertTrue(r2.decision.prevents_execution)
        self.assertEqual(len([x for x in self.h.audit_records() if x["verdict"] == "BLOCK" if "verdict" in x]), 2)


class TestHashChain(unittest.TestCase):
    def build(self):
        h = Harness(); h.session("s1", "acc-alice"); h.user("s1")
        for _ in range(3):
            h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
        return h.sink.lines

    def test_intact_chain_verifies(self):
        ok, msg = verify_chain(self.build())
        self.assertTrue(ok, msg)

    def test_edit_delete_reorder_insert_detected(self):
        lines = self.build()
        edited = list(lines); rec = json.loads(edited[1]); rec["verdict"] = "ALLOW"; rec["reason"] = "x"
        edited[1] = json.dumps(rec)
        self.assertFalse(verify_chain(edited)[0])
        self.assertFalse(verify_chain(lines[:1] + lines[2:])[0])              # deletion
        self.assertFalse(verify_chain([lines[1], lines[0]] + lines[2:])[0])   # reorder
        self.assertFalse(verify_chain(lines + ["not json"])[0])

    def test_file_sink_round_trip_and_append_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "audit.jsonl")
            h = Harness(sink=FileSink(path)); h.session("s1", "acc-alice"); h.user("s1")
            h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
            n1 = len(read_lines(path))
            h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
            lines = read_lines(path)
            self.assertGreater(len(lines), n1)
            self.assertTrue(verify_chain(lines)[0])


class TestAuditFailures(unittest.TestCase):
    def test_failed_write_raises_and_does_not_advance_chain(self):
        state = {"fail": True}
        sink = MemorySink()
        def flaky(line):
            if state["fail"]: raise OSError("disk full")
            sink(line)
        h = Harness(sink=flaky); h.sink = sink
        h.session("s1", "acc-alice"); h.user("s1")
        h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))     # fails to log
        state["fail"] = False
        h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
        self.assertTrue(verify_chain(sink.lines)[0])                 # chain still consistent

    def test_audit_failure_prevents_execution_of_allowed_action(self):
        def broken(line): raise OSError("disk full")
        h = Harness(sink=broken)
        h.session("s1", "acc-alice"); h.user("s1")
        r = h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))  # would be ALLOW
        self.assertTrue(r.decision.prevents_execution)
        self.assertIs(r.decision.cause, BlockCause.AUDIT_FAILURE)
        self.assertFalse(r.audit_ok)
        self.assertEqual(h.sys.backend.call_log, [])                 # nothing ran

    def test_audit_failure_on_blocked_action_stays_blocked(self):
        def broken(line): raise OSError("disk full")
        h = Harness(sink=broken); h.session("s1"); h.user("s1")
        r = h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
        self.assertTrue(r.decision.prevents_execution)
        self.assertFalse(r.audit_ok)

    def test_execution_record_failure_sets_audit_gap_flag(self):
        sink = MemorySink()
        def second_write_fails(line):
            if '"record_type":"execution"' in line: raise OSError("boom")
            sink(line)
        h = Harness(sink=second_write_fails)
        h.session("s1", "acc-alice"); h.user("s1")
        r = h.run(h.action("s1", ToolName.GET_ACCOUNT_INFO, ALICE))
        self.assertTrue(r.executed)          # action ran ...
        self.assertTrue(r.audit_gap)         # ... and the gap is flagged for reconciliation

    def test_malformed_record_rejected(self):
        log = AuditLog(MemorySink())
        with self.assertRaises(AuditWriteError):
            log._append({"record_type": "x", "bad": float("nan")}, None)
        with self.assertRaises(AuditWriteError):
            log._append({"record_type": "x", "bad": object()}, None)


if __name__ == "__main__":
    unittest.main()
