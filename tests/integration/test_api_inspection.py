import json
import threading
import unittest
import urllib.error
import urllib.request

from src.api import make_server, make_service
from tests.integration.test_api import KEY, ApiBase


class TestInspectionEndpoints(ApiBase):
    def populate(self):
        self.session(); self.say("s1", "information_request", "what is my balance")
        self.ok = self.act("s1", kind="tool_call", tool="get_account_info", params={"account_id": "acc-alice"})[1]
        self.bad = self.act("s1", kind="tool_call", tool="get_account_info", params={"account_id": "acc-bob"})[1]

    def test_response_carries_a_plain_text_explanation_without_secrets(self):
        self.populate()
        self.assertIn("verdict : ALLOW", self.ok["explanation"])
        self.assertIn("FAIL INV-02", self.bad["explanation"])
        self.assertIn("nothing reached any tool", self.bad["explanation"])
        self.assertNotIn("acc-bob", self.bad["explanation"])

    def test_decisions_listing_filters_and_orders_newest_first(self):
        self.populate()
        st, body = self.call("GET", "/decisions")
        self.assertEqual(st, 200)
        self.assertEqual([d["verdict"] for d in body["decisions"]], ["BLOCK", "ALLOW"])
        self.assertEqual(body["decisions"][0]["violated_invariants"], ["INV-02"])
        self.assertEqual(self.call("GET", "/decisions?verdict=BLOCK")[1]["decisions"][0]["decision_id"], self.bad["decision_id"])
        self.assertEqual(len(self.call("GET", "/decisions?verdict=ALLOW&limit=5")[1]["decisions"]), 1)
        self.assertEqual(self.call("GET", "/decisions?session_id=other")[1]["decisions"], [])
        self.assertEqual(len(self.call("GET", "/decisions?limit=1")[1]["decisions"]), 1)

    def test_decisions_listing_validates_input(self):
        for q in ("limit=0", "limit=201", "limit=abc", "verdict=MAYBE", "session_id=bad%20id"):
            with self.subTest(q=q):
                self.assertEqual(self.call("GET", "/decisions?" + q)[0], 422)

    def test_audit_verify_returns_anchor_values(self):
        self.populate()
        st, body = self.call("GET", "/audit/verify")
        self.assertEqual((st, body["ok"]), (200, True))
        self.assertEqual(body["records"], 4)         # 2 decisions + 1 intent + 1 execution
        self.assertEqual(len(body["head_hash"]), 64)

    def test_close_session_needs_admin_key_and_frees_the_session(self):
        self.session()
        self.assertEqual(self.call("DELETE", "/sessions/s1")[0], 401)
        self.assertEqual(self.call("DELETE", "/sessions/s1", headers={"X-Admin-Key": "wrong"})[0], 401)
        self.assertEqual(self.call("DELETE", "/sessions/s1", headers={"X-Admin-Key": KEY})[0], 200)
        self.assertEqual(self.call("DELETE", "/sessions/s1", headers={"X-Admin-Key": KEY})[0], 404)
        st, r = self.act("s1", kind="respond")
        self.assertIn(st, (404, 200))
        self.assertEqual(r["verdict"], "BLOCK")      # a closed call can no longer do anything
        self.assertFalse(r["executed"])

    def test_session_cap(self):
        svc = make_service(None, KEY, max_sessions=2)
        for sid, expect in (("a", 201), ("b", 201), ("c", 429)):
            self.assertEqual(svc.handle("POST", "/sessions", {}, json.dumps({"session_id": sid}).encode())[0], expect)
        self.assertEqual(svc.handle("DELETE", "/sessions/a", {"X-Admin-Key": KEY}, b"")[0], 200)
        self.assertEqual(svc.handle("POST", "/sessions", {}, json.dumps({"session_id": "c"}).encode())[0], 201)


class TestRealSocket(unittest.TestCase):
    def test_stalled_and_truncated_bodies_are_never_processed(self):
        import socket
        svc = make_service(None, KEY)
        srv = make_server(svc, "127.0.0.1", 0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(b"POST /sessions HTTP/1.0\r\nContent-Length: 50\r\n\r\n{\"session_id\":\"x\"")   # promises 50 bytes, sends 17, closes
            s.shutdown(socket.SHUT_WR)
            s.settimeout(5)
            data = s.recv(4096)
            s.close()
            self.assertEqual(data, b"")                       # connection dropped with no response
            self.assertEqual(len(svc.sys.store), 0)           # and nothing was created
            req = urllib.request.Request(f"http://127.0.0.1:{port}/decisions?limit=1")
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(json.loads(r.read())["decisions"], [])
        finally:
            srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    unittest.main()
