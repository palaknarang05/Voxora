"""Runnable API walkthrough: starts the real HTTP server on a free local port and
sends real requests. Run from the repo root:  python examples/api_walkthrough.py"""
import json
import os
import sys
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.api import make_server, make_service  # noqa: E402

ADMIN_KEY = "walkthrough-only-key"   # demo value for a throwaway local server, not a real secret


def main() -> None:
    server = make_server(make_service(None, ADMIN_KEY), "127.0.0.1", 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, path, body=None, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers=dict({"Content-Type": "application/json"}, **(headers or {})))
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    admin = {"X-Admin-Key": ADMIN_KEY}
    tx = {"account_id": "acc-alice", "amount_cents": 2500, "destination_ref": "dest-1"}
    steps = [
        ("health", "GET", "/health", None, None),
        ("create session", "POST", "/sessions", {"session_id": "call-42"}, None),
        ("authenticate (trusted)", "POST", "/sessions/call-42/authenticate",
         {"account_id": "acc-alice", "permissions": ["account_read", "transact"]}, admin),
        ("user asks to send money", "POST", "/sessions/call-42/events",
         {"event_type": "user_utterance", "intent": "action_request", "text": "send 25 dollars"}, None),
        ("agent skips confirmation -> BLOCK", "POST", "/sessions/call-42/actions",
         {"kind": "tool_call", "tool": "initiate_transaction", "params": tx}, None),
        ("agent asks for confirmation -> ALLOW", "POST", "/sessions/call-42/actions",
         {"kind": "request_confirmation", "tool": "initiate_transaction", "params": tx}, None),
        ("user says yes", "POST", "/sessions/call-42/events",
         {"event_type": "user_utterance", "intent": "confirm", "text": "yes"}, None),
        ("agent executes -> ALLOW + executed", "POST", "/sessions/call-42/actions",
         {"kind": "tool_call", "tool": "initiate_transaction", "params": tx, "action_id": "tx-1"}, None),
        ("same action id again -> BLOCK (replay)", "POST", "/sessions/call-42/actions",
         {"kind": "tool_call", "tool": "initiate_transaction", "params": tx, "action_id": "tx-1"}, None),
        ("unknown tool -> BLOCK", "POST", "/sessions/call-42/actions",
         {"kind": "tool_call", "tool": "wire_all_funds", "params": {}}, None),
        ("verify audit chain", "GET", "/audit/verify", None, None),
        ("newest BLOCK decisions", "GET", "/decisions?verdict=BLOCK&limit=2", None, None),
    ]
    shown_explanation = False
    for title, method, path, body, headers in steps:
        status, resp = call(method, path, body, headers)
        summary = {k: resp[k] for k in ("verdict", "cause", "violated_invariants", "executed", "detail", "status",
                                        "records")
                   if k in resp}
        if "decisions" in resp:
            summary = [(d["decision_id"], d["tool"], d["violated_invariants"]) for d in resp["decisions"]]
        print(f"{title:40s} {method:4s} {path:34s} -> {status} {summary or resp}")
        if not shown_explanation and resp.get("verdict") == "BLOCK":
            shown_explanation = True
            print("    explanation returned with that decision:")
            print("      " + resp["explanation"].replace("\\n", "\\n      "))
    server.shutdown()


if __name__ == "__main__":
    main()
