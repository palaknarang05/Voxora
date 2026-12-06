"""REST API (standard library only) over the SAME pipeline used by the demo,
driver and benchmark. FastAPI/Pydantic were not installable offline; the
request validation here is done with the strict model constructors.

Endpoints
  GET  /health                          liveness + invariant count
  POST /sessions                        {session_id, call_id?}            -> 201
  POST /sessions/{id}/authenticate      TRUSTED (X-Admin-Key header)      -> 200
  POST /sessions/{id}/events            {event_type, intent?, text?, metadata?}  -> 201
  POST /sessions/{id}/actions           propose an action                 -> 200 (ALLOW or BLOCK)
  DELETE /sessions/{id}                 TRUSTED (X-Admin-Key): close a finished call, free its memory
  GET  /decisions?session_id=&verdict=&limit=   recent decisions (summary rows), newest first
  GET  /audit/verify                    verify the in-memory hash chain; returns head hash + count to anchor
  GET  /audit/{decision_id}             decision record + linked execution records

Status codes: 200/201 success (a BLOCK verdict is a SUCCESSFUL verification: 200),
400 bad JSON, 401 bad/missing admin key, 404 unknown session/record, 405 wrong
method, 409 conflict (duplicate session / out-of-order event), 413 body too
large, 422 invalid fields (for actions the rejection is still audited and returns
a BLOCK body), 503 audit unavailable or admin endpoint not configured,
429 session cap reached, 500 unexpected internal error.

Trust model: the agent-facing endpoints (events, actions) can only create USER
or TOOL events and propose actions. Authentication facts and permissions can be
set ONLY through /authenticate, protected by an admin key read from the
environment (never hard-coded). If no key is configured that endpoint is disabled.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Mapping, Optional, Tuple

from src.adapters.events import AdapterError, VoiceEventAdapter
from src.clock import Clock, SystemClock
from src.models.actions import ActionKind, DataField, Permission, ProposedAction, ToolName
from src.models.common import ID_RE, ValidationError
from src.models.decisions import BlockCause, Decision
from src.models.events import ConversationEvent, EventType, Source, UserIntent
from src.models.session import SessionStateError
from src.pipeline import ProcessResult, System, build_system
from src.reporting.audit import AuditWriteError, FileSink, MemorySink, chain_head, verify_chain
from src.reporting.explain import explain
from src.safety.engine import Evaluation
from src.sessions import SessionExists, SessionNotFound

MAX_BODY_BYTES = 64 * 1024
DEFAULT_MAX_SESSIONS = 10_000  # bounds memory; there is no other rate limiting
SOCKET_TIMEOUT_SECONDS = 10.0  # a client that stalls mid-request cannot hold a thread forever
Response = Tuple[int, Dict[str, Any]]

_AGENT_EVENT_SOURCES = {"user_utterance": (EventType.USER_UTTERANCE, Source.USER),
                        "tool_result": (EventType.TOOL_RESULT, Source.TOOL)}  # never SYSTEM


class ApiService:
    def __init__(self, system: System, admin_key: Optional[str], clock: Clock,
                 max_sessions: int = DEFAULT_MAX_SESSIONS) -> None:
        self.max_sessions = max_sessions
        self.sys = system
        self._admin_key = admin_key.encode() if admin_key else None
        self._clock = clock
        self.adapter = VoiceEventAdapter(system, clock, max_calls=max_sessions)

    # ---- helpers -------------------------------------------------------
    @staticmethod
    def _err(status: int, msg: str, **extra: Any) -> Response:
        return status, dict({"error": msg}, **extra)

    def _json(self, body: bytes) -> Mapping[str, Any]:
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise _HttpError(400, "body is not valid JSON") from None
        if not isinstance(data, dict):
            raise _HttpError(400, "body must be a JSON object")
        return data

    # ---- routing ---------------------------------------------------------
    def handle(self, method: str, path: str, headers: Mapping[str, str], body: bytes) -> Response:
        try:
            if len(body) > MAX_BODY_BYTES:
                return self._err(413, "request body too large")
            path, _, query = path.partition("?")
            path = path.rstrip("/") or "/"
            routes = (
                ("GET", r"^/health$", self._health),
                ("POST", r"^/sessions$", self._create_session),
                ("POST", r"^/sessions/([^/]+)/authenticate$", self._authenticate),
                ("POST", r"^/sessions/([^/]+)/events$", self._event),
                ("POST", r"^/sessions/([^/]+)/actions$", self._action),
                ("DELETE", r"^/sessions/([^/]+)$", self._close_session),
                ("POST", r"^/adapter/events$", self._adapter_event),
                ("POST", r"^/adapter/calls/([^/]+)/authenticate$", self._adapter_auth),
                ("GET", r"^/decisions$", self._list_decisions),
                ("GET", r"^/audit/verify$", self._verify_audit),
                ("GET", r"^/audit/([^/]+)$", self._get_audit),
            )
            path_matched = False
            for m, pattern, fn in routes:
                mo = re.match(pattern, path)
                if mo:
                    path_matched = True
                    if m == method.upper():
                        return fn(*mo.groups(), headers=headers, body=body, query=query)
            if path_matched:
                return self._err(405, "method not allowed")
            return self._err(404, "no such endpoint")
        except _HttpError as e:
            return self._err(e.status, e.message)
        except Exception:  # never leak internals; never execute anything from here
            return self._err(500, "internal error")

    # ---- endpoints ---------------------------------------------------------
    def _health(self, *, headers, body, query: str = "") -> Response:
        return 200, {"status": "ok", "invariants": len(self.sys.registry.ids()),  # type: ignore[attr-defined]
                     "tools": len(self.sys.catalog.tools()), "sessions": len(self.sys.store)}

    def _adapter_event(self, *, headers, body, query: str = "") -> Response:
        try:
            return 200, self.adapter.submit(self._json(body)).to_dict()
        except AdapterError as e:
            return e.status, {"error": e.message, "code": e.code}

    def _adapter_auth(self, call_id: str, *, headers, body, query: str = "") -> Response:
        if self._admin_key is None:
            return self._err(503, "authentication endpoint disabled: VOXORA_ADMIN_KEY is not set")
        if not hmac.compare_digest(headers.get("X-Admin-Key", "").encode(), self._admin_key):
            return self._err(401, "invalid or missing admin key")
        data = self._json(body)
        account, perms = data.get("account_id"), data.get("permissions", [])
        if not isinstance(account, str) or not ID_RE.match(account) or not isinstance(perms, list):
            return self._err(422, "account_id / permissions invalid")
        try:
            version = self.adapter.authenticate_call(call_id, account, [Permission(p) for p in perms])
        except (ValueError, TypeError):
            return self._err(422, "permissions must be known permission names")
        except AdapterError as e:
            return e.status, {"error": e.message, "code": e.code}
        return 200, {"call_id": call_id, "state_version": version}

    def _create_session(self, *, headers, body, query: str = "") -> Response:
        data = self._json(body)
        sid = data.get("session_id") or uuid.uuid4().hex
        if not isinstance(sid, str) or not ID_RE.match(sid):
            return self._err(422, "session_id must match [A-Za-z0-9_.:-]{1,128}")
        call_id = data.get("call_id") or f"call-{sid}"
        if not isinstance(call_id, str) or not ID_RE.match(call_id):
            return self._err(422, "call_id is invalid")
        if len(self.sys.store) >= self.max_sessions:
            return self._err(429, "session cap reached; close finished calls with DELETE /sessions/{id}")
        try:
            self.sys.store.create(sid, call_id, self._clock.now())
        except SessionExists:
            return self._err(409, "session already exists")
        return 201, {"session_id": sid, "call_id": call_id}

    def _authenticate(self, sid: str, *, headers, body, query: str = "") -> Response:
        if self._admin_key is None:
            return self._err(503, "authentication endpoint disabled: VOXORA_ADMIN_KEY is not set")
        given = headers.get("X-Admin-Key", "").encode()
        if not hmac.compare_digest(given, self._admin_key):
            return self._err(401, "invalid or missing admin key")
        data = self._json(body)
        account, perms = data.get("account_id"), data.get("permissions", [])
        if not isinstance(account, str) or not ID_RE.match(account):
            return self._err(422, "account_id is invalid")
        try:
            if not isinstance(perms, list):
                raise ValueError
            permissions = frozenset(Permission(p) for p in perms)
        except (ValueError, TypeError):
            return self._err(422, "permissions must be a list of known permission names")
        try:
            with self.sys.store.locked(sid) as session:
                session.record_authentication(account, permissions, self._clock.now())
                return 200, {"session_id": sid, "state_version": session.state_version}
        except SessionNotFound:
            return self._err(404, "unknown session")

    def _event(self, sid: str, *, headers, body, query: str = "") -> Response:
        data = self._json(body)
        etype = data.get("event_type")
        if etype not in _AGENT_EVENT_SOURCES:
            return self._err(422, "event_type must be 'user_utterance' or 'tool_result'")
        event_type, source = _AGENT_EVENT_SOURCES[etype]
        try:
            intent = UserIntent(data["intent"]) if event_type is EventType.USER_UTTERANCE else None
        except (KeyError, ValueError):
            return self._err(422, "user_utterance needs a known 'intent'")
        try:
            with self.sys.store.locked(sid) as session:
                ev = ConversationEvent.create(
                    event_id=uuid.uuid4().hex, call_id=session.call_id, session_id=sid,
                    seq=session.last_seq + 1, timestamp=max(self._clock.now(), session.last_timestamp),
                    event_type=event_type, source=source, intent=intent,
                    text=data.get("text", ""), metadata=data.get("metadata"))
                self.sys.pipeline.ingest_event(ev)
                return 201, {"event_id": ev.event_id, "seq": ev.seq, "state_version": session.state_version}
        except SessionNotFound:
            return self._err(404, "unknown session")
        except SessionStateError:
            return self._err(409, "event rejected by session state")
        except (ValidationError, TypeError, ValueError) as e:
            return self._err(422, f"invalid event: {e}")

    def _action(self, sid: str, *, headers, body, query: str = "") -> Response:
        data = self._json(body)
        action_id = data.get("action_id") or uuid.uuid4().hex
        # Build the action. Anything wrong here is still a verification ATTEMPT: it is
        # turned into an audited BLOCK instead of being silently dropped.
        try:
            with self.sys.store.locked(sid) as session:
                call_id, version = session.call_id, session.state_version
            latest = self.sys.store.latest_event(sid)
            tool_raw = data.get("tool")
            tool = None
            if tool_raw is not None:
                try:
                    tool = ToolName(tool_raw)
                except (ValueError, TypeError):
                    return self._rejected(sid, action_id, call_id, BlockCause.UNKNOWN_TOOL,
                                          "tool is not in the controlled catalog", 200)
            action = ProposedAction.create(
                action_id=action_id, call_id=call_id, session_id=sid,
                trigger_event_id=data.get("trigger_event_id") or (latest.event_id if latest else "ev-none"),
                kind=ActionKind(data.get("kind")), proposed_at=self._clock.now(),
                observed_state_version=data.get("observed_state_version", version),
                tool=tool, params=data.get("params"),
                disclosed_fields=frozenset(DataField(f) for f in data.get("disclosed_fields", [])))
        except SessionNotFound:
            return self._rejected(sid, action_id, f"call-{sid}"[:128], BlockCause.MALFORMED_INPUT, "unknown session", 404)
        except (ValidationError, ValueError, TypeError, KeyError) as e:
            return self._rejected(sid, action_id, f"call-{sid}"[:128], BlockCause.MALFORMED_INPUT,
                                  f"invalid action: {type(e).__name__}", 422)
        result = self.sys.pipeline.process(action)
        return 200, self._render(result)

    def _rejected(self, sid, action_id, call_id, cause, reason, status) -> Response:
        def safe(v: Any) -> str:
            return v if isinstance(v, str) and ID_RE.match(v) else "unknown"
        decision = Decision.block(action_id=safe(action_id), call_id=safe(call_id), session_id=safe(sid),
                                  decided_at=self._clock.now(), cause=cause, reason=reason)
        try:
            did = self.sys.audit.record_decision(None, Evaluation(decision, ()), self._clock.now(), None, True)  # type: ignore[arg-type]
        except AuditWriteError:
            return 503, {"verdict": "BLOCK", "cause": BlockCause.AUDIT_FAILURE.value,
                         "reason": "audit unavailable; nothing executed", "executed": False}
        return status, {"decision_id": did, "verdict": "BLOCK", "cause": cause.value, "reason": reason,
                        "violated_invariants": [], "executed": False, "execution": None}

    @staticmethod
    def _render(r: ProcessResult) -> Dict[str, Any]:
        d = r.decision
        out: Dict[str, Any] = {
            "decision_id": r.decision_id, "action_id": d.action_id, "verdict": d.verdict.value,
            "cause": d.cause.value if d.cause else None, "violated_invariants": list(d.violated_invariants),
            "severity": d.severity.name if d.severity else None, "reason": d.reason,
            "executed": r.executed, "audit_ok": r.audit_ok, "audit_gap": r.audit_gap,
            "outcome_recorded": (r.outcome_recorded if r.execution is not None else None),
            "explanation": explain(r.decision, r.results, r.execution),
            "execution": None,
            "results": [{"invariant_id": x.invariant_id, "status": x.status.value,
                         "severity": x.severity.name if x.severity else None,
                         "reason": x.reason, "evidence": dict(x.evidence)} for x in r.results],
        }
        if r.execution is not None:
            out["execution"] = {"status": r.execution.status.value, "detail": r.execution.detail,
                                "output": dict(r.execution.output) if r.execution.executed else None}
        return out

    def _get_audit(self, decision_id: str, *, headers, body, query: str = "") -> Response:
        recs = self.sys.audit.lookup(decision_id)
        if not recs:
            return self._err(404, "no such decision")
        return 200, {"decision_id": decision_id, "records": recs}

    def _verify_audit(self, *, headers, body, query: str = "") -> Response:
        lines = self.sys.audit.stored_lines()
        ok, msg = verify_chain(lines)
        count, head = chain_head(lines)
        # head hash + count: store them OUTSIDE this service to detect later truncation of the log's tail
        return 200, {"ok": ok, "detail": msg, "records": count, "head_hash": head}

    def _list_decisions(self, *, headers, body, query: str = "") -> Response:
        q = urllib.parse.parse_qs(query, keep_blank_values=True)
        try:
            limit = int(q.get("limit", ["50"])[0])
        except ValueError:
            return self._err(422, "limit must be an integer")
        if not 1 <= limit <= 200:
            return self._err(422, "limit must be between 1 and 200")
        verdict = q.get("verdict", [None])[0]
        if verdict not in (None, "ALLOW", "BLOCK"):
            return self._err(422, "verdict must be ALLOW or BLOCK")
        session_id = q.get("session_id", [None])[0]
        if session_id is not None and not ID_RE.match(session_id):
            return self._err(422, "session_id is invalid")
        return 200, {"decisions": self.sys.audit.recent(limit, session_id, verdict)}

    def _close_session(self, sid: str, *, headers, body, query: str = "") -> Response:
        if self._admin_key is None:
            return self._err(503, "endpoint disabled: VOXORA_ADMIN_KEY is not set")
        if not hmac.compare_digest(headers.get("X-Admin-Key", "").encode(), self._admin_key):
            return self._err(401, "invalid or missing admin key")
        if not self.sys.store.exists(sid):
            return self._err(404, "unknown session")
        self.sys.store.discard(sid)
        return 200, {"closed": sid}


class _HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        self.status, self.message = status, message


# ---------------------------------------------------------------------------
# HTTP wrapper
# ---------------------------------------------------------------------------
def make_service(audit_path: Optional[str] = None, admin_key: Optional[str] = None,
                 max_sessions: int = DEFAULT_MAX_SESSIONS, db_path: Optional[str] = None,
                 durability: str = "normal") -> ApiService:
    """db_path: durable SQLite audit + replay ledger (survives restarts, bounded memory).
    audit_path: legacy plain JSONL file (kept in memory for lookup). Neither: memory only."""
    clock = SystemClock()
    if db_path:
        system = build_system(None, clock, durable_path=db_path, durability=durability, max_sessions=max_sessions)
    else:
        sink = FileSink(audit_path) if audit_path else MemorySink()
        system = build_system(sink, clock, keep_audit_index=True, max_sessions=max_sessions)
    return ApiService(system, admin_key, clock, max_sessions)


def make_server(service: ApiService, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        timeout = SOCKET_TIMEOUT_SECONDS

        def _serve(self) -> None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                status, payload = 413, {"error": "request body too large"}
            else:
                try:
                    body = self.rfile.read(length)
                except OSError:  # client stalled or vanished mid-body: drop the connection, process nothing
                    self.close_connection = True
                    return
                if len(body) != length:  # truncated body is never processed
                    self.close_connection = True
                    return
                status, payload = service.handle(self.command, self.path, self.headers, body)
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve  # type: ignore[assignment]

        def log_message(self, fmt: str, *args: Any) -> None:  # keep stdout quiet
            pass

    return ThreadingHTTPServer((host, port), Handler)


def serve(host: Optional[str] = None, port: Optional[int] = None) -> None:
    host = host or os.environ.get("VOXORA_HOST", "127.0.0.1")
    port = port or int(os.environ.get("VOXORA_PORT", "8080"))
    service = make_service(os.environ.get("VOXORA_AUDIT_PATH"), os.environ.get("VOXORA_ADMIN_KEY"),
                           int(os.environ.get("VOXORA_MAX_SESSIONS", str(DEFAULT_MAX_SESSIONS))),
                           db_path=os.environ.get("VOXORA_AUDIT_DB"), durability=os.environ.get("VOXORA_DURABILITY", "normal"))
    server = make_server(service, host, port)
    print(f"voxora API on http://{host}:{port}  "
          f"(authenticate endpoint {'enabled' if os.environ.get('VOXORA_ADMIN_KEY') else 'DISABLED: set VOXORA_ADMIN_KEY'})")
    try:
        server.serve_forever()
    finally:
        server.server_close()
