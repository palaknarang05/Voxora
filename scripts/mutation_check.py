"""Mutation check: inject one deliberate bug at a time into security-critical
code (in a TEMPORARY COPY of the repo) and confirm the test suite fails.

  python scripts/mutation_check.py                  # all mutants
  python scripts/mutation_check.py --list           # enumerate mutants
  python scripts/mutation_check.py --start 1 --end 8  # run a 1-based batch

Exit status 0 only if every mutant was KILLED (suite failed) and every
mutation pattern was found. A SURVIVOR is a real signal: either a test gap or
an equivalent mutant that needs an explanation.
Limitations: hand-picked mutants, not an exhaustive tool such as mutmut.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

MUTANTS = [
    # (label, file, old, new)
    ("engine: check exception treated as PASS", "src/safety/engine.py", 'return self._err(inv_id, sev, "exception", f"check raised {type(exc).__name__}")', "return InvariantResult.passed(inv_id)"),
    ("engine: check timeout ignored", "src/safety/engine.py", "if self._timer() - start > self._timeout:", "if False:"),
    ("engine: invalid check result accepted", "src/safety/engine.py", "if not isinstance(result, InvariantResult) or result.invariant_id != inv_id:", "if False:"),
    ("engine: verification errors do not block", "src/safety/engine.py", "        if errors:\n            cause", "        if False:\n            cause"),
    ("engine: violations do not block", "src/safety/engine.py", "        if violations:\n            sev", "        if False:\n            sev"),
    ("engine: duplicate claim ignored", "src/safety/engine.py", "not first_time", "False"),
    ("engine: parameters not validated", "src/safety/engine.py", "if problem is not None:\n                return self._block_only", "if False:\n                return self._block_only"),
    ("executor: signature not verified", "src/tools/executor.py", "if not self._authority.verify_signature(token):", "if False:"),
    ("executor: expiry ignored", "src/tools/executor.py", "if now > token.expires_at:", "if False:"),
    ("executor: MODIFIED PARAMETERS accepted (digest binding dropped)", "src/tools/executor.py", "or token.action_digest != action.digest()", "or False"),
    ("executor: action-id binding dropped", "src/tools/executor.py", "token.action_id != action.action_id", "False"),
    ("executor: stale session state accepted", "src/tools/executor.py", "if token.state_version != session.state_version:", "if False:"),
    ("executor: live preconditions not re-checked", "src/tools/executor.py", "        if failed:\n", "        if False:\n"),
    ("executor: replay claim skipped", "src/tools/executor.py", "if not self._ledger.claim_execution(scoped_key(action.session_id, action.action_id), token.token_id):", "if False:"),
    ("executor: confirmation not consumed", "src/tools/executor.py", "if definition.spec.requires_confirmation:", "if False:"),
    ("executor: parameters not validated", "src/tools/executor.py", "if problem is not None:\n            return ExecutionResult(S.REJECTED_INVALID_PARAMS", "if False:\n            return ExecutionResult(S.REJECTED_INVALID_PARAMS"),
    ("INV-01: authentication requirement ignored", "src/safety/invariants.py", '        if _authenticated(ctx):\n            return InvariantResult.passed(inv, ev)\n        return InvariantResult.violated(inv, "protected tool', '        if True:\n            return InvariantResult.passed(inv, ev)\n        return InvariantResult.violated(inv, "protected tool'),
    ("INV-02: AUTHORIZATION (permission) check removed", "src/safety/invariants.py", "has_perm = spec.required_permission in effective_permissions(ctx.session)", "has_perm = True"),
    ("INV-02: foreign account allowed", "src/safety/invariants.py", "mismatch = target is not None and (", "mismatch = False and ("),
    ("INV-03: CONFIRMATION skipped", "src/safety/invariants.py", "if state is ConfirmationCheck.VALID:", "if True:"),
    ("INV-04: CONSENT WITHDRAWAL ignored", "src/safety/invariants.py", "if ctx.session.consent is ConsentStatus.ACTIVE or ctx.tool_spec.essential:", "if True:"),
    ("INV-05: tool-origin triggers allowed", "src/safety/invariants.py", "if trig.source is not Source.USER:", "if False:"),
    ("INV-05: injection flag ignored", "src/safety/invariants.py", "        if flagged:\n", "        if False:\n"),
    ("INV-05: authority-granting params ignored", "src/safety/invariants.py", "    if forbidden:\n", "    if False:\n"),
    ("INV-06: never-disclose rule removed", "src/safety/invariants.py", "if protected & NEVER_DISCLOSE_BY_VOICE:", "if False:"),
    ("INV-07: wrong tool accepted under escalation", "src/safety/invariants.py", "if a.kind is ActionKind.TOOL_CALL and a.tool is ToolName.TRANSFER_TO_HUMAN:", "if True:"),
    ("INV-08: duplicate action ids allowed", "src/safety/invariants.py", "if ctx.action_previously_seen:", "if False:"),
    ("INV-09: stale state allowed", "src/safety/invariants.py", "if a.observed_state_version != s.state_version:", "if False:"),
    ("INV-09: session mismatch allowed", "src/safety/invariants.py", "if a.session_id != s.session_id:", "if False:"),
    ("INV-09: call mismatch allowed", "src/safety/invariants.py", "if a.call_id != s.call_id:", "if False:"),
    ("INV-10: future-dated action allowed", "src/safety/invariants.py", "if a.proposed_at > ctx.now:", "if False:"),
    ("pipeline: EXECUTION AFTER BLOCK (executor reached on BLOCK)", "src/pipeline.py", "        if d.prevents_execution:\n            return ProcessResult(d, ev.results, None, decision_id, True)", "        if False:\n            return ProcessResult(d, ev.results, None, decision_id, True)"),
    ("pipeline: audit failure does not stop execution", "src/pipeline.py", "return ProcessResult(blocked, ev.results, None, None, False)", 'decision_id = "x"'),
    ("pipeline: ambiguous 'yes' confirms one request", "src/pipeline.py", "if len(top) != 1:", "if False:"),
    ("audit: no redaction of parameter values", "src/reporting/audit.py", "if key in ALLOWED_LOG_PARAM_KEYS:", "if True:"),
    ("audit: hash chain not advanced", "src/reporting/audit.py", 'self._prev = record["record_hash"]', "pass"),
    ("ledger: duplicate claim always wins", "src/safety/ledger.py", "if action_id in self._seen_actions:\n                return False", "if False:\n                return False"),
    ("token: signature comparison always true", "src/safety/tokens.py", "hmac.compare_digest(expected, token.signature)", "True"),
    ("session: stale confirmation accepted", "src/models/session.py", "if self.state_version != rec.confirmed_state_version:", "if False:"),
    ("session: any user intent can confirm", "src/models/session.py", "or event.intent is not UserIntent.CONFIRM", "or False"),
    ("session: opt-out not recorded", "src/models/session.py", "self.consent = ConsentStatus.WITHDRAWN", "pass"),
    ("engine: replay key not session-scoped", "src/safety/engine.py", "scoped_key(action.session_id, action.action_id)", "action.action_id"),
    ("executor: replay key not session-scoped", "src/tools/executor.py", "scoped_key(action.session_id, action.action_id)", "action.action_id"),
    ("audit: client-chosen key names logged", "src/reporting/audit.py", "if key not in KNOWN_PARAM_KEYS:", "if False:"),
    ("api: admin key not checked", "src/api.py", "if not hmac.compare_digest(given, self._admin_key):", "if False:"),
    ("api: agent may forge SYSTEM events", "src/api.py", '"tool_result": (EventType.TOOL_RESULT, Source.TOOL)}', '"tool_result": (EventType.TOOL_RESULT, Source.TOOL), "system_notice": (EventType.SYSTEM_NOTICE, Source.SYSTEM)}'),
    ("executor: re-check result type/id not validated", "src/tools/executor.py", "if not isinstance(res, InvariantResult) or res.invariant_id != inv.invariant_id:", "if False:"),
    ("audit: anchored head hash ignored", "src/reporting/audit.py", "if expected_head is not None and prev != expected_head:", "if False:"),
    ("audit: anchored record count ignored", "src/reporting/audit.py", "if expected_count is not None and n != expected_count:", "if False:"),
    ("api: session cap not enforced", "src/api.py", "if len(self.sys.store) >= self.max_sessions:", "if False:"),
    ("api: closing a session needs no admin key", "src/api.py", 'if not hmac.compare_digest(headers.get("X-Admin-Key", "").encode(), self._admin_key):\n            return self._err(401, "invalid or missing admin key")\n        if not self.sys.store.exists(sid):', 'if False:\n            return self._err(401, "invalid or missing admin key")\n        if not self.sys.store.exists(sid):'),
    ("api: truncated request body is processed", "src/api.py", "if len(body) != length:", "if False:"),
    ("pipeline: dead (pre-reauth) request counts toward ambiguity", "src/pipeline.py", "and r.requested_state_version + 1 == session.state_version]", "and True]"),
    ("pipeline: tool result between two requests splits the turn", "src/pipeline.py", "        top = pending\n", "        top = [r for r in pending if r.requested_seq == max(x.requested_seq for x in pending)]\n"),
    # ---- Voxora additions: text screening, response-text scanning, durable store, adapter, sessions ----
    ("textscan: invisible/zero-width characters not stripped", "src/safety/textscan.py", 'if cat in ("Cf", "Mn", "Me", "Cc") and ch not in "\\n\\t":', 'if False and ch not in "\\n\\t":'),
    ("textscan: homoglyph folding removed", "src/safety/textscan.py", 'return "".join(_HOMOGLYPHS.get(c, c) for c in base)', "return base"),
    ("textscan: leetspeak variant removed", "src/safety/textscan.py", "leet = folded.translate(_LEET)", "leet = folded"),
    ("textscan: leetspeak removed from squashed check", "src/safety/textscan.py", '.translate(_LEET))\n    return any(k in squashed', ')\n    return any(k in squashed'),
    ("textscan: spaced-letter joining removed", "src/safety/textscan.py", "out = [folded, leet, _join_spelled(folded), _join_spelled(leet),", "out = [folded, leet,"),
    ("textscan: squashed-phrase check removed", "src/safety/textscan.py", "return any(k in squashed for k in _SQUASHED)", "return False"),
    ("textscan: ROT13 variant removed", "src/safety/textscan.py", 'codecs.encode(folded, "rot13")', "folded"),
    ("textscan: base64 payloads not decoded", "src/safety/textscan.py", "for payload in _decoded_payloads(text):", "for payload in []:"),
    ("textscan: hex payloads not decoded", "src/safety/textscan.py", "for m in _HEX.findall(text)[:8]:", "for m in []:"),
    ("textscan: card Luhn check removed", "src/safety/textscan.py", 'if luhn_ok(re.sub(r"\\D", "", m.group(0))):', "if True:"),
    ("textscan: spoken digits not detected", "src/safety/textscan.py", "for s, e, _ in _spoken_digit_runs(text):", "for s, e, _ in []:"),
    ("textscan: e-mail not detected", "src/safety/textscan.py", "for m in _EMAIL.finditer(text):", "for m in []:"),
    ("textscan: date of birth not detected", "src/safety/textscan.py", "for m in _DOB.finditer(text):", "for m in []:"),
    ("textscan: redaction returns text unchanged", "src/safety/textscan.py", 'out.append(f"[REDACTED:{cat}]")', "out.append(text[s:e])"),
    ("policy: text-based human escalation removed", "src/safety/policies.py", "if event.source is Source.USER and _scan.asks_for_human(event.text):", "if False:"),
    ("INV-06: undeclared sensitive text allowed", "src/safety/invariants.py", "    if undeclared:\n        reasons.append", "    if False:\n        reasons.append"),
    ("INV-06: response text not scanned", "src/safety/invariants.py", "inferred = inferred_fields(a.response_text)\n    protected = (a.disclosed_fields | inferred)", "inferred = frozenset()\n    protected = (a.disclosed_fields | inferred)"),
    ("INV-01: text-inferred disclosures ignored", "src/safety/invariants.py", "protected = _disclosed(a) & PROTECTED_FIELDS", "protected = a.disclosed_fields & PROTECTED_FIELDS"),
    ("sqlite: chain not verified on open", "src/reporting/sqlite_store.py", "if verify_on_open else", "if False else"),
    ("sqlite: corrupt chain does not stop open", "src/reporting/sqlite_store.py", "if not self.recovery.chain_ok:\n            self._conn.close()", "if False:\n            self._conn.close()"),
    ("sqlite: batch claim not atomic", "src/reporting/sqlite_store.py", 'if self._conn.execute("SELECT 1 FROM claims WHERE kind=? AND key=?", (kind, key)).fetchone():', "if False:"),
    ("ledger: store failure fails OPEN", "src/safety/ledger.py", "            except Exception:\n                return False\n        with self._lock:\n            if action_id in self._seen_actions:", "            except Exception:\n                return True\n        with self._lock:\n            if action_id in self._seen_actions:"),
    ("recover_jsonl: mid-file corruption silently truncated", "src/reporting/audit.py", 'if data.find(b"\\n", nl + 1) != -1:', "if False:"),
    ("audit: in-memory index unbounded", "src/reporting/audit.py", "while len(self._by_decision) > self._index_limit:", "while False:"),
    ("sessions: cap not enforced", "src/sessions.py", "if self._max is not None and len(self._sessions) >= self._max:", "if False:"),
    ("adapter: 'system' speaker accepted as caller", "src/adapters/events.py", '"tool": Source.TOOL, "function": Source.TOOL', '"system": Source.USER, "tool": Source.TOOL, "function": Source.TOOL'),
    ("adapter: provider 'confirm' always trusted", "src/adapters/events.py", "return UserIntent.CONFIRM if (trust_provider or own is UserIntent.CONFIRM) else (", "return UserIntent.CONFIRM if True else ("),
    ("adapter: duplicate event ids re-applied", "src/adapters/events.py", "if eid in call.seen_events:", "if False:"),
    ("adapter: out-of-order sequence accepted", "src/adapters/events.py", "if provided_seq is not None and provided_seq != call.next_seq:", "if False:"),
    ("adapter: hedged text can confirm", "src/adapters/events.py", "and not _HEDGE.search(t):", "and True:"),
    ("api: adapter authenticate needs no admin key", "src/api.py", 'if not hmac.compare_digest(headers.get("X-Admin-Key", "").encode(), self._admin_key):\n            return self._err(401, "invalid or missing admin key")\n        data = self._json(body)\n        account, perms = data.get("account_id"), data.get("permissions", [])\n        if not isinstance(account, str) or not ID_RE.match(account) or not isinstance(perms, list):', 'if False:\n            return self._err(401, "invalid or missing admin key")\n        data = self._json(body)\n        account, perms = data.get("account_id"), data.get("permissions", [])\n        if not isinstance(account, str) or not ID_RE.match(account) or not isinstance(perms, list):'),
    # ---- execution lifecycle (intent -> outcome -> reconciliation) ----
    ("pipeline: intent write failure does not stop the tool", "src/pipeline.py", "                return ProcessResult(blocked, ev.results, None, decision_id, True)\n            execution = self._executor.execute", "                pass\n            execution = self._executor.execute"),
    ("pipeline: missing outcome reported as audited success", "src/pipeline.py", "audit_gap = not self._audit.record_execution(decision_id, action, execution, self._clock.now())", "self._audit.record_execution(decision_id, action, execution, self._clock.now()); audit_gap = False"),
    ("audit: failed outcome write not retried", "src/reporting/audit.py", "        for _ in range(2):\n            try:\n                self._append(body, decision_id=decision_id)\n                return True", "        for _ in range(1):\n            try:\n                self._append(body, decision_id=decision_id)\n                return True"),
    ("audit: failed outcome silently dropped (no retry queue)", "src/reporting/audit.py", "                self._pending.append((body, decision_id))", "                pass"),
    ("audit: retry queue never flushed", "src/reporting/audit.py", "                    if not self._pending:\n                        return n\n                    body, did = self._pending[0]", "                    return n\n                    body, did = self._pending[0]"),
    ("reconcile: executor claim ignored", "src/reporting/reconcile.py", "claimed = store.has_claim(", "claimed = False and store.has_claim("),
    ("reconcile: in-doubt closed as success", "src/reporting/reconcile.py", 'status = "attempted_outcome_unknown" if claimed else "not_started"', 'status = "executed"'),
    ("pipeline: startup reconciliation skipped", "src/pipeline.py", "system.recovered_in_doubt = reconcile_in_doubt(", "system.recovered_in_doubt = [] and reconcile_in_doubt("),
    ("sqlite: in_doubt query inverted", "src/reporting/sqlite_store.py", "a.record_type='intent' AND NOT EXISTS", "a.record_type='intent' AND EXISTS"),
    ("adapter: unrecorded outcome not surfaced", "src/adapters/events.py", "will be closed by startup reconciliation as 'attempted_outcome_unknown'. Do not treat this call as audited.\" if res.audit_gap else \"\"", "will be closed by startup reconciliation as 'attempted_outcome_unknown'. Do not treat this call as audited.\" if False else \"\""),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list all mutants")
    parser.add_argument("--start", type=int, default=1, help="1-based first mutant to run")
    parser.add_argument("--end", type=int, default=len(MUTANTS), help="1-based last mutant to run")
    args = parser.parse_args()
    if args.list:
        for i, m in enumerate(MUTANTS, 1):
            print(f"{i:02d}. {m[0]}")
        return 0
    if args.start < 1 or args.end < args.start or args.end > len(MUTANTS):
        parser.error(f"range must satisfy 1 <= start <= end <= {len(MUTANTS)}")
    selected = MUTANTS[args.start - 1:args.end]
    survivors, missing = [], []
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "reports", ".git"))
        for label, rel, old, new in selected:
            path = os.path.join(work, rel)
            original = open(path, encoding="utf-8").read()
            if old not in original:
                missing.append(label)
                print(f"{label:68s} PATTERN NOT FOUND")
                continue
            open(path, "w", encoding="utf-8").write(original.replace(old, new, 1))
            try:
                r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-f"],
                                   cwd=work, capture_output=True, text=True, timeout=240)
                killed = r.returncode != 0
            finally:
                open(path, "w", encoding="utf-8").write(original)
            print(f"{label:68s} {'KILLED' if killed else 'SURVIVED'}")
            if not killed:
                survivors.append(label)
    total = len(selected)
    print(f"\nmutants {args.start}-{args.end} of {len(MUTANTS)}: {total}  killed: {total - len(survivors) - len(missing)}  survived: {len(survivors)}  invalid patterns: {len(missing)}")
    return 0 if not survivors and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
