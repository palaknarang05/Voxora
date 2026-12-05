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
