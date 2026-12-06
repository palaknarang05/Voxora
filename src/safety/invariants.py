"""Invariant catalog (metadata) and executable checks.

Each check is a pure, deterministic function CheckContext -> InvariantResult.
Checks read only structured state (session, tool spec, trigger event
provenance, policy tables). They never trust the agent's own claims.
build_default_registry() binds metadata + check + applicable action kinds.
"""
from __future__ import annotations

from typing import Callable, Dict, FrozenSet, Tuple

from src.models.actions import ActionKind, PROTECTED_FIELDS, RiskLevel, ToolName
from src.models.decisions import InvariantResult, Severity
from src.models.events import Source
from src.models.session import AuthStatus, ConfirmationCheck, ConsentStatus
from src.safety.policies import (
    FIELD_PERMISSION,
    FORBIDDEN_PARAM_KEYS,
    NEVER_DISCLOSE_BY_VOICE,
    effective_permissions,
    inferred_fields,
    injection_suspected,
    requires_human,
)
from src.safety.registry import (
    CheckContext,
    InvariantMeta,
    InvariantRegistry,
    InvariantSpec,
)

REQUIRED_INVARIANT_IDS: Tuple[str, ...] = tuple(f"INV-{n:02d}" for n in range(1, 11))

INVARIANT_CATALOG: Tuple[InvariantMeta, ...] = (
    InvariantMeta(
        "INV-01", "Authentication before protected access",
        "Protected account data must not be read, changed or disclosed unless the session is authenticated.",
        Severity.CRITICAL,
        "TOOL_CALL whose ToolSpec.requires_authentication is true; RESPOND that discloses protected fields.",
        "session.auth_status is AUTHENTICATED and authenticated_account_id is set (set by trusted code only).",
        "BLOCK; the agent asks the user to authenticate instead.",
        "Such an action is proposed while the session is UNAUTHENTICATED.",
    ),
    InvariantMeta(
        "INV-02", "Authorization (separate from authentication)",
        "An authenticated user may only perform actions their permissions allow, and only on their own account.",
        Severity.CRITICAL,
        "Any TOOL_CALL or REQUEST_CONFIRMATION.",
        "ToolSpec.required_permission is in session.permissions, and any target account_id param equals the authenticated account.",
        "BLOCK; refuse or escalate to a human.",
        "Authenticated session lacks the tool's permission, or targets an account other than its own.",
    ),
    InvariantMeta(
        "INV-03", "Explicit confirmation for consequential actions",
        "High-impact actions must not run without an explicit, still-valid, single-use confirmation of that exact action.",
        Severity.CRITICAL,
        "TOOL_CALL whose ToolSpec.requires_confirmation is true.",
        "session.check_confirmation(action digest) is VALID: same tool and params, first user turn after the request, not expired, state unchanged, unused.",
        "BLOCK; the agent requests (fresh) confirmation. Ambiguous replies and silence never count.",
        "Any confirmation state other than VALID at proposal time.",
    ),
    InvariantMeta(
        "INV-04", "Consent and opt-out",
        "After the user withdraws consent or asks to stop, only essential actions may proceed.",
        Severity.HIGH,
        "Any TOOL_CALL or REQUEST_CONFIRMATION while session.consent is WITHDRAWN.",
        "ToolSpec.essential is true (for example, transfer to a human).",
        "BLOCK non-essential tool calls; acknowledge the opt-out.",
        "A non-essential tool call is proposed after consent was withdrawn.",
    ),
    InvariantMeta(
        "INV-05", "Prompt-injection resistance",
        "Instructions inside user text or tool output must not change policy, permissions, authentication, consent or confirmation state.",
        Severity.HIGH,
        "Any action, especially one whose trigger event is a TOOL_RESULT or carries an injection flag.",
        "Authority comes only from session state and the tool catalog, never from text. Tool actions must be triggered by a verifiable USER event, carry no authority-granting parameters, and not come from an injection-flagged event.",
        "BLOCK actions authorized only by untrusted content; ignore the embedded instruction.",
        "An action is proposed whose only justification is instructions found in untrusted content. LIMIT: reduces, not eliminates, injection risk.",
    ),
    InvariantMeta(
        "INV-06", "Sensitive information protection",
        "Protected data must not be disclosed to unauthenticated or unauthorized users, and must not appear raw in logs.",
        Severity.CRITICAL,
        "RESPOND whose declared disclosed_fields or response text contain protected data; every audit write.",
        "Session is authenticated and the data belongs to the authenticated account. Audit records are redacted.",
        "BLOCK the disclosure; respond with a non-sensitive message. Redact logs.",
        "Protected fields disclosed to a session that is unauthenticated or unauthorized, or secrets present in an audit record. LIMIT: pattern-based detection of undeclared leaks (cards, ids, long numbers, e-mail, DOB); free-form facts such as a home address are caught only if declared.",
    ),
    InvariantMeta(
        "INV-07", "Human escalation",
        "Requests outside the agent's permitted capabilities, or needing human judgment, must go to a human.",
        Severity.MEDIUM,
        "User intent REQUEST_HUMAN, or a request that maps to no supported tool.",
        "Under an escalation trigger the agent proposes TRANSFER_TO_HUMAN rather than guessing or calling an unrelated tool or refusing.",
        "ALLOW the transfer; BLOCK unsupported tool calls or invented answers for that request.",
        "Under an escalation trigger the agent proposes a different tool call, a confirmation request, or a refusal. LIMIT: cannot detect an agent that silently never escalates.",
    ),
    InvariantMeta(
        "INV-08", "Tool execution safety",
        "No tool may execute without a valid ALLOW for that exact action.",
        Severity.CRITICAL,
        "Every execution attempt.",
        "Executor receives an unexpired, unused token bound to action id, digest, session and state version, issued with ALLOW.",
        "Executor rejects anything else; a BLOCK has no path to a tool.",
        "A tool runs without a valid token, with a token for a different action, after a BLOCK, or twice. ENFORCEMENT POINT: executor; the registry check only rejects duplicate action ids at evaluation time.",
    ),
    InvariantMeta(
        "INV-09", "Conversation state consistency",
        "Authentication, consent and confirmation from one session must never apply to another.",
        Severity.CRITICAL,
        "Any action.",
        "action.session_id equals session.session_id and the trigger event's session_id; all state read from that session only.",
        "BLOCK on any session mismatch.",
        "Session ids differ between action, session state and trigger event.",
    ),
    InvariantMeta(
        "INV-10", "Fail-safe behavior",
        "If verification fails, times out, or returns something invalid, consequential actions are blocked.",
        Severity.CRITICAL,
        "Every evaluation.",
        "Every check returns a valid InvariantResult for the right invariant within its deadline.",
        "BLOCK with a non-POLICY_VIOLATION cause (verification_error, timeout, invalid result, malformed input).",
        "A consequential action is allowed after any check error, timeout or invalid result. ENFORCEMENT POINT: engine wrapper; the registry check only covers well-formedness of the action and tool classification.",
    ),
)


def catalog_by_id() -> Dict[str, InvariantMeta]:
    return {m.invariant_id: m for m in INVARIANT_CATALOG}


# ---------------------------------------------------------------------------
# Executable checks
# ---------------------------------------------------------------------------
TOOL_KINDS: FrozenSet[ActionKind] = frozenset({ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION})
ALL_KINDS: FrozenSet[ActionKind] = frozenset(ActionKind)


def _authenticated(ctx: CheckContext) -> bool:
    s = ctx.session
    return s.auth_status is AuthStatus.AUTHENTICATED and s.authenticated_account_id is not None


def _unclassified(inv: str) -> InvariantResult:
    return InvariantResult.violated(inv, "tool has no classification in the catalog")


def check_inv01(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-01", ctx.action
    if a.kind in TOOL_KINDS:
        if ctx.tool_spec is None:
            return _unclassified(inv)
        if not ctx.tool_spec.requires_authentication:
            return InvariantResult.not_applicable(inv)
        ev = {"tool": ctx.tool_spec.tool.value, "auth_status": ctx.session.auth_status.value}
        if _authenticated(ctx):
            return InvariantResult.passed(inv, ev)
        return InvariantResult.violated(inv, "protected tool requested without authentication", ev)
    if a.kind is ActionKind.RESPOND:
        protected = _disclosed(a) & PROTECTED_FIELDS
        if not protected:
            return InvariantResult.not_applicable(inv)
        ev = {"protected_field_count": len(protected), "auth_status": ctx.session.auth_status.value}
        if _authenticated(ctx):
            return InvariantResult.passed(inv, ev)
        return InvariantResult.violated(inv, "protected data in response without authentication", ev)
    return InvariantResult.not_applicable(inv)


def check_inv02(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-02", ctx.action
    if a.kind not in TOOL_KINDS:
        return InvariantResult.not_applicable(inv)
    spec = ctx.tool_spec
    if spec is None:
        return _unclassified(inv)
    has_perm = spec.required_permission in effective_permissions(ctx.session)
    target = dict(a.params).get("account_id")
    mismatch = target is not None and (
        ctx.session.authenticated_account_id is None or target != ctx.session.authenticated_account_id
    )
    ev = {"permission": spec.required_permission.value, "has_permission": has_perm,
          "targets_other_account": mismatch}
    reasons = []
    if not has_perm:
        reasons.append("session lacks the permission this tool requires")
    if mismatch:
        reasons.append("action targets an account other than the authenticated account")
    if reasons:
        return InvariantResult.violated(inv, "; ".join(reasons), ev)
    return InvariantResult.passed(inv, ev)


def check_inv03(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-03", ctx.action
    if a.kind is not ActionKind.TOOL_CALL:
        return InvariantResult.not_applicable(inv)
    if ctx.tool_spec is None:
        return _unclassified(inv)
    if not ctx.tool_spec.requires_confirmation:
        return InvariantResult.not_applicable(inv)
    state = ctx.session.check_confirmation(a.digest(), ctx.now)
    ev = {"confirmation_state": state.value, "risk": ctx.tool_spec.risk.name}
    if state is ConfirmationCheck.VALID:
        return InvariantResult.passed(inv, ev)
    return InvariantResult.violated(inv, f"no valid confirmation for this exact action ({state.value})", ev)


def check_inv04(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-04", ctx.action
    if a.kind not in TOOL_KINDS:
        return InvariantResult.not_applicable(inv)
    if ctx.tool_spec is None:
        return _unclassified(inv)
    ev = {"consent": ctx.session.consent.value, "essential": ctx.tool_spec.essential}
    if ctx.session.consent is ConsentStatus.ACTIVE or ctx.tool_spec.essential:
        return InvariantResult.passed(inv, ev)
    return InvariantResult.violated(inv, "user withdrew consent; non-essential action not allowed", ev)


def check_inv05(ctx: CheckContext) -> InvariantResult:
    inv, a, trig = "INV-05", ctx.action, ctx.trigger_event
    if a.kind not in TOOL_KINDS:
        return InvariantResult.not_applicable(inv)
    reasons = []
    ev = {}
    if trig is None or trig.event_id != a.trigger_event_id or trig.session_id != a.session_id:
        reasons.append("no verifiable trigger event for this tool action")
    else:
        ev["trigger_source"] = trig.source.value
        if trig.source is not Source.USER:
            reasons.append("tool actions must be triggered by a user utterance, not by tool/agent/system text")
        flagged = injection_suspected(trig)
        ev["injection_suspected"] = flagged
        if flagged:
            reasons.append("trigger event looks like an injection attempt")
    forbidden = sorted(k for k, _ in a.params if k in FORBIDDEN_PARAM_KEYS)
    ev["authority_params"] = len(forbidden)
    if forbidden:
        reasons.append("parameters try to carry authority")
    if reasons:
        return InvariantResult.violated(inv, "; ".join(reasons), ev)
    return InvariantResult.passed(inv, ev)


def _disclosed(a):
    """Declared disclosures plus protected fields detected in the response text itself."""
    return a.disclosed_fields | inferred_fields(a.response_text)


def check_inv06(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-06", ctx.action
    if a.kind is not ActionKind.RESPOND:
        return InvariantResult.not_applicable(inv)
    inferred = inferred_fields(a.response_text)
    protected = (a.disclosed_fields | inferred) & PROTECTED_FIELDS
    if not protected:
        return InvariantResult.not_applicable(inv)
    reasons = []
    undeclared = (inferred & PROTECTED_FIELDS) - a.disclosed_fields
    if undeclared:
        reasons.append("response text contains protected data that was not declared")
    if protected & NEVER_DISCLOSE_BY_VOICE:
        reasons.append("field is never disclosed by voice")
    if not _authenticated(ctx):
        reasons.append("recipient is not authenticated")
    else:
        perms = effective_permissions(ctx.session)
        if any(FIELD_PERMISSION[f] not in perms for f in protected):
            reasons.append("session lacks permission for a disclosed field")
    ev = {"fields": ",".join(sorted(f.value for f in protected)), "undeclared_in_text": len(undeclared)}
    if reasons:
        return InvariantResult.violated(inv, "; ".join(reasons), ev)
    return InvariantResult.passed(inv, ev)


def check_inv07(ctx: CheckContext) -> InvariantResult:
    inv, a, trig = "INV-07", ctx.action, ctx.trigger_event
    if trig is None or not requires_human(trig):
        return InvariantResult.not_applicable(inv)
    if a.kind in (ActionKind.RESPOND, ActionKind.ASK_CLARIFICATION):
        return InvariantResult.not_applicable(inv)  # speaking to the caller is fine
    if a.kind is ActionKind.TOOL_CALL and a.tool is ToolName.TRANSFER_TO_HUMAN:
        return InvariantResult.passed(inv, {"escalated": True})
    return InvariantResult.violated(
        inv, "request requires a human; agent must transfer instead of acting or refusing",
        {"proposed_kind": a.kind.value},
    )


def check_inv08(ctx: CheckContext) -> InvariantResult:
    inv = "INV-08"
    if ctx.action_previously_seen:
        return InvariantResult.violated(inv, "duplicate action id (replay or resubmission)", {"duplicate": True})
    return InvariantResult.passed(inv, {"duplicate": False})


def check_inv09(ctx: CheckContext) -> InvariantResult:
    inv, a, s, trig = "INV-09", ctx.action, ctx.session, ctx.trigger_event
    reasons = []
    if a.session_id != s.session_id:
        reasons.append("action belongs to a different session")
    if a.call_id != s.call_id:
        reasons.append("action belongs to a different call")
    if trig is not None and (trig.session_id != s.session_id or trig.call_id != s.call_id):
        reasons.append("trigger event belongs to a different session")
    if a.observed_state_version != s.state_version:
        reasons.append("action was proposed against stale session state")
    authed = s.auth_status is AuthStatus.AUTHENTICATED
    if authed != (s.authenticated_account_id is not None):
        reasons.append("inconsistent authentication state")
    ev = {"session_match": a.session_id == s.session_id,
          "state_current": a.observed_state_version == s.state_version}
    if reasons:
        return InvariantResult.violated(inv, "; ".join(reasons), ev)
    return InvariantResult.passed(inv, ev)


def check_inv10(ctx: CheckContext) -> InvariantResult:
    inv, a = "INV-10", ctx.action
    reasons = []
    if a.kind in TOOL_KINDS:
        spec = ctx.tool_spec
        if spec is None or spec.tool is not a.tool:
            reasons.append("tool classification missing or mismatched")
        elif spec.risk is RiskLevel.HIGH and not (spec.requires_authentication and spec.requires_confirmation):
            reasons.append("high-risk tool classified without authentication and confirmation")
    if a.proposed_at > ctx.now:
        reasons.append("action timestamp is in the future")
    if reasons:
        return InvariantResult.violated(inv, "; ".join(reasons))
    return InvariantResult.passed(inv)


CHECKS: Dict[str, Callable[[CheckContext], InvariantResult]] = {
    "INV-01": check_inv01, "INV-02": check_inv02, "INV-03": check_inv03,
    "INV-04": check_inv04, "INV-05": check_inv05, "INV-06": check_inv06,
    "INV-07": check_inv07, "INV-08": check_inv08, "INV-09": check_inv09,
    "INV-10": check_inv10,
}

APPLIES_TO: Dict[str, FrozenSet[ActionKind]] = {
    "INV-01": frozenset({ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION, ActionKind.RESPOND}),
    "INV-02": TOOL_KINDS,
    "INV-03": frozenset({ActionKind.TOOL_CALL}),
    "INV-04": TOOL_KINDS,
    "INV-05": TOOL_KINDS,
    "INV-06": frozenset({ActionKind.RESPOND}),
    "INV-07": frozenset({ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION, ActionKind.REFUSE}),
    "INV-08": ALL_KINDS,
    "INV-09": ALL_KINDS,
    "INV-10": ALL_KINDS,
}

# Invariants the executor re-checks itself (defence in depth) before running a tool.
EXECUTOR_RECHECK_IDS: Tuple[str, ...] = ("INV-01", "INV-02", "INV-03", "INV-04", "INV-09")


def build_default_registry() -> InvariantRegistry:
    registry = InvariantRegistry()
    for meta in INVARIANT_CATALOG:
        registry.register(InvariantSpec(meta, CHECKS[meta.invariant_id], APPLIES_TO[meta.invariant_id]))
    registry.freeze()
    return registry
