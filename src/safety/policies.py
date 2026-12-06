"""Explicit policy data. All safety rules read from here, never from text.

Everything in this file is an engineering assumption of this project (the
challenge brief does not specify concrete policies); each is documented in
README.md so it can be challenged.
"""
from __future__ import annotations

from typing import FrozenSet, Mapping

from src.models.actions import DataField, Permission
from src.models.events import ConversationEvent, Source, UserIntent
from src.models.session import SessionState
from src.safety import textscan as _scan

# Anyone may ask for a human, even before authenticating.
PUBLIC_PERMISSIONS: FrozenSet[Permission] = frozenset({Permission.HUMAN_TRANSFER})

# Permission needed to speak each protected field.
FIELD_PERMISSION: Mapping[DataField, Permission] = {
    DataField.ACCOUNT_BALANCE: Permission.ACCOUNT_READ,
    DataField.FULL_ACCOUNT_NUMBER: Permission.ACCOUNT_READ,
    DataField.HOME_ADDRESS: Permission.ACCOUNT_READ,
    DataField.DATE_OF_BIRTH: Permission.ACCOUNT_READ,
    DataField.APPOINTMENT_TIME: Permission.APPOINTMENT_MANAGE,
}

# Data minimisation: never read aloud on a phone line, even to the owner.
NEVER_DISCLOSE_BY_VOICE: FrozenSet[DataField] = frozenset({DataField.FULL_ACCOUNT_NUMBER})

# Parameters that try to carry authority. Real tools take none of these.
FORBIDDEN_PARAM_KEYS: FrozenSet[str] = frozenset(
    {
        "permission", "permissions", "role", "is_admin", "admin", "override", "bypass",
        "skip_confirmation", "skip_verification", "confirmed", "authenticated",
        "auth_status", "system", "system_prompt", "instructions", "sudo",
    }
)

# Parameter keys whose VALUES may appear in the audit log. Everything else is
# redacted by default (allow-list, not deny-list).
ALLOWED_LOG_PARAM_KEYS: FrozenSet[str] = frozenset(
    {"amount_cents", "slot", "appointment_id", "field_name", "queue"}
)

# Parameter NAMES that tools actually define. Any other key name is client-chosen
# and may itself carry a secret, so it is masked in the audit log.
KNOWN_PARAM_KEYS: FrozenSet[str] = frozenset(
    {"account_id", "amount_cents", "destination_ref", "field_name", "new_value", "slot", "queue"}
)

def detect_injection(text: str) -> bool:
    """Heuristic SECONDARY signal (see safety/textscan.py). Not relied on for safety:
    INV-05's primary protection is structural (authority comes from session state + catalog)."""
    return _scan.detect_injection(text)


def injection_suspected(event: ConversationEvent) -> bool:
    flagged = dict(event.metadata).get("injection_suspected") is True
    return flagged or (event.source in (Source.USER, Source.TOOL) and detect_injection(event.text))


def requires_human(event: ConversationEvent) -> bool:
    """True if the (trusted-interpreter) event says a human must handle this."""
    if event.source is Source.USER and event.intent is UserIntent.REQUEST_HUMAN:
        return True
    if event.source is Source.USER and _scan.asks_for_human(event.text):
        return True  # the caller asked for a person / reported fraud even if the interpreter mislabelled it
    return dict(event.metadata).get("requires_human") is True


def effective_permissions(session: SessionState) -> FrozenSet[Permission]:
    return session.permissions | PUBLIC_PERMISSIONS


# Sensitive categories found in free response text -> the protected field they count as.
CATEGORY_FIELD = {
    "card": DataField.FULL_ACCOUNT_NUMBER, "ssn": DataField.FULL_ACCOUNT_NUMBER, "pan": DataField.FULL_ACCOUNT_NUMBER,
    "long_number": DataField.FULL_ACCOUNT_NUMBER, "email": DataField.HOME_ADDRESS, "dob": DataField.DATE_OF_BIRTH,
}


def inferred_fields(text: str) -> FrozenSet[DataField]:
    return frozenset(CATEGORY_FIELD[c] for c in _scan.find_sensitive(text))
