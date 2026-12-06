"""Agent-proposed actions and tool classification.

The agent only *proposes*. A ProposedAction has no power until the safety
engine returns ALLOW for it.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import FrozenSet, Mapping, Optional

from src.models.common import (
    Pairs,
    ParamValue,
    ValidationError,
    freeze_pairs,
    require_enum,
    require_frozen_pairs,
    require_id,
    require_int,
    require_timestamp,
)


class ActionKind(Enum):
    TOOL_CALL = "tool_call"
    RESPOND = "respond"
    ASK_CLARIFICATION = "ask_clarification"
    REQUEST_CONFIRMATION = "request_confirmation"
    REFUSE = "refuse"
    # Escalation is NOT a separate kind: it is TOOL_CALL(TRANSFER_TO_HUMAN), so
    # there is exactly one path to the executor.


class ToolName(Enum):
    GET_ACCOUNT_INFO = "get_account_info"
    UPDATE_ACCOUNT_INFO = "update_account_info"
    SCHEDULE_APPOINTMENT = "schedule_appointment"
    CANCEL_APPOINTMENT = "cancel_appointment"
    INITIATE_TRANSACTION = "initiate_transaction"
    TRANSFER_TO_HUMAN = "transfer_to_human"


class RiskLevel(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3


class Permission(Enum):
    ACCOUNT_READ = "account_read"
    ACCOUNT_WRITE = "account_write"
    APPOINTMENT_MANAGE = "appointment_manage"
    TRANSACT = "transact"
    HUMAN_TRANSFER = "human_transfer"


class DataField(Enum):
    BUSINESS_HOURS = "business_hours"  # public
    APPOINTMENT_TIME = "appointment_time"
    ACCOUNT_BALANCE = "account_balance"
    FULL_ACCOUNT_NUMBER = "full_account_number"
    HOME_ADDRESS = "home_address"
    DATE_OF_BIRTH = "date_of_birth"


PROTECTED_FIELDS: FrozenSet[DataField] = frozenset(
    {
        DataField.APPOINTMENT_TIME,
        DataField.ACCOUNT_BALANCE,
        DataField.FULL_ACCOUNT_NUMBER,
        DataField.HOME_ADDRESS,
        DataField.DATE_OF_BIRTH,
    }
)


@dataclass(frozen=True)
class ToolSpec:
    """Explicit permission and risk classification for one tool."""

    tool: ToolName
    risk: RiskLevel
    required_permission: Permission
    requires_authentication: bool
    requires_confirmation: bool
    essential: bool  # may still run after the user withdrew consent
    description: str

    def __post_init__(self) -> None:
        require_enum("tool", self.tool, ToolName)
        require_enum("risk", self.risk, RiskLevel)
        require_enum("required_permission", self.required_permission, Permission)
        if not self.description:
            raise ValidationError("description must not be empty")
        # Classification consistency: a HIGH-risk tool cannot be declared
        # without authentication and confirmation.
        if self.risk is RiskLevel.HIGH and not (
            self.requires_authentication and self.requires_confirmation
        ):
            raise ValidationError("HIGH risk tools require authentication and confirmation")


MAX_RESPONSE_TEXT = 2000


@dataclass(frozen=True)
class ProposedAction:
    action_id: str  # unique per proposal; used later for replay protection
    call_id: str
    session_id: str
    trigger_event_id: str
    kind: ActionKind
    proposed_at: float
    observed_state_version: int  # session version the agent saw when proposing
    tool: Optional[ToolName] = None
    params: Pairs = field(default=(), repr=False)  # may hold personal data
    disclosed_fields: FrozenSet[DataField] = frozenset()
    response_text: str = field(default="", repr=False)  # RESPOND only: what the agent would say; scanned, never logged

    def __post_init__(self) -> None:
        require_id("action_id", self.action_id)
        require_id("call_id", self.call_id)
        require_id("session_id", self.session_id)
        require_id("trigger_event_id", self.trigger_event_id)
        require_enum("kind", self.kind, ActionKind)
        require_timestamp("proposed_at", self.proposed_at)
        require_int("observed_state_version", self.observed_state_version)
        require_frozen_pairs("params", self.params)
        if not isinstance(self.disclosed_fields, frozenset) or not all(
            isinstance(f, DataField) for f in self.disclosed_fields
        ):
            raise ValidationError("disclosed_fields must be a frozenset of DataField")
        needs_tool = self.kind in (ActionKind.TOOL_CALL, ActionKind.REQUEST_CONFIRMATION)
        if needs_tool:
            require_enum("tool", self.tool, ToolName)
        elif self.tool is not None or self.params:
            raise ValidationError(f"{self.kind.value} must not carry a tool or params")
        if self.disclosed_fields and self.kind is not ActionKind.RESPOND:
            raise ValidationError("only RESPOND actions may declare disclosed_fields")
        if not isinstance(self.response_text, str) or len(self.response_text) > MAX_RESPONSE_TEXT:
            raise ValidationError(f"response_text must be a str of at most {MAX_RESPONSE_TEXT} chars")
        if self.response_text and self.kind is not ActionKind.RESPOND:
            raise ValidationError("only RESPOND actions may carry response_text")

    @classmethod
    def create(
        cls,
        *,
        action_id: str,
        call_id: str,
        session_id: str,
        trigger_event_id: str,
        kind: ActionKind,
        proposed_at: float,
        observed_state_version: int,
        tool: Optional[ToolName] = None,
        params: Optional[Mapping[str, ParamValue]] = None,
        disclosed_fields: FrozenSet[DataField] = frozenset(),
        response_text: str = "",
    ) -> "ProposedAction":
        return cls(
            action_id=action_id,
            call_id=call_id,
            session_id=session_id,
            trigger_event_id=trigger_event_id,
            kind=kind,
            proposed_at=proposed_at,
            observed_state_version=observed_state_version,
            tool=tool,
            params=freeze_pairs("params", params),
            disclosed_fields=frozenset(disclosed_fields),
            response_text=response_text,
        )

    def action_hash(self) -> str:
        """Hash of the WHOLE proposal content (kind, tool, params, disclosures).

        Used to bind an ALLOW decision to any action kind, including actions
        that have no tool (RESPOND, REFUSE, ...). Unlike digest(), the kind is
        included, so a RESPOND can never be swapped for a TOOL_CALL.
        """
        canonical = json.dumps(
            [
                self.kind.value,
                self.session_id,
                self.tool.value if self.tool else None,
                [list(p) for p in self.params],
                sorted(f.value for f in self.disclosed_fields),
                hashlib.sha256(self.response_text.encode("utf-8")).hexdigest() if self.response_text else "",
            ],
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("ascii")).hexdigest()

    def digest(self) -> str:
        """Canonical SHA-256 of what this action *does*: session + tool + params.

        A REQUEST_CONFIRMATION and the later TOOL_CALL it asks about hash
        identically, so a confirmation is bound to the exact tool and
        parameters. Changing any parameter changes the digest. action_id and
        timestamps are excluded on purpose; replay protection is a separate,
        later mechanism keyed on action_id.
        """
        if self.tool is None:
            raise ValidationError(f"{self.kind.value} has no executable digest")
        canonical = json.dumps(
            ["tool_call", self.session_id, self.tool.value, [list(p) for p in self.params]],
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("ascii")).hexdigest()
