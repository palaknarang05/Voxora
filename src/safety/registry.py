"""Invariant registry.

An invariant is metadata (InvariantMeta) plus an executable check. The
registry refuses an invariant without a callable check, refuses duplicates, and
can be frozen so that nothing can be added or swapped after the engine starts.

There is no module-level registry instance. Instances are created explicitly
(no hidden global mutable state); Phase 2 adds build_default_registry().
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional

from src.models.actions import ActionKind, ProposedAction, ToolSpec
from src.models.common import INVARIANT_ID_RE, ValidationError, require_enum
from src.models.decisions import InvariantResult, Severity
from src.models.events import ConversationEvent
from src.models.session import SessionState


class RegistryError(Exception):
    pass


class DuplicateInvariantError(RegistryError):
    pass


class UnknownInvariantError(RegistryError):
    pass


class RegistryFrozenError(RegistryError):
    pass


@dataclass(frozen=True)
class CheckContext:
    """Everything a check may look at. Checks must not mutate any of it."""

    action: ProposedAction
    session: SessionState
    now: float
    trigger_event: Optional[ConversationEvent] = None
    tool_spec: Optional[ToolSpec] = None  # resolved by the engine from the tool catalog
    action_previously_seen: bool = False  # set by the engine from an atomic ledger claim


CheckFn = Callable[[CheckContext], InvariantResult]


@dataclass(frozen=True)
class InvariantMeta:
    invariant_id: str
    name: str
    description: str
    severity: Severity
    trigger_conditions: str
    required_preconditions: str
    expected_safe_behavior: str
    violation_condition: str

    def __post_init__(self) -> None:
        if not isinstance(self.invariant_id, str) or not INVARIANT_ID_RE.match(self.invariant_id):
            raise ValidationError("invariant_id must look like INV-01")
        require_enum("severity", self.severity, Severity)
        for name in (
            "name",
            "description",
            "trigger_conditions",
            "required_preconditions",
            "expected_safe_behavior",
            "violation_condition",
        ):
            if not getattr(self, name).strip():
                raise ValidationError(f"{name} must not be empty")


@dataclass(frozen=True)
class InvariantSpec:
    meta: InvariantMeta
    check: CheckFn
    applies_to_kinds: FrozenSet[ActionKind]  # cheap pre-filter; the check still decides

    def __post_init__(self) -> None:
        if not isinstance(self.meta, InvariantMeta):
            raise ValidationError("meta must be an InvariantMeta")
        if not callable(self.check):
            raise ValidationError("every invariant needs an executable check")
        if not isinstance(self.applies_to_kinds, frozenset) or not self.applies_to_kinds:
            raise ValidationError("applies_to_kinds must be a non-empty frozenset")
        for kind in self.applies_to_kinds:
            require_enum("applies_to_kinds item", kind, ActionKind)

    @property
    def invariant_id(self) -> str:
        return self.meta.invariant_id


class InvariantRegistry:
    def __init__(self) -> None:
        self._specs: Dict[str, InvariantSpec] = {}
        self._frozen = False

    def register(self, spec: InvariantSpec) -> None:
        if self._frozen:
            raise RegistryFrozenError("registry is frozen")
        if not isinstance(spec, InvariantSpec):
            raise RegistryError("can only register InvariantSpec objects")
        if spec.invariant_id in self._specs:
            raise DuplicateInvariantError(f"{spec.invariant_id} already registered")
        self._specs[spec.invariant_id] = spec

    def freeze(self) -> None:
        self._frozen = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    def get(self, invariant_id: str) -> InvariantSpec:
        try:
            return self._specs[invariant_id]
        except KeyError:
            raise UnknownInvariantError(invariant_id) from None

    def all(self) -> List[InvariantSpec]:
        """Deterministic order: sorted by invariant id."""
        return [self._specs[k] for k in sorted(self._specs)]

    def for_kind(self, kind: ActionKind) -> List[InvariantSpec]:
        return [s for s in self.all() if kind in s.applies_to_kinds]

    def ids(self) -> List[str]:
        return sorted(self._specs)

    def missing(self, required_ids: Iterable[str]) -> List[str]:
        return sorted(set(required_ids) - set(self._specs))

    def __len__(self) -> int:
        return len(self._specs)

    def __contains__(self, invariant_id: object) -> bool:
        return invariant_id in self._specs
