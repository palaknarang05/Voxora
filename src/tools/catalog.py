"""Controlled tool catalog: only registered tools can ever execute.

Each ToolDefinition = classification (ToolSpec: id, description, permission,
risk, auth/confirmation flags) + strict parameter rules + execution handler.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Mapping, Optional, Tuple

from src.models.actions import ProposedAction, ToolName, ToolSpec
from src.models.common import ParamValue, ValidationError


@dataclass(frozen=True)
class ParamRule:
    kind: type  # str, int or bool (exact type; bool is not accepted as int)
    required: bool = True
    min_value: Optional[int] = None
    max_value: Optional[int] = None
    max_len: int = 200
    choices: Optional[FrozenSet[str]] = None


Handler = Callable[[Mapping[str, ParamValue]], Mapping[str, ParamValue]]


@dataclass(frozen=True)
class ToolDefinition:
    spec: ToolSpec
    params: Mapping[str, ParamRule]
    handler: Handler

    def __post_init__(self) -> None:
        if not callable(self.handler):
            raise ValidationError("handler must be callable")


class CatalogError(Exception):
    pass


class ToolCatalog:
    def __init__(self) -> None:
        self._defs: Dict[ToolName, ToolDefinition] = {}
        self._frozen = False

    def register(self, definition: ToolDefinition) -> None:
        if self._frozen:
            raise CatalogError("catalog is frozen")
        if definition.spec.tool in self._defs:
            raise CatalogError(f"{definition.spec.tool.value} already registered")
        self._defs[definition.spec.tool] = definition

    def freeze(self) -> None:
        self._frozen = True

    def get(self, tool: object) -> Optional[ToolDefinition]:
        return self._defs.get(tool) if isinstance(tool, ToolName) else None

    def spec(self, tool: object) -> Optional[ToolSpec]:
        d = self.get(tool)
        return d.spec if d else None

    def tools(self) -> Tuple[ToolName, ...]:
        return tuple(sorted(self._defs, key=lambda t: t.value))

    def validate_params(self, action: ProposedAction) -> Optional[str]:
        """Return None if parameters are valid, else a short reason (no values)."""
        d = self.get(action.tool)
        if d is None:
            return "unknown tool"
        given = dict(action.params)
        for key in given:
            if key not in d.params:
                return "unexpected parameter"
        for key, rule in d.params.items():
            if key not in given:
                if rule.required:
                    return f"missing required parameter '{key}'"
                continue
            val = given[key]
            if rule.kind is bool:
                if not isinstance(val, bool):
                    return f"parameter '{key}' must be bool"
            elif rule.kind is int:
                if isinstance(val, bool) or not isinstance(val, int):
                    return f"parameter '{key}' must be int"
                if rule.min_value is not None and val < rule.min_value:
                    return f"parameter '{key}' below minimum"
                if rule.max_value is not None and val > rule.max_value:
                    return f"parameter '{key}' above maximum"
            else:
                if not isinstance(val, str) or not val:
                    return f"parameter '{key}' must be a non-empty string"
                if len(val) > rule.max_len:
                    return f"parameter '{key}' too long"
                if rule.choices is not None and val not in rule.choices:
                    return f"parameter '{key}' not an allowed value"
        return None
