"""Shared validation helpers for all models.

Design rule: models validate themselves at construction and never coerce.
A string where an enum is expected, a bool where an int is expected, or a
float where a parameter is expected is an error, not something to "fix".
Silent coercion is how malformed input slips past a safety layer.
"""
from __future__ import annotations

import math
import re
from enum import Enum
from typing import Any, Mapping, Optional, Tuple, Type, TypeVar, Union

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
INVARIANT_ID_RE = re.compile(r"^INV-\d{2}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_PARAM_ENTRIES = 32
MAX_STRING_LENGTH = 1000
MAX_ABS_INT = 10**15

# Floats are deliberately NOT allowed: 1.0 vs 1 and NaN make canonical digests
# ambiguous. Money is expressed as integer cents.
ParamValue = Union[str, int, bool, None]
Pairs = Tuple[Tuple[str, ParamValue], ...]

E = TypeVar("E", bound=Enum)


class ValidationError(ValueError):
    """Raised when a model is constructed with invalid data."""


def require_id(name: str, value: Any) -> str:
    if not isinstance(value, str) or not ID_RE.match(value):
        raise ValidationError(f"{name} must match {ID_RE.pattern}")
    return value


def require_int(name: str, value: Any, minimum: int = 0) -> int:
    # bool is a subclass of int; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an int")
    if value < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    return value


def require_timestamp(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be a number")
    if not math.isfinite(value) or value < 0:
        raise ValidationError(f"{name} must be finite and >= 0")
    return value


def require_enum(name: str, value: Any, enum_cls: Type[E]) -> E:
    if not isinstance(value, enum_cls):
        raise ValidationError(f"{name} must be a {enum_cls.__name__}")
    return value


def require_digest(name: str, value: Any) -> str:
    if not isinstance(value, str) or not DIGEST_RE.match(value):
        raise ValidationError(f"{name} must be a 64-char lowercase hex digest")
    return value


def _check_pair(name: str, key: Any, val: Any) -> None:
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise ValidationError(f"{name} key must match {KEY_RE.pattern}")
    if val is None or isinstance(val, bool):
        return
    if isinstance(val, int):
        if abs(val) > MAX_ABS_INT:
            raise ValidationError(f"{name}[{key}] int out of range")
        return
    if isinstance(val, str):
        if len(val) > MAX_STRING_LENGTH:
            raise ValidationError(f"{name}[{key}] string too long")
        return
    raise ValidationError(f"{name}[{key}] must be str, int, bool or None")


def freeze_pairs(name: str, mapping: Optional[Mapping[str, ParamValue]]) -> Pairs:
    """Convert a mapping to a sorted, immutable, hashable tuple of pairs."""
    if mapping is None:
        return ()
    if not isinstance(mapping, Mapping):
        raise ValidationError(f"{name} must be a mapping")
    if len(mapping) > MAX_PARAM_ENTRIES:
        raise ValidationError(f"{name} has too many entries")
    for k, v in mapping.items():
        _check_pair(name, k, v)
    return tuple(sorted(mapping.items(), key=lambda kv: kv[0]))


def require_frozen_pairs(name: str, value: Any) -> Pairs:
    """Validate that value is already in canonical frozen form."""
    if not isinstance(value, tuple):
        raise ValidationError(f"{name} must be a tuple of pairs (use .create())")
    if len(value) > MAX_PARAM_ENTRIES:
        raise ValidationError(f"{name} has too many entries")
    keys = []
    for item in value:
        if not (isinstance(item, tuple) and len(item) == 2):
            raise ValidationError(f"{name} must contain (key, value) pairs")
        _check_pair(name, item[0], item[1])
        keys.append(item[0])
    if keys != sorted(set(keys)):
        raise ValidationError(f"{name} keys must be unique and sorted")
    return value
