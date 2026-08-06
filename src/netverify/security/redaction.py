"""Typed secret values and common serialization redaction."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from typing import Any

REDACTED = "<redacted>"


class RedactionError(ValueError):
    """A structure cannot be redacted without ambiguity or data loss."""


class SecretValue:
    """A secret byte buffer with deliberately safe string representations.

    ``clear`` is best-effort only. CPython and downstream libraries may retain
    copies, so callers must still exclude secrets from logs, exceptions, crash
    dumps, and serialized structures.
    """

    __slots__ = ("_buffer",)

    def __init__(self, value: str | bytes | bytearray) -> None:
        if isinstance(value, str):
            raw = value.encode("utf-8")
        elif isinstance(value, bytes | bytearray):
            raw = bytes(value)
        else:
            raise TypeError("SecretValue requires str, bytes, or bytearray")
        if not raw:
            raise ValueError("SecretValue cannot be empty")
        self._buffer = bytearray(raw)

    def __repr__(self) -> str:
        return "SecretValue(<redacted>)"

    def __str__(self) -> str:
        return REDACTED

    def __reduce__(self) -> object:
        raise TypeError("SecretValue cannot be pickled")

    def reveal_bytes(self) -> bytes:
        """Return an explicit copy for the smallest possible protocol scope."""

        return bytes(self._buffer)

    def clear(self) -> None:
        """Overwrite this object's mutable buffer on a best-effort basis."""

        for index in range(len(self._buffer)):
            self._buffer[index] = 0


def _redact(value: Any, active_containers: set[int]) -> Any:
    if isinstance(value, SecretValue):
        return REDACTED

    if is_dataclass(value) and not isinstance(value, type):
        identity = id(value)
        if identity in active_containers:
            raise RedactionError("cyclic redaction structure is not allowed")
        active_containers.add(identity)
        try:
            return {
                field.name: _redact(getattr(value, field.name), active_containers)
                for field in fields(value)
            }
        finally:
            active_containers.remove(identity)

    if isinstance(value, Mapping):
        identity = id(value)
        if identity in active_containers:
            raise RedactionError("cyclic redaction structure is not allowed")
        active_containers.add(identity)
        try:
            redacted: dict[str, Any] = {}
            for key, item in value.items():
                redacted_key = REDACTED if isinstance(key, SecretValue) else str(key)
                if redacted_key in redacted:
                    raise RedactionError("redacted mapping keys must remain unique")
                redacted[redacted_key] = _redact(item, active_containers)
            return redacted
        finally:
            active_containers.remove(identity)

    if isinstance(value, list | tuple):
        identity = id(value)
        if identity in active_containers:
            raise RedactionError("cyclic redaction structure is not allowed")
        active_containers.add(identity)
        try:
            return [_redact(item, active_containers) for item in value]
        finally:
            active_containers.remove(identity)

    if isinstance(value, set | frozenset):
        return sorted(
            (_redact(item, active_containers) for item in value),
            key=repr,
        )
    return value


def redact_for_serialization(value: Any) -> Any:
    """Return a JSON-compatible structure with typed secrets replaced."""

    return _redact(value, set())


def redact_json_bytes(value: Any) -> bytes:
    """Return deterministic UTF-8 JSON for storage and export boundaries."""

    redacted = redact_for_serialization(value)
    try:
        return json.dumps(
            redacted,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise RedactionError("value is not JSON serializable after typed redaction") from error


def redact_for_logging(value: Any) -> str:
    """Return deterministic redacted JSON text suitable for structured logs."""

    return redact_json_bytes(value).decode("utf-8")
