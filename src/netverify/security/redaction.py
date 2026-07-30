"""Typed secret values and common serialization redaction."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

REDACTED = "<redacted>"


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


def redact_for_serialization(value: Any) -> Any:
    """Return a JSON-compatible structure with typed secrets replaced."""

    if isinstance(value, SecretValue):
        return REDACTED
    if isinstance(value, Mapping):
        return {str(key): redact_for_serialization(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(redact_for_serialization(item) for item in value)
    if isinstance(value, list):
        return [redact_for_serialization(item) for item in value]
    if isinstance(value, set):
        return sorted(
            (redact_for_serialization(item) for item in value),
            key=repr,
        )
    return value
