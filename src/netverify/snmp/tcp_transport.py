"""Bounded RFC 3430 SNMP-over-TCP transport.

This POST-V1 transport is intentionally a Python API capability only. It
uses the outer BER SEQUENCE length as the message boundary and never adds a
private length prefix to the wire representation.
"""

from __future__ import annotations

import asyncio
from typing import Protocol, runtime_checkable

from .manager import SnmpManagerError

_DEFAULT_MAX_MESSAGE_BYTES = 65_507
_MAX_LENGTH_OCTETS = 4


@runtime_checkable
class _TcpTarget(Protocol):
    @property
    def host(self) -> str: ...

    @property
    def port(self) -> int: ...

    @property
    def timeout_seconds(self) -> float: ...


class TcpSnmpTransport:
    """One bounded TCP connection per SNMP request/response transaction."""

    transport_name = "tcp"

    def __init__(self, *, max_message_bytes: int = _DEFAULT_MAX_MESSAGE_BYTES) -> None:
        if (
            isinstance(max_message_bytes, bool)
            or not isinstance(max_message_bytes, int)
            or not 2 <= max_message_bytes <= _DEFAULT_MAX_MESSAGE_BYTES
        ):
            raise ValueError("max_message_bytes must be from 2 through 65507")
        self._max_message_bytes = max_message_bytes

    async def request(self, payload: bytes, target: _TcpTarget) -> bytes:
        if not isinstance(payload, bytes) or not payload:
            raise TypeError("SNMP request payload must be non-empty bytes")
        if not isinstance(target, _TcpTarget):
            raise TypeError("target must provide host, port, and timeout_seconds")
        _validate_complete_message(payload, self._max_message_bytes)
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(target.timeout_seconds):
                reader, writer = await asyncio.open_connection(target.host, target.port)
                writer.write(payload)
                await writer.drain()
                return await _read_message(reader, self._max_message_bytes)
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(
                        writer.wait_closed(),
                        timeout=min(float(target.timeout_seconds), 1.0),
                    )
                except (ConnectionError, OSError, TimeoutError):
                    pass


async def _read_message(
    reader: asyncio.StreamReader,
    max_message_bytes: int,
) -> bytes:
    try:
        prefix = await reader.readexactly(2)
        length_octet = prefix[1]
        if length_octet < 0x80:
            length_bytes = b""
            content_length = length_octet
        else:
            length_count = length_octet & 0x7F
            if length_count == 0:
                raise _framing_error("indefinite BER length is forbidden")
            if length_count > _MAX_LENGTH_OCTETS:
                raise _framing_error("BER length field exceeds its width limit")
            length_bytes = await reader.readexactly(length_count)
            content_length = _decode_long_length(length_bytes)
        header = prefix + length_bytes
        total_length = len(header) + content_length
        if total_length > max_message_bytes:
            raise SnmpManagerError(
                "SNMP_RESPONSE_SIZE_LIMIT",
                "SNMP-over-TCP response exceeds the configured size limit",
            )
        content = await reader.readexactly(content_length)
    except asyncio.IncompleteReadError as cause:
        raise SnmpManagerError(
            "SNMP_TCP_RESPONSE_TRUNCATED",
            "SNMP-over-TCP peer closed before one complete BER message",
        ) from cause
    message = header + content
    _validate_complete_message(message, max_message_bytes)
    return message


def _validate_complete_message(payload: bytes, max_message_bytes: int) -> None:
    if len(payload) > max_message_bytes:
        raise SnmpManagerError(
            "SNMP_REQUEST_SIZE_LIMIT",
            "SNMP-over-TCP request exceeds the configured size limit",
        )
    if len(payload) < 2 or payload[0] != 0x30:
        raise _framing_error("SNMP message must start with one BER SEQUENCE")
    length_octet = payload[1]
    if length_octet < 0x80:
        header_length = 2
        content_length = length_octet
    else:
        length_count = length_octet & 0x7F
        if length_count == 0:
            raise _framing_error("indefinite BER length is forbidden")
        if length_count > _MAX_LENGTH_OCTETS or len(payload) < 2 + length_count:
            raise _framing_error("BER length field is invalid or truncated")
        header_length = 2 + length_count
        content_length = _decode_long_length(payload[2:header_length])
    if header_length + content_length != len(payload):
        raise _framing_error("SNMP request must contain exactly one BER message")


def _decode_long_length(value: bytes) -> int:
    if not value or value[0] == 0:
        raise _framing_error("BER length must use its minimal definite form")
    decoded = int.from_bytes(value, "big")
    if decoded < 0x80:
        raise _framing_error("long-form BER length is non-minimal")
    return decoded


def _framing_error(reason: str) -> SnmpManagerError:
    return SnmpManagerError(
        "SNMP_TCP_FRAMING_INVALID",
        f"SNMP-over-TCP BER framing is invalid: {reason}",
    )
