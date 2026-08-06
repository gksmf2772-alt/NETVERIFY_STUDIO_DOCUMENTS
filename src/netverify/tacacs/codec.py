"""Strict TACACS+ RFC 8907 framing and legacy body obfuscation."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum

from netverify.security import SecretValue

HEADER_BYTES = 12
MAJOR_VERSION = 0xC
UNENCRYPTED_FLAG = 0x01
SINGLE_CONNECT_FLAG = 0x04
KNOWN_FLAGS = UNENCRYPTED_FLAG | SINGLE_CONNECT_FLAG


class TacacsCodecError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class TacacsPacketType(IntEnum):
    AUTHENTICATION = 1
    AUTHORIZATION = 2
    ACCOUNTING = 3


@dataclass(frozen=True, slots=True)
class TacacsHeader:
    minor_version: int
    packet_type: TacacsPacketType
    sequence: int
    flags: int
    session_id: int
    body_length: int

    @property
    def version_byte(self) -> int:
        return (MAJOR_VERSION << 4) | self.minor_version

    @property
    def single_connect(self) -> bool:
        return bool(self.flags & SINGLE_CONNECT_FLAG)

    @property
    def unencrypted(self) -> bool:
        return bool(self.flags & UNENCRYPTED_FLAG)

    def encode(self) -> bytes:
        validate_header(self)
        return struct.pack(
            "!BBBBII",
            self.version_byte,
            int(self.packet_type),
            self.sequence,
            self.flags,
            self.session_id,
            self.body_length,
        )


def decode_header(raw: bytes, *, max_body_bytes: int) -> TacacsHeader:
    if len(raw) != HEADER_BYTES:
        raise TacacsCodecError("tacacs_header_length", "TACACS+ header must be 12 bytes")
    version, raw_type, sequence, flags, session_id, body_length = struct.unpack("!BBBBII", raw)
    if version >> 4 != MAJOR_VERSION or (version & 0xF) not in {0, 1}:
        raise TacacsCodecError("tacacs_version", "unsupported TACACS+ version")
    try:
        packet_type = TacacsPacketType(raw_type)
    except ValueError as cause:
        raise TacacsCodecError("tacacs_type", "unsupported TACACS+ packet type") from cause
    header = TacacsHeader(
        minor_version=version & 0xF,
        packet_type=packet_type,
        sequence=sequence,
        flags=flags,
        session_id=session_id,
        body_length=body_length,
    )
    validate_header(header, max_body_bytes=max_body_bytes)
    return header


def validate_header(header: TacacsHeader, *, max_body_bytes: int = 16 * 1024 * 1024) -> None:
    if header.minor_version not in {0, 1}:
        raise TacacsCodecError("tacacs_version", "unsupported TACACS+ minor version")
    if not isinstance(header.packet_type, TacacsPacketType):
        raise TacacsCodecError("tacacs_type", "unsupported TACACS+ packet type")
    if not 1 <= header.sequence <= 255:
        raise TacacsCodecError("tacacs_sequence", "TACACS+ sequence is outside 1..255")
    if header.flags & ~KNOWN_FLAGS:
        raise TacacsCodecError("tacacs_flags", "TACACS+ header contains unknown flags")
    if not 0 <= header.session_id <= 0xFFFFFFFF:
        raise TacacsCodecError("tacacs_session_id", "TACACS+ session ID is invalid")
    if not 0 <= header.body_length <= max_body_bytes:
        raise TacacsCodecError("tacacs_body_length", "TACACS+ body length exceeds policy")


def transform_body(header: TacacsHeader, body: bytes, secret: SecretValue) -> bytes:
    """Apply the symmetric RFC 8907 MD5/XOR obfuscation transform.

    This is intentionally named ``transform``/``obfuscation`` and must never be
    represented as modern encryption.
    """

    if len(body) != header.body_length:
        raise TacacsCodecError("tacacs_body_length", "body does not match header length")
    if not isinstance(secret, SecretValue):
        raise TypeError("TACACS+ shared secret must be SecretValue")
    secret_bytes = secret.reveal_bytes()
    seed = (
        struct.pack("!I", header.session_id)
        + secret_bytes
        + bytes((header.version_byte, header.sequence))
    )
    pad = bytearray()
    previous = b""
    try:
        while len(pad) < len(body):
            previous = hashlib.md5(seed + previous, usedforsecurity=False).digest()
            pad.extend(previous)
        return bytes(value ^ pad[index] for index, value in enumerate(body))
    finally:
        mutable = bytearray(secret_bytes)
        for index in range(len(mutable)):
            mutable[index] = 0


def encode_packet(header: TacacsHeader, plaintext_body: bytes, secret: SecretValue) -> bytes:
    if header.body_length != len(plaintext_body):
        header = TacacsHeader(
            minor_version=header.minor_version,
            packet_type=header.packet_type,
            sequence=header.sequence,
            flags=header.flags,
            session_id=header.session_id,
            body_length=len(plaintext_body),
        )
    if header.unencrypted:
        raise TacacsCodecError("tacacs_unencrypted", "unencrypted TACACS+ packets are forbidden")
    return header.encode() + transform_body(header, plaintext_body, secret)


def require_exact_body(body: bytes, expected: int, *, code: str) -> None:
    if len(body) != expected:
        raise TacacsCodecError(code, "TACACS+ body length fields do not consume the body exactly")


def take_fields(
    body: bytes, offset: int, lengths: tuple[int, ...], *, code: str
) -> tuple[bytes, ...]:
    fields: list[bytes] = []
    cursor = offset
    for length in lengths:
        end = cursor + length
        if end > len(body):
            raise TacacsCodecError(code, "TACACS+ variable field exceeds body length")
        fields.append(body[cursor:end])
        cursor = end
    require_exact_body(body, cursor, code=code)
    return tuple(fields)


def printable_ascii(value: bytes, *, field: str, allow_empty: bool = True) -> str:
    if not value and allow_empty:
        return ""
    if not value:
        raise TacacsCodecError("tacacs_text", f"{field} must not be empty")
    if any(octet < 0x20 or octet > 0x7E for octet in value):
        raise TacacsCodecError("tacacs_text", f"{field} must be printable US-ASCII")
    return value.decode("ascii")


def username_text(value: bytes) -> str:
    if not value:
        return ""
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError as cause:
        raise TacacsCodecError("tacacs_username", "username must be valid UTF-8") from cause
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in text):
        raise TacacsCodecError("tacacs_username", "username contains control characters")
    return text
