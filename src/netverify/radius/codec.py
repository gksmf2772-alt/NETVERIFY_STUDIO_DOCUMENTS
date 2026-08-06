"""Bounded RADIUS/UDP framing and RFC authenticator calculations."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import struct
from dataclasses import dataclass
from enum import Enum, IntEnum

from netverify.security import SecretValue

HEADER_BYTES = 20
MAX_PACKET_BYTES = 4095
MESSAGE_AUTHENTICATOR = 80
VENDOR_SPECIFIC = 26


class RadiusCodecError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class RadiusCode(IntEnum):
    ACCESS_REQUEST = 1
    ACCESS_ACCEPT = 2
    ACCESS_REJECT = 3
    ACCOUNTING_REQUEST = 4
    ACCOUNTING_RESPONSE = 5
    ACCESS_CHALLENGE = 11
    STATUS_SERVER = 12
    DISCONNECT_REQUEST = 40
    DISCONNECT_ACK = 41
    DISCONNECT_NAK = 42
    COA_REQUEST = 43
    COA_ACK = 44
    COA_NAK = 45
    PROTOCOL_ERROR = 52


class RadiusAuthenticatorStatus(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    NOT_PRESENT = "NOT_PRESENT"
    NOT_REQUIRED = "NOT_REQUIRED"
    UNVERIFIABLE_BY_DESIGN = "UNVERIFIABLE_BY_DESIGN"


@dataclass(frozen=True, slots=True)
class RadiusAttribute:
    type: int
    value: bytes
    raw: bytes
    index: int
    name: str | None = None
    vendor_id: int | None = None
    vendor_type: int | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.type <= 255:
            raise ValueError("RADIUS attribute type must be 1..255")
        if not isinstance(self.value, bytes) or len(self.value) > 253:
            raise ValueError("RADIUS attribute value exceeds 253 bytes")
        if self.raw != bytes((self.type, len(self.value) + 2)) + self.value:
            raise ValueError("RADIUS attribute raw bytes do not match type/value")
        if self.index < 0:
            raise ValueError("RADIUS attribute index must not be negative")


@dataclass(frozen=True, slots=True)
class RadiusPacket:
    code: RadiusCode
    identifier: int
    authenticator: bytes
    attributes: tuple[RadiusAttribute, ...]
    raw: bytes

    def __post_init__(self) -> None:
        if not 0 <= self.identifier <= 255:
            raise ValueError("RADIUS identifier must be 0..255")
        if len(self.authenticator) != 16:
            raise ValueError("RADIUS authenticator must be 16 bytes")

    def values(self, attribute_type: int) -> tuple[bytes, ...]:
        return tuple(item.value for item in self.attributes if item.type == attribute_type)


def encode_attribute(attribute_type: int, value: bytes) -> bytes:
    if not 1 <= attribute_type <= 255:
        raise RadiusCodecError("radius_attribute_type", "attribute type must be 1..255")
    if not isinstance(value, bytes) or len(value) > 253:
        raise RadiusCodecError("radius_attribute_length", "attribute value exceeds 253 bytes")
    return bytes((attribute_type, len(value) + 2)) + value


def encode_vendor_attribute(vendor_id: int, vendor_type: int, value: bytes) -> bytes:
    if not 1 <= vendor_id <= 0xFFFFFFFF or not 1 <= vendor_type <= 255:
        raise RadiusCodecError("radius_vsa_type", "vendor ID/type is invalid")
    if len(value) > 247:
        raise RadiusCodecError("radius_vsa_length", "vendor value exceeds 247 bytes")
    return encode_attribute(
        VENDOR_SPECIFIC,
        struct.pack("!I", vendor_id) + bytes((vendor_type, len(value) + 2)) + value,
    )


def decode_packet(raw: bytes, *, max_packet_bytes: int = MAX_PACKET_BYTES) -> RadiusPacket:
    if not isinstance(raw, bytes) or len(raw) < HEADER_BYTES:
        raise RadiusCodecError("radius_packet_length", "RADIUS packet is shorter than 20 bytes")
    if len(raw) > min(max_packet_bytes, MAX_PACKET_BYTES):
        raise RadiusCodecError("radius_packet_length", "RADIUS packet exceeds the bounded limit")
    code_value, identifier, length = struct.unpack("!BBH", raw[:4])
    if length < HEADER_BYTES or length > len(raw) or length > MAX_PACKET_BYTES:
        raise RadiusCodecError("radius_packet_length", "RADIUS Length field is invalid")
    packet_raw = raw[:length]
    try:
        code = RadiusCode(code_value)
    except ValueError as cause:
        raise RadiusCodecError("radius_code", "unsupported RADIUS packet code") from cause
    attributes: list[RadiusAttribute] = []
    cursor = HEADER_BYTES
    while cursor < length:
        if cursor + 2 > length:
            raise RadiusCodecError("radius_attribute_length", "attribute header is truncated")
        attribute_type, attribute_length = packet_raw[cursor : cursor + 2]
        if attribute_type == 0 or attribute_length < 2 or cursor + attribute_length > length:
            raise RadiusCodecError("radius_attribute_length", "attribute length is invalid")
        item_raw = packet_raw[cursor : cursor + attribute_length]
        value = item_raw[2:]
        vendor_id: int | None = None
        vendor_type: int | None = None
        if attribute_type == VENDOR_SPECIFIC:
            if len(value) < 6:
                raise RadiusCodecError("radius_vsa_length", "VSA is truncated")
            vendor_id = struct.unpack("!I", value[:4])[0]
            vendor_type, vendor_length = value[4:6]
            if (
                vendor_id == 0
                or vendor_type == 0
                or vendor_length < 2
                or vendor_length > len(value) - 4
            ):
                raise RadiusCodecError("radius_vsa_length", "bounded VSA payload is invalid")
        attributes.append(
            RadiusAttribute(
                type=attribute_type,
                value=value,
                raw=item_raw,
                index=len(attributes),
                vendor_id=vendor_id,
                vendor_type=vendor_type,
            )
        )
        cursor += attribute_length
    return RadiusPacket(code, identifier, packet_raw[4:20], tuple(attributes), packet_raw)


def encode_request(
    code: RadiusCode,
    identifier: int,
    authenticator: bytes,
    attributes: tuple[bytes, ...],
) -> bytes:
    if code not in {
        RadiusCode.ACCESS_REQUEST,
        RadiusCode.ACCOUNTING_REQUEST,
        RadiusCode.STATUS_SERVER,
        RadiusCode.DISCONNECT_REQUEST,
        RadiusCode.COA_REQUEST,
    }:
        raise RadiusCodecError("radius_code", "packet is not a request code")
    return _encode_base(code, identifier, authenticator, attributes)


def encode_response(
    code: RadiusCode,
    identifier: int,
    request_authenticator: bytes,
    attributes: tuple[bytes, ...],
    secret: SecretValue,
    *,
    include_message_authenticator: bool = True,
    message_authenticator_first: bool = True,
) -> bytes:
    if code not in {
        RadiusCode.ACCESS_ACCEPT,
        RadiusCode.ACCESS_REJECT,
        RadiusCode.ACCESS_CHALLENGE,
        RadiusCode.ACCOUNTING_RESPONSE,
        RadiusCode.DISCONNECT_ACK,
        RadiusCode.DISCONNECT_NAK,
        RadiusCode.COA_ACK,
        RadiusCode.COA_NAK,
        RadiusCode.PROTOCOL_ERROR,
    }:
        raise RadiusCodecError("radius_code", "packet is not a response code")
    if len(request_authenticator) != 16:
        raise RadiusCodecError("radius_authenticator", "request authenticator must be 16 bytes")
    items = list(attributes)
    if include_message_authenticator:
        ma = encode_attribute(MESSAGE_AUTHENTICATOR, bytes(16))
        if message_authenticator_first:
            items.insert(0, ma)
        else:
            items.append(ma)
        temporary = _encode_base(code, identifier, request_authenticator, tuple(items))
        digest = calculate_message_authenticator(temporary, secret)
        items = _replace_message_authenticator(tuple(items), digest)
    temporary = _encode_base(code, identifier, request_authenticator, tuple(items))
    response_authenticator = calculate_response_authenticator(
        temporary, request_authenticator, secret
    )
    return temporary[:4] + response_authenticator + temporary[20:]


def calculate_accounting_request_authenticator(packet: bytes, secret: SecretValue) -> bytes:
    parsed = decode_packet(packet)
    if parsed.code is not RadiusCode.ACCOUNTING_REQUEST:
        raise RadiusCodecError(
            "radius_code", "accounting authenticator requires Accounting-Request"
        )
    return calculate_request_authenticator(packet, secret)


def calculate_request_authenticator(packet: bytes, secret: SecretValue) -> bytes:
    """Calculate the zero-field MD5 authenticator used by Accounting and RFC 5176 requests."""

    parsed = decode_packet(packet)
    if parsed.code not in {
        RadiusCode.ACCOUNTING_REQUEST,
        RadiusCode.DISCONNECT_REQUEST,
        RadiusCode.COA_REQUEST,
    }:
        raise RadiusCodecError(
            "radius_code",
            "zero-field request authenticator requires Accounting, Disconnect, or CoA request",
        )
    key = _secret_bytes(secret)
    try:
        return hashlib.md5(
            parsed.raw[:4] + bytes(16) + parsed.raw[20:] + key,
            usedforsecurity=False,
        ).digest()
    finally:
        _wipe(key)


def verify_accounting_request_authenticator(
    packet: bytes, secret: SecretValue
) -> RadiusAuthenticatorStatus:
    parsed = decode_packet(packet)
    expected = calculate_accounting_request_authenticator(packet, secret)
    return (
        RadiusAuthenticatorStatus.VALID
        if hmac.compare_digest(expected, parsed.authenticator)
        else RadiusAuthenticatorStatus.INVALID
    )


def verify_request_authenticator(packet: bytes, secret: SecretValue) -> RadiusAuthenticatorStatus:
    parsed = decode_packet(packet)
    expected = calculate_request_authenticator(packet, secret)
    return (
        RadiusAuthenticatorStatus.VALID
        if hmac.compare_digest(expected, parsed.authenticator)
        else RadiusAuthenticatorStatus.INVALID
    )


def calculate_response_authenticator(
    response_packet: bytes, request_authenticator: bytes, secret: SecretValue
) -> bytes:
    if len(request_authenticator) != 16:
        raise RadiusCodecError("radius_authenticator", "request authenticator must be 16 bytes")
    decode_packet(response_packet)
    key = _secret_bytes(secret)
    try:
        return hashlib.md5(
            response_packet[:4] + request_authenticator + response_packet[20:] + key,
            usedforsecurity=False,
        ).digest()
    finally:
        _wipe(key)


def calculate_message_authenticator(
    packet: bytes,
    secret: SecretValue,
    *,
    request_authenticator: bytes | None = None,
    zero_packet_authenticator: bool = False,
) -> bytes:
    parsed = decode_packet(packet)
    positions = _message_authenticator_positions(parsed)
    if len(positions) != 1:
        raise RadiusCodecError(
            "radius_message_authenticator_count", "exactly one Message-Authenticator is required"
        )
    mutable = bytearray(parsed.raw)
    position = positions[0]
    mutable[position + 2 : position + 18] = bytes(16)
    if request_authenticator is not None:
        if len(request_authenticator) != 16:
            raise RadiusCodecError("radius_authenticator", "request authenticator must be 16 bytes")
        mutable[4:20] = request_authenticator
    elif zero_packet_authenticator:
        mutable[4:20] = bytes(16)
    key = _secret_bytes(secret)
    try:
        return hmac.new(key, mutable, digestmod=hashlib.md5).digest()
    finally:
        _wipe(key)


def verify_message_authenticator(
    packet: bytes,
    secret: SecretValue,
    *,
    request_authenticator: bytes | None = None,
    zero_packet_authenticator: bool = False,
    required: bool = True,
) -> RadiusAuthenticatorStatus:
    parsed = decode_packet(packet)
    values = parsed.values(MESSAGE_AUTHENTICATOR)
    if not values:
        return (
            RadiusAuthenticatorStatus.NOT_PRESENT
            if required
            else RadiusAuthenticatorStatus.NOT_REQUIRED
        )
    if len(values) != 1 or len(values[0]) != 16:
        return RadiusAuthenticatorStatus.INVALID
    expected = calculate_message_authenticator(
        parsed.raw,
        secret,
        request_authenticator=request_authenticator,
        zero_packet_authenticator=zero_packet_authenticator,
    )
    return (
        RadiusAuthenticatorStatus.VALID
        if hmac.compare_digest(expected, values[0])
        else RadiusAuthenticatorStatus.INVALID
    )


def decrypt_user_password(
    ciphertext: bytes, request_authenticator: bytes, secret: SecretValue
) -> bytes:
    if not ciphertext or len(ciphertext) % 16 or len(ciphertext) > 128:
        raise RadiusCodecError("radius_user_password", "User-Password ciphertext length is invalid")
    if len(request_authenticator) != 16:
        raise RadiusCodecError("radius_authenticator", "request authenticator must be 16 bytes")
    key = _secret_bytes(secret)
    result = bytearray()
    previous = request_authenticator
    try:
        for offset in range(0, len(ciphertext), 16):
            block = ciphertext[offset : offset + 16]
            digest = hashlib.md5(key + previous, usedforsecurity=False).digest()
            result.extend(left ^ right for left, right in zip(block, digest, strict=True))
            previous = block
        return bytes(result).rstrip(b"\0")
    finally:
        _wipe(key)
        _wipe(result)


def encode_user_password(
    password: bytes, request_authenticator: bytes, secret: SecretValue
) -> bytes:
    if not password or len(password) > 128 or len(request_authenticator) != 16:
        raise RadiusCodecError("radius_user_password", "User-Password input is invalid")
    padded = password + bytes((-len(password)) % 16)
    key = _secret_bytes(secret)
    result = bytearray()
    previous = request_authenticator
    try:
        for offset in range(0, len(padded), 16):
            digest = hashlib.md5(key + previous, usedforsecurity=False).digest()
            block = bytes(
                left ^ right
                for left, right in zip(padded[offset : offset + 16], digest, strict=True)
            )
            result.extend(block)
            previous = block
        return bytes(result)
    finally:
        _wipe(key)
        _wipe(result)


def decode_ipv4(value: bytes) -> str:
    if len(value) != 4:
        raise RadiusCodecError("radius_ipv4", "IPv4 attribute must be four bytes")
    return str(ipaddress.ip_address(value))


def decode_integer(value: bytes) -> int:
    if len(value) != 4:
        raise RadiusCodecError("radius_integer", "integer attribute must be four bytes")
    return struct.unpack("!I", value)[0]


def _encode_base(
    code: RadiusCode, identifier: int, authenticator: bytes, attributes: tuple[bytes, ...]
) -> bytes:
    if not 0 <= identifier <= 255 or len(authenticator) != 16:
        raise RadiusCodecError("radius_header", "identifier or authenticator is invalid")
    if any(len(item) < 2 or item[1] != len(item) for item in attributes):
        raise RadiusCodecError("radius_attribute_length", "encoded attribute is invalid")
    length = HEADER_BYTES + sum(len(item) for item in attributes)
    if length > MAX_PACKET_BYTES:
        raise RadiusCodecError("radius_packet_length", "encoded packet exceeds 4095 bytes")
    return struct.pack("!BBH", int(code), identifier, length) + authenticator + b"".join(attributes)


def _replace_message_authenticator(attributes: tuple[bytes, ...], digest: bytes) -> list[bytes]:
    replaced = False
    output: list[bytes] = []
    for item in attributes:
        if item[0] == MESSAGE_AUTHENTICATOR:
            if replaced:
                raise RadiusCodecError(
                    "radius_message_authenticator_count", "duplicate Message-Authenticator"
                )
            output.append(encode_attribute(MESSAGE_AUTHENTICATOR, digest))
            replaced = True
        else:
            output.append(item)
    return output


def _message_authenticator_positions(packet: RadiusPacket) -> tuple[int, ...]:
    positions: list[int] = []
    cursor = HEADER_BYTES
    for attribute in packet.attributes:
        if attribute.type == MESSAGE_AUTHENTICATOR:
            positions.append(cursor)
        cursor += len(attribute.raw)
    return tuple(positions)


def _secret_bytes(secret: SecretValue) -> bytes:
    if not isinstance(secret, SecretValue):
        raise TypeError("RADIUS shared secret must be SecretValue")
    return secret.reveal_bytes()


def _wipe(value: bytes | bytearray) -> None:
    mutable = value if isinstance(value, bytearray) else bytearray(value)
    for index in range(len(mutable)):
        mutable[index] = 0
