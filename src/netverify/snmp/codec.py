"""Bounded BER codec for the local SNMP v1/v2c manager slice."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from dataclasses import dataclass
from enum import IntEnum


class SnmpCodecError(ValueError):
    """Stable BER/SNMP decoding failure."""

    def __init__(self, code: str, message: str, *, offset: int | None = None) -> None:
        self.code = code
        self.offset = offset
        super().__init__(message)


class SnmpVersion(IntEnum):
    V1 = 0
    V2C = 1


class SnmpPduType(IntEnum):
    GET_REQUEST = 0xA0
    GET_NEXT_REQUEST = 0xA1
    RESPONSE = 0xA2
    SET_REQUEST = 0xA3
    TRAP_V1 = 0xA4
    GET_BULK_REQUEST = 0xA5
    INFORM_REQUEST = 0xA6
    TRAP_V2 = 0xA7
    REPORT = 0xA8


_VALUE_TYPES = {
    0x02: "INTEGER",
    0x04: "OCTET_STRING",
    0x05: "NULL",
    0x06: "OBJECT_IDENTIFIER",
    0x40: "IP_ADDRESS",
    0x41: "COUNTER32",
    0x42: "GAUGE32",
    0x43: "TIME_TICKS",
    0x44: "OPAQUE",
    0x46: "COUNTER64",
    0x80: "NO_SUCH_OBJECT",
    0x81: "NO_SUCH_INSTANCE",
    0x82: "END_OF_MIB_VIEW",
}
_EXCEPTION_TAGS = {0x80, 0x81, 0x82}
_UNSIGNED_TAGS = {0x41, 0x42, 0x43, 0x46}


@dataclass(frozen=True, slots=True)
class SnmpCodecLimits:
    max_message_bytes: int = 65507
    max_tlv_bytes: int = 1024 * 1024
    max_varbinds: int = 4096
    max_oid_arcs: int = 128
    max_nesting: int = 16

    def __post_init__(self) -> None:
        for value in (
            self.max_message_bytes,
            self.max_tlv_bytes,
            self.max_varbinds,
            self.max_oid_arcs,
            self.max_nesting,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("SNMP codec limits must be positive integers")


@dataclass(frozen=True, slots=True)
class SnmpValue:
    type_name: str
    tag: int
    value: int | bytes | str | tuple[int, ...] | None
    raw: bytes
    display: str
    exception: str | None = None

    def to_payload(self) -> dict[str, object]:
        value: object = self.value
        if isinstance(value, bytes):
            value = base64.b64encode(value).decode("ascii")
        elif isinstance(value, tuple):
            value = ".".join(str(arc) for arc in value)
        return {
            "type": self.type_name,
            "tag": self.tag,
            "value": value,
            "display": self.display,
            "raw_base64": base64.b64encode(self.raw).decode("ascii"),
            "exception": self.exception,
        }


@dataclass(frozen=True, slots=True)
class SnmpVarBind:
    oid: tuple[int, ...]
    value: SnmpValue

    @property
    def oid_text(self) -> str:
        return ".".join(str(arc) for arc in self.oid)

    def to_payload(self) -> dict[str, object]:
        return {
            "oid": self.oid_text,
            "mib_symbol": None,
            "mib_revision": None,
            "value": self.value.to_payload(),
        }


@dataclass(frozen=True, slots=True)
class SnmpMessage:
    version: SnmpVersion
    community: bytes
    pdu_type: SnmpPduType
    request_id: int
    error_status: int
    error_index: int
    varbinds: tuple[SnmpVarBind, ...]
    raw: bytes

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


@dataclass(frozen=True, slots=True)
class SnmpPdu:
    pdu_type: SnmpPduType
    request_id: int
    error_status: int
    error_index: int
    varbinds: tuple[SnmpVarBind, ...]


@dataclass(frozen=True, slots=True)
class SnmpV1Trap:
    community: bytes
    enterprise_oid: tuple[int, ...]
    agent_address: str
    generic_trap: int
    specific_trap: int
    timestamp_ticks: int
    varbinds: tuple[SnmpVarBind, ...]
    raw: bytes

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


class _Reader:
    def __init__(
        self,
        data: bytes,
        limits: SnmpCodecLimits,
        *,
        base_offset: int = 0,
        depth: int = 0,
    ) -> None:
        self.data = data
        self.limits = limits
        self.offset = 0
        self.base_offset = base_offset
        self.depth = depth
        if depth > limits.max_nesting:
            raise SnmpCodecError("SNMP_BER_NESTING_LIMIT", "BER nesting limit exceeded")

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def read_tlv(self, expected_tag: int | None = None) -> tuple[int, bytes, int]:
        start = self.offset
        if self.remaining < 2:
            raise self._error("SNMP_BER_TRUNCATED", "truncated BER element", start)
        tag = self.data[self.offset]
        self.offset += 1
        first_length = self.data[self.offset]
        self.offset += 1
        if first_length == 0x80:
            raise self._error(
                "SNMP_BER_INDEFINITE_LENGTH",
                "indefinite BER length is not allowed",
                start + 1,
            )
        if first_length < 0x80:
            length = first_length
        else:
            count = first_length & 0x7F
            if count == 0 or count > 4 or self.remaining < count:
                raise self._error("SNMP_BER_LENGTH_INVALID", "invalid BER length", start + 1)
            length_bytes = self.data[self.offset : self.offset + count]
            self.offset += count
            if length_bytes[0] == 0:
                raise self._error(
                    "SNMP_BER_LENGTH_NON_MINIMAL",
                    "BER length has a leading zero",
                    start + 2,
                )
            length = int.from_bytes(length_bytes, "big")
            if length < 0x80:
                raise self._error(
                    "SNMP_BER_LENGTH_NON_MINIMAL",
                    "long-form BER length is not minimal",
                    start + 1,
                )
        if length > self.limits.max_tlv_bytes:
            raise self._error("SNMP_BER_SIZE_LIMIT", "BER element exceeds size limit", start)
        if self.remaining < length:
            raise self._error("SNMP_BER_TRUNCATED", "truncated BER value", start)
        if expected_tag is not None and tag != expected_tag:
            raise self._error(
                "SNMP_BER_TAG_UNEXPECTED",
                f"expected BER tag 0x{expected_tag:02x}",
                start,
            )
        value_offset = self.base_offset + self.offset
        value = self.data[self.offset : self.offset + length]
        self.offset += length
        return tag, value, value_offset

    def child(self, value: bytes, value_offset: int) -> _Reader:
        return _Reader(
            value,
            self.limits,
            base_offset=value_offset,
            depth=self.depth + 1,
        )

    def require_end(self) -> None:
        if self.remaining:
            raise self._error(
                "SNMP_BER_TRAILING_DATA",
                "unexpected trailing BER data",
                self.offset,
            )

    def _error(self, code: str, message: str, relative_offset: int) -> SnmpCodecError:
        return SnmpCodecError(
            code,
            message,
            offset=self.base_offset + relative_offset,
        )


def parse_oid(value: str | tuple[int, ...] | list[int]) -> tuple[int, ...]:
    if isinstance(value, str):
        text = value[1:] if value.startswith(".") else value
        if not text:
            raise SnmpCodecError("SNMP_OID_INVALID", "OID must not be empty")
        try:
            arcs = tuple(int(part, 10) for part in text.split("."))
        except ValueError as cause:
            raise SnmpCodecError("SNMP_OID_INVALID", "OID arcs must be decimal") from cause
    elif isinstance(value, tuple | list):
        arcs = tuple(value)
    else:
        raise TypeError("OID must be text or an integer sequence")
    if len(arcs) < 2:
        raise SnmpCodecError("SNMP_OID_INVALID", "OID needs at least two arcs")
    if any(isinstance(arc, bool) or not isinstance(arc, int) or arc < 0 for arc in arcs):
        raise SnmpCodecError("SNMP_OID_INVALID", "OID arcs must be non-negative integers")
    if arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39):
        raise SnmpCodecError("SNMP_OID_INVALID", "OID first arcs are invalid")
    return arcs


def encode_message(
    *,
    version: SnmpVersion,
    community: bytes,
    pdu_type: SnmpPduType,
    request_id: int,
    error_status: int = 0,
    error_index: int = 0,
    varbinds: tuple[SnmpVarBind, ...] = (),
) -> bytes:
    if not isinstance(version, SnmpVersion):
        raise TypeError("version must be SnmpVersion")
    if not isinstance(pdu_type, SnmpPduType):
        raise TypeError("pdu_type must be SnmpPduType")
    if pdu_type is SnmpPduType.TRAP_V1:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_DEDICATED_ENCODER",
            "SNMP v1 Trap requires encode_v1_trap",
        )
    if not isinstance(community, bytes) or not community or len(community) > 255:
        raise SnmpCodecError(
            "SNMP_COMMUNITY_INVALID",
            "community must contain 1 through 255 bytes",
        )
    pdu = encode_pdu(
        pdu_type=pdu_type,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )
    return _tlv(
        0x30,
        _tlv(0x02, _encode_integer(int(version))) + _tlv(0x04, community) + pdu,
    )


def encode_pdu(
    *,
    pdu_type: SnmpPduType,
    request_id: int,
    error_status: int = 0,
    error_index: int = 0,
    varbinds: tuple[SnmpVarBind, ...] = (),
) -> bytes:
    if not isinstance(pdu_type, SnmpPduType):
        raise TypeError("pdu_type must be SnmpPduType")
    for label, value in (
        ("request ID", request_id),
        ("error status", error_status),
        ("error index", error_index),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{label} must be int")
    if not -(1 << 31) <= request_id < 1 << 31:
        raise SnmpCodecError("SNMP_REQUEST_ID_INVALID", "request ID must fit signed 32 bits")
    if not 0 <= error_status <= 0x7FFFFFFF or not 0 <= error_index <= 0x7FFFFFFF:
        raise SnmpCodecError("SNMP_PDU_FIELD_INVALID", "PDU integer field is invalid")
    return _tlv(
        int(pdu_type),
        _tlv(0x02, _encode_integer(request_id))
        + _tlv(0x02, _encode_integer(error_status))
        + _tlv(0x02, _encode_integer(error_index))
        + _encode_varbind_list(varbinds),
    )


def encode_v1_trap(
    *,
    community: bytes,
    enterprise_oid: str | tuple[int, ...],
    agent_address: str,
    generic_trap: int,
    specific_trap: int,
    timestamp_ticks: int,
    varbinds: tuple[SnmpVarBind, ...] = (),
) -> bytes:
    """Encode the distinct RFC 1157 Trap-PDU structure."""

    if not isinstance(community, bytes) or not community or len(community) > 255:
        raise SnmpCodecError(
            "SNMP_COMMUNITY_INVALID",
            "community must contain 1 through 255 bytes",
        )
    enterprise = parse_oid(enterprise_oid)
    try:
        address = ipaddress.ip_address(agent_address)
    except ValueError as cause:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_AGENT_ADDRESS_INVALID",
            "SNMP v1 Trap agent address must be an IPv4 literal",
        ) from cause
    if address.version != 4:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_AGENT_ADDRESS_INVALID",
            "SNMP v1 Trap agent address must be IPv4",
        )
    for label, value, maximum in (
        ("generic trap", generic_trap, 6),
        ("specific trap", specific_trap, 0x7FFFFFFF),
        ("timestamp", timestamp_ticks, 0xFFFFFFFF),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
            raise SnmpCodecError(
                "SNMP_V1_TRAP_FIELD_INVALID",
                f"{label} is outside its allowed range",
            )
    pdu = _tlv(
        int(SnmpPduType.TRAP_V1),
        _tlv(0x06, _encode_oid(enterprise))
        + _tlv(0x40, address.packed)
        + _tlv(0x02, _encode_integer(generic_trap))
        + _tlv(0x02, _encode_integer(specific_trap))
        + _tlv(0x43, _encode_unsigned(timestamp_ticks))
        + _encode_varbind_list(varbinds),
    )
    return _tlv(
        0x30,
        _tlv(0x02, _encode_integer(int(SnmpVersion.V1))) + _tlv(0x04, community) + pdu,
    )


def decode_pdu(
    raw: bytes,
    *,
    limits: SnmpCodecLimits | None = None,
) -> SnmpPdu:
    if not isinstance(raw, bytes) or not raw:
        raise TypeError("raw SNMP PDU must be non-empty bytes")
    active_limits = limits or SnmpCodecLimits()
    reader = _Reader(raw, active_limits)
    pdu_tag, pdu_bytes, pdu_offset = reader.read_tlv()
    reader.require_end()
    return _decode_pdu_content(pdu_tag, pdu_bytes, pdu_offset, active_limits)


def decode_message(
    raw: bytes,
    *,
    limits: SnmpCodecLimits | None = None,
) -> SnmpMessage:
    if not isinstance(raw, bytes):
        raise TypeError("raw SNMP message must be bytes")
    active_limits = limits or SnmpCodecLimits()
    if not raw or len(raw) > active_limits.max_message_bytes:
        raise SnmpCodecError(
            "SNMP_MESSAGE_SIZE_INVALID",
            "SNMP message is empty or exceeds the configured limit",
        )
    root = _Reader(raw, active_limits)
    _, envelope_bytes, envelope_offset = root.read_tlv(0x30)
    root.require_end()
    envelope = root.child(envelope_bytes, envelope_offset)

    _, version_bytes, version_offset = envelope.read_tlv(0x02)
    version_number = _decode_integer(version_bytes, version_offset)
    try:
        version = SnmpVersion(version_number)
    except ValueError as cause:
        raise SnmpCodecError(
            "SNMP_VERSION_UNSUPPORTED",
            "only SNMP v1 and v2c are supported by this codec",
            offset=version_offset,
        ) from cause

    _, community, _ = envelope.read_tlv(0x04)
    if not community:
        raise SnmpCodecError("SNMP_COMMUNITY_INVALID", "community must not be empty")
    pdu_tag, pdu_bytes, pdu_offset = envelope.read_tlv()
    envelope.require_end()
    try:
        pdu_type = SnmpPduType(pdu_tag)
    except ValueError as cause:
        raise SnmpCodecError(
            "SNMP_PDU_UNSUPPORTED",
            f"unsupported PDU tag 0x{pdu_tag:02x}",
            offset=pdu_offset - 1,
        ) from cause
    if version is SnmpVersion.V1 and pdu_type is SnmpPduType.GET_BULK_REQUEST:
        raise SnmpCodecError(
            "SNMP_V1_GETBULK_FORBIDDEN",
            "SNMP v1 cannot carry GETBULK",
            offset=pdu_offset - 1,
        )
    if pdu_type is SnmpPduType.TRAP_V1:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_DEDICATED_DECODER",
            "SNMP v1 Trap requires decode_v1_trap",
            offset=pdu_offset - 1,
        )

    decoded_pdu = _decode_pdu_content(
        pdu_tag,
        pdu_bytes,
        pdu_offset,
        active_limits,
    )
    return SnmpMessage(
        version=version,
        community=community,
        pdu_type=decoded_pdu.pdu_type,
        request_id=decoded_pdu.request_id,
        error_status=decoded_pdu.error_status,
        error_index=decoded_pdu.error_index,
        varbinds=decoded_pdu.varbinds,
        raw=raw,
    )


def decode_v1_trap(
    raw: bytes,
    *,
    limits: SnmpCodecLimits | None = None,
) -> SnmpV1Trap:
    """Decode an RFC 1157 Trap-PDU without forcing request-PDU fields."""

    if not isinstance(raw, bytes):
        raise TypeError("raw SNMP v1 Trap must be bytes")
    active_limits = limits or SnmpCodecLimits()
    if not raw or len(raw) > active_limits.max_message_bytes:
        raise SnmpCodecError(
            "SNMP_MESSAGE_SIZE_INVALID",
            "SNMP message is empty or exceeds the configured limit",
        )
    root = _Reader(raw, active_limits)
    _, envelope_bytes, envelope_offset = root.read_tlv(0x30)
    root.require_end()
    envelope = root.child(envelope_bytes, envelope_offset)
    _, version_bytes, version_offset = envelope.read_tlv(0x02)
    if _decode_integer(version_bytes, version_offset) != int(SnmpVersion.V1):
        raise SnmpCodecError(
            "SNMP_V1_TRAP_VERSION_INVALID",
            "Trap-PDU requires SNMP v1",
            offset=version_offset,
        )
    _, community, _ = envelope.read_tlv(0x04)
    if not community:
        raise SnmpCodecError("SNMP_COMMUNITY_INVALID", "community must not be empty")
    pdu_tag, pdu_bytes, pdu_offset = envelope.read_tlv(int(SnmpPduType.TRAP_V1))
    del pdu_tag
    envelope.require_end()
    pdu = _Reader(pdu_bytes, active_limits, base_offset=pdu_offset, depth=2)
    _, enterprise_bytes, enterprise_offset = pdu.read_tlv(0x06)
    enterprise_oid = _decode_oid(enterprise_bytes, enterprise_offset, active_limits)
    _, address_bytes, address_offset = pdu.read_tlv(0x40)
    if len(address_bytes) != 4:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_AGENT_ADDRESS_INVALID",
            "SNMP v1 Trap agent address must contain four octets",
            offset=address_offset,
        )
    generic_trap = _read_integer(pdu)
    specific_trap = _read_integer(pdu)
    _, timestamp_bytes, timestamp_offset = pdu.read_tlv(0x43)
    timestamp_ticks = _decode_unsigned(timestamp_bytes, timestamp_offset)
    _, varbind_list_bytes, varbind_list_offset = pdu.read_tlv(0x30)
    pdu.require_end()
    if not 0 <= generic_trap <= 6 or not 0 <= specific_trap <= 0x7FFFFFFF:
        raise SnmpCodecError(
            "SNMP_V1_TRAP_FIELD_INVALID",
            "SNMP v1 Trap generic or specific value is invalid",
            offset=pdu_offset,
        )
    return SnmpV1Trap(
        community=community,
        enterprise_oid=enterprise_oid,
        agent_address=str(ipaddress.ip_address(address_bytes)),
        generic_trap=generic_trap,
        specific_trap=specific_trap,
        timestamp_ticks=timestamp_ticks,
        varbinds=_decode_varbind_list(
            varbind_list_bytes,
            varbind_list_offset,
            active_limits,
        ),
        raw=raw,
    )


def peek_snmp_version(
    raw: bytes,
    *,
    limits: SnmpCodecLimits | None = None,
) -> int:
    """Read only the outer SNMP version integer under the normal BER limits."""

    if not isinstance(raw, bytes):
        raise TypeError("raw SNMP message must be bytes")
    active_limits = limits or SnmpCodecLimits()
    if not raw or len(raw) > active_limits.max_message_bytes:
        raise SnmpCodecError(
            "SNMP_MESSAGE_SIZE_INVALID",
            "SNMP message is empty or exceeds the configured limit",
        )
    root = _Reader(raw, active_limits)
    _, envelope_bytes, envelope_offset = root.read_tlv(0x30)
    root.require_end()
    envelope = root.child(envelope_bytes, envelope_offset)
    _, version_bytes, version_offset = envelope.read_tlv(0x02)
    return _decode_integer(version_bytes, version_offset)


def extract_community_pdu(
    raw: bytes,
    *,
    limits: SnmpCodecLimits | None = None,
) -> bytes:
    """Return the exact canonical PDU TLV without the legacy community field."""

    active_limits = limits or SnmpCodecLimits()
    root = _Reader(raw, active_limits)
    _, envelope_bytes, envelope_offset = root.read_tlv(0x30)
    root.require_end()
    envelope = root.child(envelope_bytes, envelope_offset)
    envelope.read_tlv(0x02)
    envelope.read_tlv(0x04)
    pdu_tag, pdu_bytes, _ = envelope.read_tlv()
    envelope.require_end()
    return _tlv(pdu_tag, pdu_bytes)


def _decode_pdu_content(
    pdu_tag: int,
    pdu_bytes: bytes,
    pdu_offset: int,
    limits: SnmpCodecLimits,
) -> SnmpPdu:
    try:
        pdu_type = SnmpPduType(pdu_tag)
    except ValueError as cause:
        raise SnmpCodecError(
            "SNMP_PDU_UNSUPPORTED",
            f"unsupported PDU tag 0x{pdu_tag:02x}",
            offset=pdu_offset - 1,
        ) from cause
    pdu = _Reader(
        pdu_bytes,
        limits,
        base_offset=pdu_offset,
        depth=2,
    )
    request_id = _read_integer(pdu)
    error_status = _read_integer(pdu)
    error_index = _read_integer(pdu)
    _, varbind_list_bytes, varbind_list_offset = pdu.read_tlv(0x30)
    pdu.require_end()
    return SnmpPdu(
        pdu_type=pdu_type,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=_decode_varbind_list(
            varbind_list_bytes,
            varbind_list_offset,
            limits,
        ),
    )


def _decode_varbind_list(
    varbind_list_bytes: bytes,
    varbind_list_offset: int,
    limits: SnmpCodecLimits,
) -> tuple[SnmpVarBind, ...]:
    varbind_list = _Reader(
        varbind_list_bytes,
        limits,
        base_offset=varbind_list_offset,
        depth=3,
    )
    varbinds: list[SnmpVarBind] = []
    while varbind_list.remaining:
        if len(varbinds) >= limits.max_varbinds:
            raise SnmpCodecError(
                "SNMP_VARBIND_LIMIT",
                "SNMP varbind count exceeds the configured limit",
                offset=varbind_list.base_offset + varbind_list.offset,
            )
        _, varbind_bytes, varbind_offset = varbind_list.read_tlv(0x30)
        varbind_reader = varbind_list.child(varbind_bytes, varbind_offset)
        _, oid_bytes, oid_offset = varbind_reader.read_tlv(0x06)
        oid = _decode_oid(oid_bytes, oid_offset, limits)
        value_tag, value_bytes, value_offset = varbind_reader.read_tlv()
        value = _decode_value(value_tag, value_bytes, value_offset, limits)
        varbind_reader.require_end()
        varbinds.append(SnmpVarBind(oid=oid, value=value))
    return tuple(varbinds)


def _encode_varbind_list(varbinds: tuple[SnmpVarBind, ...]) -> bytes:
    if not isinstance(varbinds, tuple) or any(
        not isinstance(varbind, SnmpVarBind) for varbind in varbinds
    ):
        raise TypeError("varbinds must be a tuple of SnmpVarBind values")
    encoded = b"".join(
        _tlv(
            0x30,
            _tlv(0x06, _encode_oid(varbind.oid))
            + _tlv(varbind.value.tag, _encode_value_content(varbind.value)),
        )
        for varbind in varbinds
    )
    return _tlv(0x30, encoded)


def null_value() -> SnmpValue:
    return SnmpValue("NULL", 0x05, None, b"", "NULL")


def integer_value(value: int) -> SnmpValue:
    raw = _encode_integer(value)
    return SnmpValue("INTEGER", 0x02, value, raw, str(value))


def octet_string_value(value: bytes) -> SnmpValue:
    if not isinstance(value, bytes):
        raise TypeError("octet string value must be bytes")
    display = value.decode("utf-8", errors="replace")
    return SnmpValue("OCTET_STRING", 0x04, value, value, display)


def oid_value(value: str | tuple[int, ...]) -> SnmpValue:
    oid = parse_oid(value)
    raw = _encode_oid(oid)
    text = ".".join(str(arc) for arc in oid)
    return SnmpValue("OBJECT_IDENTIFIER", 0x06, oid, raw, text)


def unsigned_value(type_name: str, value: int) -> SnmpValue:
    tag_by_type = {
        "COUNTER32": 0x41,
        "GAUGE32": 0x42,
        "TIME_TICKS": 0x43,
        "COUNTER64": 0x46,
    }
    try:
        tag = tag_by_type[type_name]
    except KeyError as cause:
        raise ValueError("unsupported unsigned SNMP type") from cause
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("unsigned SNMP value must be a non-negative integer")
    raw = _encode_unsigned(value)
    return SnmpValue(type_name, tag, value, raw, str(value))


def exception_value(type_name: str) -> SnmpValue:
    tag_by_type = {
        "NO_SUCH_OBJECT": 0x80,
        "NO_SUCH_INSTANCE": 0x81,
        "END_OF_MIB_VIEW": 0x82,
    }
    try:
        tag = tag_by_type[type_name]
    except KeyError as cause:
        raise ValueError("unsupported SNMP exception type") from cause
    return SnmpValue(type_name, tag, None, b"", type_name, exception=type_name)


def _read_integer(reader: _Reader) -> int:
    _, value, offset = reader.read_tlv(0x02)
    return _decode_integer(value, offset)


def _decode_value(
    tag: int,
    raw: bytes,
    offset: int,
    limits: SnmpCodecLimits,
) -> SnmpValue:
    type_name = _VALUE_TYPES.get(tag)
    if type_name is None:
        raise SnmpCodecError(
            "SNMP_VALUE_TYPE_UNSUPPORTED",
            f"unsupported SNMP value tag 0x{tag:02x}",
            offset=offset - 1,
        )
    if tag in _EXCEPTION_TAGS:
        if raw:
            raise SnmpCodecError(
                "SNMP_EXCEPTION_VALUE_INVALID",
                "SNMP exception value must be empty",
                offset=offset,
            )
        return SnmpValue(type_name, tag, None, raw, type_name, exception=type_name)
    if tag == 0x05:
        if raw:
            raise SnmpCodecError("SNMP_NULL_INVALID", "NULL value must be empty", offset=offset)
        value: int | bytes | str | tuple[int, ...] | None = None
        display = "NULL"
    elif tag == 0x02:
        value = _decode_integer(raw, offset)
        display = str(value)
    elif tag in _UNSIGNED_TAGS:
        value = _decode_unsigned(raw, offset)
        display = str(value)
    elif tag == 0x06:
        value = _decode_oid(raw, offset, limits)
        display = ".".join(str(arc) for arc in value)
    elif tag == 0x40:
        if len(raw) != 4:
            raise SnmpCodecError(
                "SNMP_IP_ADDRESS_INVALID",
                "IPv4 SNMP address must contain four octets",
                offset=offset,
            )
        value = ".".join(str(part) for part in raw)
        display = value
    else:
        value = raw
        display = raw.decode("utf-8", errors="replace") if tag == 0x04 else raw.hex()
    return SnmpValue(type_name, tag, value, raw, display)


def _encode_value_content(value: SnmpValue) -> bytes:
    if not isinstance(value, SnmpValue):
        raise TypeError("varbind value must be SnmpValue")
    if value.tag in _EXCEPTION_TAGS or value.tag == 0x05:
        return b""
    if value.tag == 0x02:
        return _encode_integer(int(value.value))
    if value.tag in _UNSIGNED_TAGS:
        return _encode_unsigned(int(value.value))
    if value.tag == 0x06:
        return _encode_oid(parse_oid(value.value))  # type: ignore[arg-type]
    if value.tag == 0x40:
        if not isinstance(value.raw, bytes) or len(value.raw) != 4:
            raise SnmpCodecError(
                "SNMP_IP_ADDRESS_INVALID",
                "IPv4 SNMP address must contain four octets",
            )
        return value.raw
    if not isinstance(value.raw, bytes):
        raise TypeError("SNMP raw value must be bytes")
    return value.raw


def _encode_length(length: int) -> bytes:
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("BER length must be a non-negative integer")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(encoded),)) + encoded


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes((tag,)) + _encode_length(len(value)) + value


def _encode_integer(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    length = max(1, (value.bit_length() + 8) // 8)
    encoded = value.to_bytes(length, "big", signed=True)
    while len(encoded) > 1:
        if encoded[0] == 0x00 and encoded[1] & 0x80 == 0:
            encoded = encoded[1:]
        elif encoded[0] == 0xFF and encoded[1] & 0x80:
            encoded = encoded[1:]
        else:
            break
    return encoded


def _decode_integer(raw: bytes, offset: int) -> int:
    if not raw:
        raise SnmpCodecError("SNMP_INTEGER_INVALID", "INTEGER must not be empty", offset=offset)
    if len(raw) > 1 and (
        (raw[0] == 0x00 and raw[1] & 0x80 == 0) or (raw[0] == 0xFF and raw[1] & 0x80)
    ):
        raise SnmpCodecError(
            "SNMP_INTEGER_NON_MINIMAL",
            "INTEGER encoding is not minimal",
            offset=offset,
        )
    if len(raw) > 8:
        raise SnmpCodecError(
            "SNMP_INTEGER_SIZE_LIMIT",
            "INTEGER exceeds the supported width",
            offset=offset,
        )
    return int.from_bytes(raw, "big", signed=True)


def _encode_unsigned(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def _decode_unsigned(raw: bytes, offset: int) -> int:
    if not raw or raw[0] & 0x80:
        raise SnmpCodecError(
            "SNMP_UNSIGNED_INVALID",
            "unsigned SNMP value must use a non-negative BER integer",
            offset=offset,
        )
    if len(raw) > 1 and raw[0] == 0 and raw[1] & 0x80 == 0:
        raise SnmpCodecError(
            "SNMP_INTEGER_NON_MINIMAL",
            "unsigned SNMP value is not minimally encoded",
            offset=offset,
        )
    if len(raw) > 9:
        raise SnmpCodecError(
            "SNMP_INTEGER_SIZE_LIMIT",
            "unsigned SNMP value exceeds the supported width",
            offset=offset,
        )
    return int.from_bytes(raw, "big", signed=False)


def _encode_oid(oid: tuple[int, ...]) -> bytes:
    arcs = parse_oid(oid)
    encoded = bytearray(_encode_base128(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        encoded.extend(_encode_base128(arc))
    return bytes(encoded)


def _decode_oid(raw: bytes, offset: int, limits: SnmpCodecLimits) -> tuple[int, ...]:
    if not raw:
        raise SnmpCodecError("SNMP_OID_INVALID", "OID content must not be empty", offset=offset)
    subidentifiers: list[int] = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        value = 0
        while True:
            if cursor >= len(raw):
                raise SnmpCodecError(
                    "SNMP_OID_TRUNCATED",
                    "OID base-128 arc is truncated",
                    offset=offset + start,
                )
            octet = raw[cursor]
            cursor += 1
            if cursor - start > 1 and raw[start] == 0x80:
                raise SnmpCodecError(
                    "SNMP_OID_ARC_NON_MINIMAL",
                    "OID arc encoding is not minimal",
                    offset=offset + start,
                )
            value = (value << 7) | (octet & 0x7F)
            if value > (1 << 63) - 1:
                raise SnmpCodecError(
                    "SNMP_OID_ARC_SIZE_LIMIT",
                    "OID arc exceeds the supported width",
                    offset=offset + start,
                )
            if octet & 0x80 == 0:
                break
        subidentifiers.append(value)
        if len(subidentifiers) + 1 > limits.max_oid_arcs:
            raise SnmpCodecError(
                "SNMP_OID_ARC_LIMIT",
                "OID has too many arcs",
                offset=offset,
            )
    first_value = subidentifiers[0]
    first = min(first_value // 40, 2)
    second = first_value - first * 40
    return (first, second, *subidentifiers[1:])


def _encode_base128(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    octets = bytearray()
    while value:
        octets.append(value & 0x7F)
        value >>= 7
    octets.reverse()
    for index in range(len(octets) - 1):
        octets[index] |= 0x80
    return bytes(octets)
