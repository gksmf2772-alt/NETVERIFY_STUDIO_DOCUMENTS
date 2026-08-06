"""Bounded Nokia 7750 SR OS cflowd NetFlow v8 aggregation decoder.

SR OS exposes the five original fixed NetFlow v8 aggregation schemes.  Raw
export is deliberately not accepted here because SR OS exports it as v5.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from dataclasses import dataclass
from enum import IntEnum

_HEADER = struct.Struct("!HHIIIIBBBBI")
_RECORDS = {
    1: struct.Struct("!IIIIIHHHH"),
    2: struct.Struct("!IIIIIBBHHH"),
    3: struct.Struct("!IIIIIIBBHHH"),
    4: struct.Struct("!IIIIIIBBHHH"),
    5: struct.Struct("!IIIIIIIBBHHHHH"),
}
_MAX_RECORDS = 2_048
_MAX_DATAGRAM_BYTES = 65_507
_UINT32_MASK = (1 << 32) - 1
_NOKIA_7750_SR_FAMILY = re.compile(r"(?<![A-Z0-9])7750\s+SR(?=$|[\s_-]|\d)")
_NOKIA_7750_SR1 = re.compile(r"(?<![A-Z0-9])7750\s+SR[\s_-]*1(?![A-Z0-9])")


class NokiaCflowdV8Error(ValueError):
    """Stable validation failure for Nokia cflowd v8 input/profile data."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class NokiaCflowdV8AggregationScheme(IntEnum):
    AS_MATRIX = 1
    PROTOCOL_PORT = 2
    SOURCE_PREFIX = 3
    DESTINATION_PREFIX = 4
    SOURCE_DESTINATION_PREFIX = 5


@dataclass(frozen=True, slots=True)
class Nokia7750CflowdProfile:
    chassis_model: str
    sr_os_version: str

    def __post_init__(self) -> None:
        model = " ".join(self.chassis_model.upper().split())
        if not model or not self.sr_os_version.strip():
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_PROFILE_INCOMPLETE",
                "chassis model and SR OS version are required",
            )
        if _NOKIA_7750_SR1.search(model):
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_CHASSIS_UNSUPPORTED",
                "cflowd is not supported on the 7750 SR-1 chassis",
            )
        if _NOKIA_7750_SR_FAMILY.search(model) is None:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_PLATFORM_UNVERIFIED",
                "this decoder profile is restricted to the Nokia 7750 SR family",
            )


@dataclass(frozen=True, slots=True)
class NokiaCflowdV8Header:
    version: int
    count: int
    sys_uptime_ms: int
    unix_seconds: int
    unix_nanoseconds: int
    flow_sequence: int
    engine_type: int
    engine_id: int
    aggregation_scheme: NokiaCflowdV8AggregationScheme
    aggregation_version: int

    @property
    def export_time_ns(self) -> int:
        return (self.unix_seconds * 1_000_000_000) + self.unix_nanoseconds


@dataclass(frozen=True, slots=True)
class NokiaCflowdV8Record:
    flow_count: int
    packet_count: int
    octet_count: int
    first_uptime_ms: int
    last_uptime_ms: int
    start_time_ns: int
    end_time_ns: int
    source_as: int | None = None
    destination_as: int | None = None
    input_interface: int | None = None
    output_interface: int | None = None
    protocol: int | None = None
    source_port: int | None = None
    destination_port: int | None = None
    source_prefix: str | None = None
    destination_prefix: str | None = None
    source_prefix_length: int | None = None
    destination_prefix_length: int | None = None
    raw: bytes = b""
    raw_sha256: str = ""


@dataclass(frozen=True, slots=True)
class NokiaCflowdV8Packet:
    profile: Nokia7750CflowdProfile
    header: NokiaCflowdV8Header
    records: tuple[NokiaCflowdV8Record, ...]
    raw: bytes
    raw_sha256: str


class NokiaCflowdV8Parser:
    """Decode only the five v8 schemes exposed by a 7750 SR cflowd collector."""

    def __init__(self, profile: Nokia7750CflowdProfile) -> None:
        self._profile = profile

    def parse(self, data: bytes | bytearray | memoryview) -> NokiaCflowdV8Packet:
        raw = bytes(data)
        if len(raw) < _HEADER.size:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_HEADER_TRUNCATED",
                "datagram is shorter than the 28-byte v8 header",
            )
        if len(raw) > _MAX_DATAGRAM_BYTES:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_DATAGRAM_TOO_LARGE",
                "UDP datagram exceeds 65,507 bytes",
            )
        (
            version,
            count,
            sys_uptime_ms,
            unix_seconds,
            unix_nanoseconds,
            flow_sequence,
            engine_type,
            engine_id,
            aggregation_id,
            aggregation_version,
            reserved,
        ) = _HEADER.unpack_from(raw)
        if version != 8:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_VERSION_UNSUPPORTED",
                f"expected NetFlow version 8, got {version}",
            )
        try:
            scheme = NokiaCflowdV8AggregationScheme(aggregation_id)
        except ValueError as exc:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_SCHEME_UNSUPPORTED",
                f"aggregation id {aggregation_id} is not a Nokia 7750 cflowd v8 scheme",
            ) from exc
        if aggregation_version != 2:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_AGGREGATION_VERSION_UNSUPPORTED",
                f"expected aggregation subformat 2, got {aggregation_version}",
            )
        if reserved != 0:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_HEADER_RESERVED_NONZERO",
                "header reserved bytes must be zero",
            )
        if not 1 <= count <= _MAX_RECORDS:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_COUNT_INVALID",
                f"record count must be from 1 through {_MAX_RECORDS}",
            )
        if unix_nanoseconds >= 1_000_000_000:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_NANOSECONDS_INVALID",
                "unix_nanoseconds must be less than 1,000,000,000",
            )
        record_struct = _RECORDS[int(scheme)]
        expected_size = _HEADER.size + (count * record_struct.size)
        if len(raw) != expected_size:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_SIZE_MISMATCH",
                f"count {count} and scheme {scheme.name} require {expected_size} bytes, "
                f"got {len(raw)}",
            )
        header = NokiaCflowdV8Header(
            version,
            count,
            sys_uptime_ms,
            unix_seconds,
            unix_nanoseconds,
            flow_sequence,
            engine_type,
            engine_id,
            scheme,
            aggregation_version,
        )
        records = tuple(
            self._decode_record(
                scheme,
                header,
                raw[
                    _HEADER.size + index * record_struct.size : _HEADER.size
                    + (index + 1) * record_struct.size
                ],
                index,
            )
            for index in range(count)
        )
        return NokiaCflowdV8Packet(
            self._profile,
            header,
            records,
            raw,
            hashlib.sha256(raw).hexdigest(),
        )

    def _decode_record(
        self,
        scheme: NokiaCflowdV8AggregationScheme,
        header: NokiaCflowdV8Header,
        raw: bytes,
        index: int,
    ) -> NokiaCflowdV8Record:
        values = _RECORDS[int(scheme)].unpack(raw)
        common: dict[str, object] = {
            "flow_count": values[0],
            "packet_count": values[1],
            "octet_count": values[2],
            "first_uptime_ms": values[3],
            "last_uptime_ms": values[4],
            "start_time_ns": self._absolute_time_ns(header, values[3]),
            "end_time_ns": self._absolute_time_ns(header, values[4]),
            "raw": raw,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
        }
        if values[0] < 1:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_FLOW_COUNT_INVALID",
                f"record {index} has a zero aggregated flow count",
            )
        if int(common["start_time_ns"]) > int(common["end_time_ns"]):
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_TIME_ORDER_INVALID",
                f"record {index} starts after it ends",
            )
        if scheme is NokiaCflowdV8AggregationScheme.AS_MATRIX:
            common.update(
                source_as=values[5],
                destination_as=values[6],
                input_interface=values[7],
                output_interface=values[8],
            )
        elif scheme is NokiaCflowdV8AggregationScheme.PROTOCOL_PORT:
            if values[6] != 0 or values[7] != 0:
                self._reserved_error(index)
            common.update(protocol=values[5], source_port=values[8], destination_port=values[9])
        elif scheme is NokiaCflowdV8AggregationScheme.SOURCE_PREFIX:
            if values[7] != 0 or values[10] != 0:
                self._reserved_error(index)
            self._check_prefix(values[6], index)
            common.update(
                source_prefix=str(ipaddress.IPv4Address(values[5])),
                source_prefix_length=values[6],
                source_as=values[8],
                input_interface=values[9],
            )
        elif scheme is NokiaCflowdV8AggregationScheme.DESTINATION_PREFIX:
            if values[7] != 0 or values[10] != 0:
                self._reserved_error(index)
            self._check_prefix(values[6], index)
            common.update(
                destination_prefix=str(ipaddress.IPv4Address(values[5])),
                destination_prefix_length=values[6],
                destination_as=values[8],
                output_interface=values[9],
            )
        else:
            if values[9] != 0:
                self._reserved_error(index)
            destination_mask, source_mask = values[7], values[8]
            self._check_prefix(source_mask, index)
            self._check_prefix(destination_mask, index)
            common.update(
                source_prefix=str(ipaddress.IPv4Address(values[5])),
                destination_prefix=str(ipaddress.IPv4Address(values[6])),
                source_prefix_length=source_mask,
                destination_prefix_length=destination_mask,
                source_as=values[10],
                destination_as=values[11],
                input_interface=values[12],
                output_interface=values[13],
            )
        return NokiaCflowdV8Record(**common)  # type: ignore[arg-type]

    @staticmethod
    def _check_prefix(prefix_length: int, index: int) -> None:
        if prefix_length > 32:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_PREFIX_LENGTH_INVALID",
                f"record {index} contains a prefix length greater than 32",
            )

    @staticmethod
    def _reserved_error(index: int) -> None:
        raise NokiaCflowdV8Error(
            "NOKIA_CFLOWD_V8_RECORD_RESERVED_NONZERO",
            f"record {index} contains non-zero pad or reserved bytes",
        )

    @staticmethod
    def _absolute_time_ns(header: NokiaCflowdV8Header, uptime_ms: int) -> int:
        age_ms = (header.sys_uptime_ms - uptime_ms) & _UINT32_MASK
        absolute = header.export_time_ns - (age_ms * 1_000_000)
        if absolute < 0:
            raise NokiaCflowdV8Error(
                "NOKIA_CFLOWD_V8_ABSOLUTE_TIME_INVALID",
                "uptime-derived timestamp precedes the Unix epoch",
            )
        return absolute
