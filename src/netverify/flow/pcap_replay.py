"""Bounded PCAPNG offline ingest with an independent Flow reference decoder."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

_SHB_TYPE_BYTES = b"\x0a\x0d\x0d\x0a"
_SHB_TYPE = 0x0A0D0D0A
_IDB_TYPE = 1
_EPB_TYPE = 6
_LINKTYPE_ETHERNET = 1
_LINKTYPE_RAW = 101
_SUPPORTED_LINK_TYPES = {_LINKTYPE_ETHERNET, _LINKTYPE_RAW}
_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")


class PcapNgError(ValueError):
    """A stable structural, link-layer or reference-decode failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class PcapPacketDisposition(str, Enum):
    FLOW_DECODED = "FLOW_DECODED"
    NON_IPV4 = "NON_IPV4"
    NON_UDP = "NON_UDP"
    FRAGMENTED_IPV4 = "FRAGMENTED_IPV4"
    UNSUPPORTED_FLOW_VERSION = "UNSUPPORTED_FLOW_VERSION"
    MALFORMED_NETWORK_PACKET = "MALFORMED_NETWORK_PACKET"
    MALFORMED_FLOW_PAYLOAD = "MALFORMED_FLOW_PAYLOAD"


@dataclass(frozen=True, slots=True)
class PcapNgLimits:
    max_file_bytes: int = 64 * 1024 * 1024
    max_block_bytes: int = 16 * 1024 * 1024
    max_blocks: int = 100_000
    max_sections: int = 64
    max_interfaces_per_section: int = 256
    max_packets: int = 100_000
    max_packet_bytes: int = 1_048_576
    max_total_captured_bytes: int = 64 * 1024 * 1024
    max_options_bytes_per_block: int = 65_536
    max_normalized_records: int = 1_000_000
    max_reference_templates: int = 4_096
    max_template_fields: int = 4_096

    def __post_init__(self) -> None:
        values = (
            self.max_file_bytes,
            self.max_block_bytes,
            self.max_blocks,
            self.max_sections,
            self.max_interfaces_per_section,
            self.max_packets,
            self.max_packet_bytes,
            self.max_total_captured_bytes,
            self.max_options_bytes_per_block,
            self.max_normalized_records,
            self.max_reference_templates,
            self.max_template_fields,
        )
        if any(value < 1 for value in values):
            raise ValueError("all PCAPNG limits must be positive")


@dataclass(frozen=True, slots=True)
class PcapNgOption:
    code: int
    value: bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class PcapNgInterface:
    section_index: int
    interface_id: int
    link_type: int
    snap_length: int
    name: str | None
    timestamp_resolution_denominator: int
    timestamp_offset_seconds: int
    options: tuple[PcapNgOption, ...]
    raw_block_sha256: str


@dataclass(frozen=True, slots=True)
class PcapNgPacket:
    section_index: int
    packet_index: int
    interface_id: int
    link_type: int
    timestamp_raw: int
    timestamp_resolution_denominator: int
    timestamp_offset_seconds: int
    timestamp_ns: int
    timestamp_subnanosecond_remainder: int
    captured_length: int
    original_length: int
    raw_packet: bytes
    raw_packet_sha256: str
    options: tuple[PcapNgOption, ...]
    raw_block_sha256: str


@dataclass(frozen=True, slots=True)
class PcapReferenceField:
    element_id: int
    enterprise_number: int | None
    name: str | None
    raw: bytes
    value: int | str | bytes


@dataclass(frozen=True, slots=True)
class PcapNormalizedFlowRecord:
    wire_protocol: str
    packet_index: int
    record_index: int
    capture_timestamp_ns: int
    exporter_source_address: str
    exporter_source_port: int
    collector_destination_address: str
    collector_destination_port: int
    domain_id: int
    template_id: int | None
    template_kind: str | None
    sequence: int
    source_address: str | None
    destination_address: str | None
    source_port: int | None
    destination_port: int | None
    protocol_number: int | None
    packet_count: int | None
    octet_count: int | None
    sampling_interval: int | None
    start_time_ns: int | None
    end_time_ns: int | None
    fields: tuple[PcapReferenceField, ...]
    raw_record_sha256: str


@dataclass(frozen=True, slots=True)
class PcapPacketResult:
    packet_index: int
    disposition: PcapPacketDisposition
    flow_version: int | None
    normalized_record_count: int
    error_code: str | None


@dataclass(frozen=True, slots=True)
class PcapOfflineReplayResult:
    pcapng_sha256: str
    interfaces: tuple[PcapNgInterface, ...]
    packets: tuple[PcapNgPacket, ...]
    packet_results: tuple[PcapPacketResult, ...]
    normalized_records: tuple[PcapNormalizedFlowRecord, ...]
    result_key: str
    transmitted_packet_count: int


@dataclass(frozen=True, slots=True)
class PcapNormalizedComparison:
    matches: bool
    expected_count: int
    actual_count: int
    mismatch_indices: tuple[int, ...]
    expected_sha256: str
    actual_sha256: str


@dataclass(frozen=True, slots=True)
class _Section:
    index: int
    endian: str
    interfaces: tuple[PcapNgInterface, ...]


@dataclass(frozen=True, slots=True)
class _UdpFlowPayload:
    source_address: str
    destination_address: str
    source_port: int
    destination_port: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class _ReferenceTemplate:
    kind: str
    fields: tuple[tuple[int, int, int | None], ...]


_FIELD_NAMES = {
    1: "octetDeltaCount",
    2: "packetDeltaCount",
    4: "protocolIdentifier",
    7: "sourceTransportPort",
    8: "sourceIPv4Address",
    11: "destinationTransportPort",
    12: "destinationIPv4Address",
    21: "flowEndSysUpTime",
    22: "flowStartSysUpTime",
    34: "samplingInterval",
    150: "flowStartSeconds",
    151: "flowEndSeconds",
    152: "flowStartMilliseconds",
    153: "flowEndMilliseconds",
}


class PcapNgOfflineReplay:
    """Offline-only PCAPNG ingest; this class contains no network send path."""

    def __init__(self, *, limits: PcapNgLimits | None = None) -> None:
        self._limits = limits or PcapNgLimits()

    def ingest_file(self, path: str | Path) -> PcapOfflineReplayResult:
        candidate = Path(path)
        size = candidate.stat().st_size
        if size > self._limits.max_file_bytes:
            raise PcapNgError("PCAPNG_FILE_TOO_LARGE", "file exceeds configured bound")
        return self.ingest_bytes(candidate.read_bytes())

    def ingest_bytes(self, data: bytes | bytearray | memoryview) -> PcapOfflineReplayResult:
        raw = bytes(data)
        if len(raw) > self._limits.max_file_bytes:
            raise PcapNgError("PCAPNG_FILE_TOO_LARGE", "input exceeds configured bound")
        if len(raw) < 28 or raw[:4] != _SHB_TYPE_BYTES:
            raise PcapNgError(
                "PCAPNG_SECTION_HEADER_MISSING", "file must begin with a Section Header Block"
            )
        interfaces, packets = self._parse_blocks(raw)
        decoder = _IndependentFlowReferenceDecoder(
            self._limits.max_reference_templates,
            self._limits.max_template_fields,
        )
        packet_results: list[PcapPacketResult] = []
        normalized: list[PcapNormalizedFlowRecord] = []
        for packet in packets:
            disposition, udp = _extract_udp(packet)
            if udp is None:
                packet_results.append(
                    PcapPacketResult(packet.packet_index, disposition, None, 0, None)
                )
                continue
            if len(udp.payload) < 2:
                packet_results.append(
                    PcapPacketResult(
                        packet.packet_index,
                        PcapPacketDisposition.MALFORMED_FLOW_PAYLOAD,
                        None,
                        0,
                        "FLOW_VERSION_TRUNCATED",
                    )
                )
                continue
            version = int.from_bytes(udp.payload[:2], "big")
            if version not in {5, 9, 10}:
                packet_results.append(
                    PcapPacketResult(
                        packet.packet_index,
                        PcapPacketDisposition.UNSUPPORTED_FLOW_VERSION,
                        version,
                        0,
                        None,
                    )
                )
                continue
            try:
                records = decoder.decode(
                    packet,
                    udp,
                    version,
                    record_budget=self._limits.max_normalized_records - len(normalized),
                )
            except PcapNgError as cause:
                packet_results.append(
                    PcapPacketResult(
                        packet.packet_index,
                        PcapPacketDisposition.MALFORMED_FLOW_PAYLOAD,
                        version,
                        0,
                        cause.code,
                    )
                )
                continue
            if len(normalized) + len(records) > self._limits.max_normalized_records:
                raise PcapNgError(
                    "PCAPNG_NORMALIZED_RECORD_LIMIT", "normalized record limit exceeded"
                )
            normalized.extend(records)
            packet_results.append(
                PcapPacketResult(
                    packet.packet_index,
                    PcapPacketDisposition.FLOW_DECODED,
                    version,
                    len(records),
                    None,
                )
            )
        pcap_hash = hashlib.sha256(raw).hexdigest()
        result_key = _result_key(pcap_hash, interfaces, packets, packet_results, normalized)
        return PcapOfflineReplayResult(
            pcap_hash,
            interfaces,
            packets,
            tuple(packet_results),
            tuple(normalized),
            result_key,
            0,
        )

    def compare_normalized(
        self,
        actual: tuple[PcapNormalizedFlowRecord, ...],
        reference: PcapOfflineReplayResult,
    ) -> PcapNormalizedComparison:
        expected = reference.normalized_records
        length = max(len(expected), len(actual))
        mismatches = tuple(
            index
            for index in range(length)
            if index >= len(expected) or index >= len(actual) or expected[index] != actual[index]
        )
        return PcapNormalizedComparison(
            not mismatches,
            len(expected),
            len(actual),
            mismatches,
            _records_hash(expected),
            _records_hash(actual),
        )

    def _parse_blocks(
        self,
        raw: bytes,
    ) -> tuple[tuple[PcapNgInterface, ...], tuple[PcapNgPacket, ...]]:
        offset = 0
        block_count = 0
        section_index = -1
        endian: str | None = None
        section_interfaces: list[PcapNgInterface] = []
        all_interfaces: list[PcapNgInterface] = []
        packets: list[PcapNgPacket] = []
        total_captured = 0
        while offset < len(raw):
            block_count += 1
            if block_count > self._limits.max_blocks:
                raise PcapNgError("PCAPNG_BLOCK_LIMIT", "block count exceeds configured bound")
            if len(raw) - offset < 12:
                raise PcapNgError("PCAPNG_BLOCK_TRUNCATED", "incomplete block header/footer")
            is_shb = raw[offset : offset + 4] == _SHB_TYPE_BYTES
            if is_shb:
                if len(raw) - offset < 28:
                    raise PcapNgError("PCAPNG_SHB_TRUNCATED", "Section Header Block is incomplete")
                magic = raw[offset + 8 : offset + 12]
                if magic == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif magic == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    raise PcapNgError("PCAPNG_BYTE_ORDER_MAGIC_INVALID", "invalid byte-order magic")
            elif endian is None:
                raise PcapNgError("PCAPNG_SECTION_HEADER_MISSING", "block appears before section")
            assert endian is not None
            block_type, block_length = struct.unpack_from(f"{endian}II", raw, offset)
            if block_length < 12 or block_length % 4:
                raise PcapNgError(
                    "PCAPNG_BLOCK_LENGTH_INVALID", "block length must be aligned and at least 12"
                )
            if block_length > self._limits.max_block_bytes:
                raise PcapNgError("PCAPNG_BLOCK_TOO_LARGE", "block exceeds configured bound")
            end = offset + block_length
            if end > len(raw):
                raise PcapNgError("PCAPNG_BLOCK_TRUNCATED", "block length exceeds file")
            trailing_length = struct.unpack_from(f"{endian}I", raw, end - 4)[0]
            if trailing_length != block_length:
                raise PcapNgError(
                    "PCAPNG_BLOCK_LENGTH_MISMATCH", "leading and trailing lengths differ"
                )
            block_raw = raw[offset:end]
            body = raw[offset + 8 : end - 4]
            if block_type == _SHB_TYPE:
                section_index += 1
                if section_index >= self._limits.max_sections:
                    raise PcapNgError(
                        "PCAPNG_SECTION_LIMIT", "section count exceeds configured bound"
                    )
                section_interfaces = []
                self._validate_shb(body, endian)
            elif block_type == _IDB_TYPE:
                if section_index < 0:
                    raise PcapNgError("PCAPNG_SECTION_HEADER_MISSING", "IDB appears before section")
                interface = self._parse_idb(
                    body,
                    endian,
                    section_index,
                    len(section_interfaces),
                    block_raw,
                )
                if len(section_interfaces) >= self._limits.max_interfaces_per_section:
                    raise PcapNgError(
                        "PCAPNG_INTERFACE_LIMIT", "interface count exceeds configured bound"
                    )
                section_interfaces.append(interface)
                all_interfaces.append(interface)
            elif block_type == _EPB_TYPE:
                if len(packets) >= self._limits.max_packets:
                    raise PcapNgError(
                        "PCAPNG_PACKET_LIMIT", "packet count exceeds configured bound"
                    )
                packet = self._parse_epb(
                    body,
                    endian,
                    section_index,
                    section_interfaces,
                    len(packets),
                    block_raw,
                )
                total_captured += packet.captured_length
                if total_captured > self._limits.max_total_captured_bytes:
                    raise PcapNgError(
                        "PCAPNG_CAPTURED_BYTE_LIMIT", "captured bytes exceed configured bound"
                    )
                packets.append(packet)
            offset = end
        return tuple(all_interfaces), tuple(packets)

    @staticmethod
    def _validate_shb(body: bytes, endian: str) -> None:
        if len(body) < 16:
            raise PcapNgError("PCAPNG_SHB_TRUNCATED", "Section Header body is incomplete")
        magic, major, minor, _section_length = struct.unpack_from(f"{endian}IHHq", body)
        if magic != 0x1A2B3C4D:
            raise PcapNgError("PCAPNG_BYTE_ORDER_MAGIC_INVALID", "invalid Section Header magic")
        if (major, minor) != (1, 0):
            raise PcapNgError(
                "PCAPNG_VERSION_UNSUPPORTED", f"unsupported PCAPNG version {major}.{minor}"
            )
        _parse_options(body[16:], endian, 65_536)

    def _parse_idb(
        self,
        body: bytes,
        endian: str,
        section_index: int,
        interface_id: int,
        block_raw: bytes,
    ) -> PcapNgInterface:
        if len(body) < 8:
            raise PcapNgError("PCAPNG_IDB_TRUNCATED", "Interface Description body is incomplete")
        link_type, reserved, snap_length = struct.unpack_from(f"{endian}HHI", body)
        if reserved != 0:
            raise PcapNgError("PCAPNG_IDB_RESERVED_NONZERO", "IDB reserved field is nonzero")
        if link_type not in _SUPPORTED_LINK_TYPES:
            raise PcapNgError("PCAPNG_LINK_TYPE_UNSUPPORTED", f"unsupported link type {link_type}")
        options = _parse_options(body[8:], endian, self._limits.max_options_bytes_per_block)
        name: str | None = None
        resolution_denominator = 1_000_000
        offset_seconds = 0
        for option in options:
            if option.code == 2:
                try:
                    name = option.value.decode("utf-8")
                except UnicodeDecodeError as cause:
                    raise PcapNgError(
                        "PCAPNG_INTERFACE_NAME_INVALID", "if_name is not UTF-8"
                    ) from cause
            elif option.code == 9:
                if len(option.value) != 1:
                    raise PcapNgError("PCAPNG_TSRESOL_INVALID", "if_tsresol must be one byte")
                value = option.value[0]
                resolution_denominator = 2 ** (value & 0x7F) if value & 0x80 else 10**value
            elif option.code == 14:
                if len(option.value) != 8:
                    raise PcapNgError("PCAPNG_TSOFFSET_INVALID", "if_tsoffset must be eight bytes")
                offset_seconds = int.from_bytes(
                    option.value, "little" if endian == "<" else "big", signed=True
                )
        return PcapNgInterface(
            section_index,
            interface_id,
            link_type,
            snap_length,
            name,
            resolution_denominator,
            offset_seconds,
            options,
            hashlib.sha256(block_raw).hexdigest(),
        )

    def _parse_epb(
        self,
        body: bytes,
        endian: str,
        section_index: int,
        interfaces: list[PcapNgInterface],
        packet_index: int,
        block_raw: bytes,
    ) -> PcapNgPacket:
        if len(body) < 20:
            raise PcapNgError("PCAPNG_EPB_TRUNCATED", "Enhanced Packet body is incomplete")
        interface_id, ts_high, ts_low, captured, original = struct.unpack_from(
            f"{endian}IIIII", body
        )
        if interface_id >= len(interfaces):
            raise PcapNgError(
                "PCAPNG_INTERFACE_REFERENCE_INVALID", "EPB references unknown interface"
            )
        interface = interfaces[interface_id]
        if captured > self._limits.max_packet_bytes:
            raise PcapNgError("PCAPNG_PACKET_TOO_LARGE", "captured packet exceeds configured bound")
        if interface.snap_length and captured > interface.snap_length:
            raise PcapNgError(
                "PCAPNG_SNAPLEN_EXCEEDED", "captured length exceeds interface snaplen"
            )
        if original < captured:
            raise PcapNgError(
                "PCAPNG_ORIGINAL_LENGTH_INVALID", "original length is smaller than captured"
            )
        padded = (captured + 3) & ~3
        if len(body) < 20 + padded:
            raise PcapNgError("PCAPNG_PACKET_DATA_TRUNCATED", "captured packet data is incomplete")
        packet_raw = body[20 : 20 + captured]
        options = _parse_options(
            body[20 + padded :],
            endian,
            self._limits.max_options_bytes_per_block,
        )
        timestamp_raw = (ts_high << 32) | ts_low
        scaled = timestamp_raw * 1_000_000_000
        timestamp_ns, remainder = divmod(scaled, interface.timestamp_resolution_denominator)
        timestamp_ns += interface.timestamp_offset_seconds * 1_000_000_000
        return PcapNgPacket(
            section_index,
            packet_index,
            interface_id,
            interface.link_type,
            timestamp_raw,
            interface.timestamp_resolution_denominator,
            interface.timestamp_offset_seconds,
            timestamp_ns,
            remainder,
            captured,
            original,
            packet_raw,
            hashlib.sha256(packet_raw).hexdigest(),
            options,
            hashlib.sha256(block_raw).hexdigest(),
        )


def _parse_options(data: bytes, endian: str, maximum_bytes: int) -> tuple[PcapNgOption, ...]:
    if len(data) > maximum_bytes:
        raise PcapNgError("PCAPNG_OPTIONS_TOO_LARGE", "options exceed configured bound")
    options: list[PcapNgOption] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 4:
            if any(data[offset:]):
                raise PcapNgError("PCAPNG_OPTION_TRUNCATED", "trailing option bytes are nonzero")
            break
        start = offset
        code, length = struct.unpack_from(f"{endian}HH", data, offset)
        offset += 4
        if code == 0:
            if length != 0 or any(data[offset:]):
                raise PcapNgError("PCAPNG_OPTION_END_INVALID", "invalid end-of-options marker")
            break
        padded = (length + 3) & ~3
        if len(data) - offset < padded:
            raise PcapNgError("PCAPNG_OPTION_TRUNCATED", "option value is incomplete")
        value = data[offset : offset + length]
        offset += padded
        options.append(PcapNgOption(code, value, data[start:offset]))
    return tuple(options)


def _extract_udp(packet: PcapNgPacket) -> tuple[PcapPacketDisposition, _UdpFlowPayload | None]:
    raw = packet.raw_packet
    if packet.link_type == _LINKTYPE_ETHERNET:
        if len(raw) < 14:
            return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
        offset = 14
        ether_type = int.from_bytes(raw[12:14], "big")
        vlan_count = 0
        while ether_type in {0x8100, 0x88A8}:
            if len(raw) < offset + 4 or vlan_count >= 2:
                return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
            ether_type = int.from_bytes(raw[offset + 2 : offset + 4], "big")
            offset += 4
            vlan_count += 1
        if ether_type != 0x0800:
            return PcapPacketDisposition.NON_IPV4, None
        ipv4 = raw[offset:]
    else:
        ipv4 = raw
    if len(ipv4) < 20 or ipv4[0] >> 4 != 4:
        return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
    header_length = (ipv4[0] & 0x0F) * 4
    if header_length < 20 or len(ipv4) < header_length:
        return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
    total_length = int.from_bytes(ipv4[2:4], "big")
    if total_length < header_length or total_length > len(ipv4):
        return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
    fragment = int.from_bytes(ipv4[6:8], "big")
    if fragment & 0x3FFF:
        return PcapPacketDisposition.FRAGMENTED_IPV4, None
    if ipv4[9] != 17:
        return PcapPacketDisposition.NON_UDP, None
    udp = ipv4[header_length:total_length]
    if len(udp) < 8:
        return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
    udp_length = int.from_bytes(udp[4:6], "big")
    if udp_length < 8 or udp_length > len(udp):
        return PcapPacketDisposition.MALFORMED_NETWORK_PACKET, None
    return PcapPacketDisposition.FLOW_DECODED, _UdpFlowPayload(
        str(ipaddress.IPv4Address(ipv4[12:16])),
        str(ipaddress.IPv4Address(ipv4[16:20])),
        int.from_bytes(udp[0:2], "big"),
        int.from_bytes(udp[2:4], "big"),
        udp[8:udp_length],
    )


class _IndependentFlowReferenceDecoder:
    def __init__(self, max_templates: int, max_template_fields: int) -> None:
        self._max_templates = max_templates
        self._max_template_fields = max_template_fields
        self._v9_templates: dict[tuple[object, ...], _ReferenceTemplate] = {}
        self._ipfix_templates: dict[tuple[object, ...], _ReferenceTemplate] = {}
        self._v9_sequences: dict[tuple[object, ...], tuple[int, int]] = {}
        self._ipfix_sequences: dict[tuple[object, ...], tuple[int, int | None]] = {}

    def decode(
        self,
        packet: PcapNgPacket,
        udp: _UdpFlowPayload,
        version: int,
        *,
        record_budget: int,
    ) -> tuple[PcapNormalizedFlowRecord, ...]:
        v9_templates = dict(self._v9_templates)
        ipfix_templates = dict(self._ipfix_templates)
        v9_sequences = dict(self._v9_sequences)
        ipfix_sequences = dict(self._ipfix_sequences)
        try:
            if version == 5:
                records = self._decode_v5(packet, udp)
            elif version == 9:
                records = self._decode_v9(packet, udp, record_budget=record_budget)
            else:
                records = self._decode_ipfix(packet, udp, record_budget=record_budget)
            if len(records) > record_budget:
                raise PcapNgError("PCAPNG_NORMALIZED_RECORD_LIMIT", "record budget exceeded")
            return records
        except Exception:
            self._v9_templates = v9_templates
            self._ipfix_templates = ipfix_templates
            self._v9_sequences = v9_sequences
            self._ipfix_sequences = ipfix_sequences
            raise

    def _decode_v5(
        self,
        packet: PcapNgPacket,
        udp: _UdpFlowPayload,
    ) -> tuple[PcapNormalizedFlowRecord, ...]:
        raw = udp.payload
        if len(raw) < _V5_HEADER.size:
            raise PcapNgError("PCAP_FLOW_V5_HEADER_TRUNCATED", "v5 header is incomplete")
        version, count, uptime, seconds, nanoseconds, sequence, engine_type, engine_id, sampling = (
            _V5_HEADER.unpack_from(raw)
        )
        if version != 5 or not 1 <= count <= 30 or nanoseconds >= 1_000_000_000:
            raise PcapNgError("PCAP_FLOW_V5_HEADER_INVALID", "v5 header is invalid")
        if len(raw) != _V5_HEADER.size + count * _V5_RECORD.size:
            raise PcapNgError("PCAP_FLOW_V5_LENGTH_INVALID", "v5 count and length differ")
        export_ns = seconds * 1_000_000_000 + nanoseconds
        records = []
        for index in range(count):
            record_raw = raw[
                _V5_HEADER.size + index * _V5_RECORD.size : _V5_HEADER.size
                + (index + 1) * _V5_RECORD.size
            ]
            values = _V5_RECORD.unpack(record_raw)
            start_ns = export_ns - (((uptime - values[7]) & _UINT32_MASK) * 1_000_000)
            end_ns = export_ns - (((uptime - values[8]) & _UINT32_MASK) * 1_000_000)
            records.append(
                PcapNormalizedFlowRecord(
                    "NETFLOW_V5",
                    packet.packet_index,
                    index,
                    packet.timestamp_ns,
                    udp.source_address,
                    udp.source_port,
                    udp.destination_address,
                    udp.destination_port,
                    (engine_type << 8) | engine_id,
                    None,
                    None,
                    sequence,
                    str(ipaddress.IPv4Address(values[0])),
                    str(ipaddress.IPv4Address(values[1])),
                    values[9],
                    values[10],
                    values[13],
                    values[5],
                    values[6],
                    sampling & 0x3FFF,
                    start_ns,
                    end_ns,
                    (),
                    hashlib.sha256(record_raw).hexdigest(),
                )
            )
        return tuple(records)

    def _decode_v9(
        self,
        packet: PcapNgPacket,
        udp: _UdpFlowPayload,
        *,
        record_budget: int,
    ) -> tuple[PcapNormalizedFlowRecord, ...]:
        raw = udp.payload
        if len(raw) < _V9_HEADER.size:
            raise PcapNgError("PCAP_FLOW_V9_HEADER_TRUNCATED", "v9 header is incomplete")
        version, _count, uptime, seconds, sequence, source_id = _V9_HEADER.unpack_from(raw)
        if version != 9:
            raise PcapNgError("PCAP_FLOW_V9_HEADER_INVALID", "v9 version is invalid")
        sets = _wire_sets(raw, _V9_HEADER.size)
        records: list[PcapNormalizedFlowRecord] = []
        base = (
            udp.source_address,
            udp.source_port,
            udp.destination_address,
            udp.destination_port,
            source_id,
        )
        prior = self._v9_sequences.get(base)
        if prior is not None:
            previous_sequence, previous_uptime = prior
            expected = (previous_sequence + 1) & _UINT32_MASK
            uptime_wrapped = previous_uptime > 0xF0000000 and uptime < 0x0FFFFFFF
            if (uptime < previous_uptime and not uptime_wrapped) or (
                sequence == 0
                and previous_sequence != 0
                and sequence != expected
                and previous_sequence < 0xF0000000
            ):
                self._clear_templates(self._v9_templates, base)
        self._v9_sequences[base] = (sequence, uptime)
        for set_id, body in sets:
            if set_id == 0:
                for template_id, template in _parse_v9_templates(
                    body,
                    options=False,
                    max_fields=self._max_template_fields,
                ):
                    self._store_template(self._v9_templates, (*base, template_id), template)
            elif set_id == 1:
                for template_id, template in _parse_v9_templates(
                    body,
                    options=True,
                    max_fields=self._max_template_fields,
                ):
                    self._store_template(self._v9_templates, (*base, template_id), template)
            else:
                template = self._v9_templates.get((*base, set_id))
                if template is None:
                    continue
                decoded = _decode_template_records(
                    body,
                    template.fields,
                    variable=False,
                    max_records=record_budget - len(records),
                )
                for item in decoded:
                    records.append(
                        _normalized_from_fields(
                            "NETFLOW_V9",
                            packet,
                            udp,
                            source_id,
                            set_id,
                            template.kind,
                            sequence,
                            uptime,
                            seconds * 1_000_000_000,
                            len(records),
                            item,
                        )
                    )
        return tuple(records)

    def _decode_ipfix(
        self,
        packet: PcapNgPacket,
        udp: _UdpFlowPayload,
        *,
        record_budget: int,
    ) -> tuple[PcapNormalizedFlowRecord, ...]:
        raw = udp.payload
        if len(raw) < _IPFIX_HEADER.size:
            raise PcapNgError("PCAP_IPFIX_HEADER_TRUNCATED", "IPFIX header is incomplete")
        version, length, seconds, sequence, domain = _IPFIX_HEADER.unpack_from(raw)
        if version != 10 or length != len(raw):
            raise PcapNgError("PCAP_IPFIX_HEADER_INVALID", "IPFIX version or length is invalid")
        sets = _wire_sets(raw, _IPFIX_HEADER.size)
        records: list[PcapNormalizedFlowRecord] = []
        base = (
            udp.source_address,
            udp.source_port,
            udp.destination_address,
            udp.destination_port,
            domain,
        )
        prior = self._ipfix_sequences.get(base)
        if prior is not None:
            previous_sequence, previous_count = prior
            expected = (
                (previous_sequence + previous_count) & _UINT32_MASK
                if previous_count is not None
                else None
            )
            if (
                sequence == 0
                and previous_sequence != 0
                and sequence != expected
                and previous_sequence < 0xF0000000
            ):
                self._clear_templates(self._ipfix_templates, base)
        current_count = 0
        current_count_known = True
        for set_id, body in sets:
            if set_id in {2, 3}:
                for template_id, template in _parse_ipfix_templates(
                    body,
                    options=set_id == 3,
                    max_fields=self._max_template_fields,
                ):
                    self._store_template(self._ipfix_templates, (*base, template_id), template)
            elif set_id >= 256:
                template = self._ipfix_templates.get((*base, set_id))
                if template is None:
                    current_count_known = False
                    continue
                decoded = _decode_template_records(
                    body,
                    template.fields,
                    variable=True,
                    max_records=record_budget - len(records),
                )
                current_count += len(decoded)
                for item in decoded:
                    records.append(
                        _normalized_from_fields(
                            "IPFIX",
                            packet,
                            udp,
                            domain,
                            set_id,
                            template.kind,
                            sequence,
                            None,
                            seconds * 1_000_000_000,
                            len(records),
                            item,
                        )
                    )
        self._ipfix_sequences[base] = (sequence, current_count if current_count_known else None)
        return tuple(records)

    def _store_template(
        self,
        cache: dict[tuple[object, ...], _ReferenceTemplate],
        key: tuple[object, ...],
        template: _ReferenceTemplate,
    ) -> None:
        if key not in cache and len(cache) >= self._max_templates:
            raise PcapNgError(
                "PCAPNG_REFERENCE_TEMPLATE_LIMIT", "reference template limit exceeded"
            )
        cache[key] = template

    @staticmethod
    def _clear_templates(
        cache: dict[tuple[object, ...], _ReferenceTemplate],
        base: tuple[object, ...],
    ) -> None:
        for key in tuple(cache):
            if key[:-1] == base:
                cache.pop(key)


_UINT32_MASK = (1 << 32) - 1


def _wire_sets(raw: bytes, offset: int) -> tuple[tuple[int, bytes], ...]:
    sets = []
    while offset < len(raw):
        if len(raw) - offset < 4:
            raise PcapNgError("PCAP_FLOW_SET_TRUNCATED", "Flow Set header is incomplete")
        set_id, length = struct.unpack_from("!HH", raw, offset)
        if length < 4 or offset + length > len(raw):
            raise PcapNgError("PCAP_FLOW_SET_LENGTH_INVALID", "Flow Set length is invalid")
        sets.append((set_id, raw[offset + 4 : offset + length]))
        offset += length
    return tuple(sets)


def _parse_v9_templates(
    body: bytes,
    *,
    options: bool,
    max_fields: int,
) -> tuple[tuple[int, _ReferenceTemplate], ...]:
    parsed = []
    offset = 0
    while offset < len(body):
        if len(body) - offset <= 3 and not any(body[offset:]):
            break
        if options:
            if len(body) - offset < 6:
                raise PcapNgError(
                    "PCAP_FLOW_TEMPLATE_TRUNCATED", "v9 options template is incomplete"
                )
            template_id, scope_length, option_length = struct.unpack_from("!HHH", body, offset)
            offset += 6
            if scope_length % 4 or option_length % 4 or scope_length + option_length == 0:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "v9 options lengths are invalid")
            count = (scope_length + option_length) // 4
            scope_count = scope_length // 4
        else:
            if len(body) - offset < 4:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_TRUNCATED", "v9 template is incomplete")
            template_id, count = struct.unpack_from("!HH", body, offset)
            offset += 4
            scope_count = 0
        if template_id < 256 or count < 1 or len(body) - offset < count * 4:
            raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "v9 template fields are invalid")
        if count > max_fields:
            raise PcapNgError("PCAPNG_TEMPLATE_FIELD_LIMIT", "v9 template field limit exceeded")
        fields = []
        for _ in range(count):
            element, length = struct.unpack_from("!HH", body, offset)
            offset += 4
            if length < 1:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "v9 field length is zero")
            fields.append((element, length, None))
        parsed.append(
            (template_id, _ReferenceTemplate("OPTIONS" if options else "DATA", tuple(fields)))
        )
        del scope_count
    return tuple(parsed)


def _parse_ipfix_templates(
    body: bytes,
    *,
    options: bool,
    max_fields: int,
) -> tuple[tuple[int, _ReferenceTemplate], ...]:
    parsed = []
    offset = 0
    while offset < len(body):
        if len(body) - offset <= 3 and not any(body[offset:]):
            break
        if len(body) - offset < 4:
            raise PcapNgError("PCAP_FLOW_TEMPLATE_TRUNCATED", "IPFIX template is incomplete")
        template_id, count = struct.unpack_from("!HH", body, offset)
        offset += 4
        if count == 0:
            raise PcapNgError(
                "PCAP_IPFIX_UDP_WITHDRAWAL", "withdrawal is not applied to UDP capture"
            )
        if count > max_fields:
            raise PcapNgError("PCAPNG_TEMPLATE_FIELD_LIMIT", "IPFIX template field limit exceeded")
        if options:
            if len(body) - offset < 2:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_TRUNCATED", "IPFIX scope count is incomplete")
            scope_count = int.from_bytes(body[offset : offset + 2], "big")
            offset += 2
            if not 1 <= scope_count <= count:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "IPFIX scope count is invalid")
        if template_id < 256:
            raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "IPFIX Template ID is invalid")
        fields = []
        for _ in range(count):
            if len(body) - offset < 4:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_TRUNCATED", "IPFIX field is incomplete")
            raw_id, length = struct.unpack_from("!HH", body, offset)
            offset += 4
            pen = None
            if raw_id & 0x8000:
                if len(body) - offset < 4:
                    raise PcapNgError("PCAP_FLOW_TEMPLATE_TRUNCATED", "IPFIX PEN is incomplete")
                pen = int.from_bytes(body[offset : offset + 4], "big")
                offset += 4
            if length == 0:
                raise PcapNgError("PCAP_FLOW_TEMPLATE_INVALID", "IPFIX field length is zero")
            fields.append((raw_id & 0x7FFF, length, pen))
        parsed.append(
            (template_id, _ReferenceTemplate("OPTIONS" if options else "DATA", tuple(fields)))
        )
    return tuple(parsed)


def _decode_template_records(
    body: bytes,
    fields: tuple[tuple[int, int, int | None], ...],
    *,
    variable: bool,
    max_records: int,
) -> tuple[tuple[bytes, tuple[PcapReferenceField, ...]], ...]:
    if max_records < 1:
        raise PcapNgError("PCAPNG_NORMALIZED_RECORD_LIMIT", "record budget exhausted")
    minimum = sum(1 if variable and length == 0xFFFF else length for _, length, _ in fields)
    candidates = []
    for padding in range(4):
        if padding >= minimum or (padding and any(body[-padding:])):
            continue
        end = len(body) - padding if padding else len(body)
        payload = body[:end]
        if not payload:
            continue
        try:
            records = _decode_payload(
                payload,
                fields,
                variable=variable,
                max_records=max_records,
            )
        except PcapNgError:
            continue
        candidates.append(records)
    if len(candidates) != 1:
        raise PcapNgError(
            "PCAP_FLOW_RECORD_BOUNDARY_INVALID", "record and padding boundary is invalid"
        )
    return candidates[0]


def _decode_payload(
    payload: bytes,
    fields: tuple[tuple[int, int, int | None], ...],
    *,
    variable: bool,
    max_records: int,
) -> tuple[tuple[bytes, tuple[PcapReferenceField, ...]], ...]:
    records = []
    offset = 0
    while offset < len(payload):
        if len(records) >= max_records:
            raise PcapNgError("PCAPNG_NORMALIZED_RECORD_LIMIT", "record budget exceeded")
        start = offset
        values = []
        for element, declared_length, pen in fields:
            length = declared_length
            if variable and length == 0xFFFF:
                if offset >= len(payload):
                    raise PcapNgError("PCAP_FLOW_RECORD_TRUNCATED", "variable length is missing")
                first = payload[offset]
                offset += 1
                if first < 255:
                    length = first
                else:
                    if len(payload) - offset < 2:
                        raise PcapNgError(
                            "PCAP_FLOW_RECORD_TRUNCATED", "extended length is missing"
                        )
                    length = int.from_bytes(payload[offset : offset + 2], "big")
                    offset += 2
            if len(payload) - offset < length:
                raise PcapNgError("PCAP_FLOW_RECORD_TRUNCATED", "field value is incomplete")
            raw = payload[offset : offset + length]
            offset += length
            name = _FIELD_NAMES.get(element) if pen is None else None
            if pen is None and element in {8, 12} and length == 4:
                value: int | str | bytes = str(ipaddress.IPv4Address(raw))
            elif name is not None and length <= 8:
                value = int.from_bytes(raw, "big")
            else:
                value = raw
            values.append(PcapReferenceField(element, pen, name, raw, value))
        if offset == start:
            raise PcapNgError("PCAP_FLOW_RECORD_EMPTY", "template produced an empty record")
        records.append((payload[start:offset], tuple(values)))
    return tuple(records)


def _normalized_from_fields(
    protocol: str,
    packet: PcapNgPacket,
    udp: _UdpFlowPayload,
    domain: int,
    template_id: int,
    template_kind: str,
    sequence: int,
    uptime: int | None,
    export_ns: int,
    record_index: int,
    decoded: tuple[bytes, tuple[PcapReferenceField, ...]],
) -> PcapNormalizedFlowRecord:
    raw, fields = decoded
    by_id = {field.element_id: field for field in fields if field.enterprise_number is None}
    start_ns = None
    end_ns = None
    if 150 in by_id and isinstance(by_id[150].value, int):
        start_ns = by_id[150].value * 1_000_000_000
    elif 152 in by_id and isinstance(by_id[152].value, int):
        start_ns = by_id[152].value * 1_000_000
    elif uptime is not None and 22 in by_id and isinstance(by_id[22].value, int):
        start_ns = export_ns - (((uptime - by_id[22].value) & _UINT32_MASK) * 1_000_000)
    if 151 in by_id and isinstance(by_id[151].value, int):
        end_ns = by_id[151].value * 1_000_000_000
    elif 153 in by_id and isinstance(by_id[153].value, int):
        end_ns = by_id[153].value * 1_000_000
    elif uptime is not None and 21 in by_id and isinstance(by_id[21].value, int):
        end_ns = export_ns - (((uptime - by_id[21].value) & _UINT32_MASK) * 1_000_000)

    def value(element: int) -> int | str | bytes | None:
        return by_id[element].value if element in by_id else None

    return PcapNormalizedFlowRecord(
        protocol,
        packet.packet_index,
        record_index,
        packet.timestamp_ns,
        udp.source_address,
        udp.source_port,
        udp.destination_address,
        udp.destination_port,
        domain,
        template_id,
        template_kind,
        sequence,
        value(8) if isinstance(value(8), str) else None,
        value(12) if isinstance(value(12), str) else None,
        value(7) if isinstance(value(7), int) else None,
        value(11) if isinstance(value(11), int) else None,
        value(4) if isinstance(value(4), int) else None,
        value(2) if isinstance(value(2), int) else None,
        value(1) if isinstance(value(1), int) else None,
        value(34) if isinstance(value(34), int) else None,
        start_ns,
        end_ns,
        fields,
        hashlib.sha256(raw).hexdigest(),
    )


def _record_json(record: PcapNormalizedFlowRecord) -> dict[str, object]:
    return {
        "wire_protocol": record.wire_protocol,
        "packet_index": record.packet_index,
        "record_index": record.record_index,
        "capture_timestamp_ns": record.capture_timestamp_ns,
        "exporter": [record.exporter_source_address, record.exporter_source_port],
        "collector": [record.collector_destination_address, record.collector_destination_port],
        "domain_id": record.domain_id,
        "template_id": record.template_id,
        "template_kind": record.template_kind,
        "sequence": record.sequence,
        "source_address": record.source_address,
        "destination_address": record.destination_address,
        "source_port": record.source_port,
        "destination_port": record.destination_port,
        "protocol_number": record.protocol_number,
        "packet_count": record.packet_count,
        "octet_count": record.octet_count,
        "sampling_interval": record.sampling_interval,
        "start_time_ns": record.start_time_ns,
        "end_time_ns": record.end_time_ns,
        "fields": [
            {
                "id": field.element_id,
                "pen": field.enterprise_number,
                "name": field.name,
                "raw": field.raw.hex(),
                "value": field.value.hex() if isinstance(field.value, bytes) else field.value,
            }
            for field in record.fields
        ],
        "raw_record_sha256": record.raw_record_sha256,
    }


def _records_hash(records: tuple[PcapNormalizedFlowRecord, ...]) -> str:
    encoded = json.dumps(
        [_record_json(record) for record in records],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _result_key(
    pcap_hash: str,
    interfaces: tuple[PcapNgInterface, ...],
    packets: tuple[PcapNgPacket, ...],
    packet_results: list[PcapPacketResult],
    records: list[PcapNormalizedFlowRecord],
) -> str:
    payload = {
        "pcapng_sha256": pcap_hash,
        "interfaces": [
            [
                item.section_index,
                item.interface_id,
                item.link_type,
                item.snap_length,
                item.raw_block_sha256,
            ]
            for item in interfaces
        ],
        "packets": [
            [
                item.packet_index,
                item.interface_id,
                item.timestamp_raw,
                item.timestamp_ns,
                item.raw_packet_sha256,
            ]
            for item in packets
        ],
        "packet_results": [
            [
                item.packet_index,
                item.disposition.value,
                item.flow_version,
                item.normalized_record_count,
                item.error_code,
            ]
            for item in packet_results
        ],
        "records_sha256": _records_hash(tuple(records)),
        "transmitted_packet_count": 0,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
