"""Bounded NetFlow v9 template processor and loopback UDP collector."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

_HEADER = struct.Struct("!HHIIII")
_FLOWSET_HEADER = struct.Struct("!HH")
_TEMPLATE_HEADER = struct.Struct("!HH")
_OPTIONS_TEMPLATE_HEADER = struct.Struct("!HHH")
_FIELD = struct.Struct("!HH")
_UINT32_MASK = (1 << 32) - 1
_MAX_DATAGRAM_BYTES = 65_535


class NetFlowV9Error(ValueError):
    """A stable v9 validation or state-processing failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class NetFlowV9TemplateKind(str, Enum):
    DATA = "DATA"
    OPTIONS = "OPTIONS"


class NetFlowV9TemplateReason(str, Enum):
    NEW = "NEW"
    REFRESH = "REFRESH"
    REDEFINITION = "REDEFINITION"
    KIND_REDEFINITION = "KIND_REDEFINITION"
    EXPIRY = "EXPIRY"
    EXPORTER_REBOOT = "EXPORTER_REBOOT"


class NetFlowV9SequenceClassification(str, Enum):
    INITIAL = "INITIAL"
    CONTIGUOUS = "CONTIGUOUS"
    WRAP = "WRAP"
    GAP = "GAP"
    DUPLICATE = "DUPLICATE"
    RESET = "RESET"


class NetFlowV9QuarantineAction(str, Enum):
    QUARANTINED = "QUARANTINED"
    LATE_DECODED = "LATE_DECODED"
    TEMPLATE_MISSING = "TEMPLATE_MISSING"


@dataclass(frozen=True, slots=True)
class NetFlowV9Header:
    version: int
    count: int
    sys_uptime_ms: int
    unix_seconds: int
    packet_sequence: int
    source_id: int

    @property
    def export_time_ns(self) -> int:
        return self.unix_seconds * 1_000_000_000


@dataclass(frozen=True, slots=True)
class NetFlowV9WireFlowSet:
    flowset_id: int
    length: int
    body: bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class NetFlowV9WirePacket:
    header: NetFlowV9Header
    flowsets: tuple[NetFlowV9WireFlowSet, ...]
    raw: bytes
    raw_sha256: str


class NetFlowV9Parser:
    """Parse only v9 packet and FlowSet boundaries; never guess record boundaries."""

    def parse(self, data: bytes | bytearray | memoryview) -> NetFlowV9WirePacket:
        raw = bytes(data)
        if len(raw) < _HEADER.size:
            raise NetFlowV9Error("FLOW_V9_HEADER_TRUNCATED", "datagram is shorter than 20 bytes")
        if len(raw) > _MAX_DATAGRAM_BYTES:
            raise NetFlowV9Error("FLOW_V9_DATAGRAM_TOO_LARGE", "datagram exceeds 65,535 bytes")
        version, count, uptime, unix_seconds, sequence, source_id = _HEADER.unpack_from(raw)
        if version != 9:
            raise NetFlowV9Error(
                "FLOW_V9_VERSION_UNSUPPORTED", f"expected version 9, got {version}"
            )
        if count < 1:
            raise NetFlowV9Error("FLOW_V9_COUNT_INVALID", "header count must be positive")

        flowsets: list[NetFlowV9WireFlowSet] = []
        offset = _HEADER.size
        while offset < len(raw):
            if len(raw) - offset < _FLOWSET_HEADER.size:
                raise NetFlowV9Error(
                    "FLOW_V9_FLOWSET_HEADER_TRUNCATED", "incomplete FlowSet header"
                )
            flowset_id, length = _FLOWSET_HEADER.unpack_from(raw, offset)
            if length < _FLOWSET_HEADER.size:
                raise NetFlowV9Error(
                    "FLOW_V9_FLOWSET_LENGTH_INVALID", "FlowSet length is less than 4"
                )
            if length % 4:
                raise NetFlowV9Error(
                    "FLOW_V9_FLOWSET_ALIGNMENT_INVALID", "FlowSet length is not 4-byte aligned"
                )
            end = offset + length
            if end > len(raw):
                raise NetFlowV9Error("FLOW_V9_FLOWSET_TRUNCATED", "FlowSet length exceeds datagram")
            if 2 <= flowset_id <= 255:
                raise NetFlowV9Error(
                    "FLOW_V9_FLOWSET_ID_RESERVED", f"FlowSet ID {flowset_id} is reserved"
                )
            flowset_raw = raw[offset:end]
            flowsets.append(
                NetFlowV9WireFlowSet(
                    flowset_id=flowset_id,
                    length=length,
                    body=flowset_raw[_FLOWSET_HEADER.size :],
                    raw=flowset_raw,
                )
            )
            offset = end
        if not flowsets:
            raise NetFlowV9Error("FLOW_V9_FLOWSET_MISSING", "packet contains no FlowSet")
        return NetFlowV9WirePacket(
            header=NetFlowV9Header(9, count, uptime, unix_seconds, sequence, source_id),
            flowsets=tuple(flowsets),
            raw=raw,
            raw_sha256=hashlib.sha256(raw).hexdigest(),
        )


@dataclass(frozen=True, slots=True)
class NetFlowV9ExporterScope:
    listener_instance: str
    wire_version: int
    transport_protocol: str
    exporter_source_address: str
    exporter_source_port_or_session: int | str
    collector_destination_address: str
    collector_destination_port: int
    source_id: int


@dataclass(frozen=True, slots=True)
class NetFlowV9TemplateKey:
    listener_instance: str
    wire_version: int
    transport_protocol: str
    exporter_source_address: str
    exporter_source_port_or_session: int | str
    collector_destination_address: str
    collector_destination_port: int
    source_id: int
    template_id: int

    @classmethod
    def from_scope(cls, scope: NetFlowV9ExporterScope, template_id: int) -> NetFlowV9TemplateKey:
        return cls(
            scope.listener_instance,
            scope.wire_version,
            scope.transport_protocol,
            scope.exporter_source_address,
            scope.exporter_source_port_or_session,
            scope.collector_destination_address,
            scope.collector_destination_port,
            scope.source_id,
            template_id,
        )


@dataclass(frozen=True, slots=True)
class NetFlowV9FieldSpecifier:
    field_type: int
    length: int
    scope: bool = False


@dataclass(frozen=True, slots=True)
class NetFlowV9TemplateDefinition:
    kind: NetFlowV9TemplateKind
    fields: tuple[NetFlowV9FieldSpecifier, ...]
    raw: bytes
    definition_sha256: str

    @property
    def record_length(self) -> int:
        return sum(field.length for field in self.fields)


@dataclass(frozen=True, slots=True)
class NetFlowV9TemplateGeneration:
    key: NetFlowV9TemplateKey
    generation: int
    definition: NetFlowV9TemplateDefinition
    installed_monotonic: float


@dataclass(frozen=True, slots=True)
class NetFlowV9TemplateEvent:
    key: NetFlowV9TemplateKey
    generation: int
    reason: NetFlowV9TemplateReason
    previous_generation: int | None
    kind: NetFlowV9TemplateKind
    definition_sha256: str


@dataclass(frozen=True, slots=True)
class NetFlowV9SequenceEvent:
    exporter: NetFlowV9ExporterScope
    classification: NetFlowV9SequenceClassification
    previous_sequence: int | None
    expected_sequence: int | None
    observed_sequence: int
    previous_sys_uptime_ms: int | None
    sys_uptime_ms: int

    @property
    def exporter_rebooted(self) -> bool:
        return self.classification is NetFlowV9SequenceClassification.RESET


class NetFlowV9SequenceLedger:
    """Track v9 sequence as one increment per export packet."""

    def __init__(self) -> None:
        self._previous: dict[NetFlowV9ExporterScope, tuple[int, int]] = {}

    def observe(
        self,
        exporter: NetFlowV9ExporterScope,
        *,
        sequence: int,
        sys_uptime_ms: int,
    ) -> NetFlowV9SequenceEvent:
        prior = self._previous.get(exporter)
        self._previous[exporter] = (sequence, sys_uptime_ms)
        if prior is None:
            return NetFlowV9SequenceEvent(
                exporter,
                NetFlowV9SequenceClassification.INITIAL,
                None,
                None,
                sequence,
                None,
                sys_uptime_ms,
            )
        previous_sequence, previous_uptime = prior
        expected = (previous_sequence + 1) & _UINT32_MASK
        uptime_wrapped = previous_uptime > 0xF0000000 and sys_uptime_ms < 0x0FFFFFFF
        uptime_reset = sys_uptime_ms < previous_uptime and not uptime_wrapped
        if uptime_reset:
            classification = NetFlowV9SequenceClassification.RESET
        elif sequence == expected:
            classification = (
                NetFlowV9SequenceClassification.WRAP
                if expected < previous_sequence
                else NetFlowV9SequenceClassification.CONTIGUOUS
            )
        elif sequence == previous_sequence:
            classification = NetFlowV9SequenceClassification.DUPLICATE
        elif sequence == 0 and previous_sequence < 0xF0000000:
            classification = NetFlowV9SequenceClassification.RESET
        else:
            classification = NetFlowV9SequenceClassification.GAP
        return NetFlowV9SequenceEvent(
            exporter,
            classification,
            previous_sequence,
            expected,
            sequence,
            previous_uptime,
            sys_uptime_ms,
        )


_FIELD_NAMES = {
    1: "IN_BYTES",
    2: "IN_PKTS",
    4: "PROTOCOL",
    5: "SRC_TOS",
    6: "TCP_FLAGS",
    7: "L4_SRC_PORT",
    8: "IPV4_SRC_ADDR",
    9: "SRC_MASK",
    10: "INPUT_SNMP",
    11: "L4_DST_PORT",
    12: "IPV4_DST_ADDR",
    13: "DST_MASK",
    14: "OUTPUT_SNMP",
    15: "IPV4_NEXT_HOP",
    16: "SRC_AS",
    17: "DST_AS",
    21: "LAST_SWITCHED",
    22: "FIRST_SWITCHED",
    34: "SAMPLING_INTERVAL",
    35: "SAMPLING_ALGORITHM",
}
_IPV4_FIELDS = {8, 12, 15}
_SCOPE_NAMES = {
    1: "SYSTEM",
    2: "INTERFACE",
    3: "LINE_CARD",
    4: "CACHE",
    5: "TEMPLATE",
}


@dataclass(frozen=True, slots=True)
class NetFlowV9FieldValue:
    specifier: NetFlowV9FieldSpecifier
    name: str | None
    value: int | str | bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class NetFlowV9DataRecord:
    index: int
    fields: tuple[NetFlowV9FieldValue, ...]
    start_time_ns: int | None
    end_time_ns: int | None
    raw: bytes


@dataclass(frozen=True, slots=True)
class NetFlowV9DataSet:
    template_key: NetFlowV9TemplateKey
    template_generation: int
    template_kind: NetFlowV9TemplateKind
    records: tuple[NetFlowV9DataRecord, ...]
    padding: bytes
    raw: bytes
    order_violation: bool
    original_packet_sha256: str


@dataclass(frozen=True, slots=True)
class NetFlowV9QuarantineEvent:
    action: NetFlowV9QuarantineAction
    template_key: NetFlowV9TemplateKey
    original_packet_sha256: str
    raw_flowset_sha256: str
    reason: str


@dataclass(frozen=True, slots=True)
class NetFlowV9QuarantineLimits:
    max_bytes: int = 1_048_576
    max_datagrams: int = 256
    max_data_flowsets: int = 1_024
    ttl_seconds: float = 30.0

    def __post_init__(self) -> None:
        if self.max_bytes < 1 or self.max_datagrams < 1 or self.max_data_flowsets < 1:
            raise ValueError("quarantine count and byte limits must be positive")
        if self.ttl_seconds <= 0:
            raise ValueError("quarantine ttl_seconds must be positive")


@dataclass(frozen=True, slots=True)
class NetFlowV9ProcessorLimits:
    max_templates: int = 4_096
    template_ttl_seconds: float = 1_800.0
    max_decoded_records_per_packet: int = 10_000
    quarantine: NetFlowV9QuarantineLimits = NetFlowV9QuarantineLimits()

    def __post_init__(self) -> None:
        if self.max_templates < 1 or self.max_decoded_records_per_packet < 1:
            raise ValueError("template and decoded-record limits must be positive")
        if self.template_ttl_seconds <= 0:
            raise ValueError("template_ttl_seconds must be positive")


@dataclass(frozen=True, slots=True)
class NetFlowV9ProcessResult:
    packet: NetFlowV9WirePacket
    exporter: NetFlowV9ExporterScope
    sequence: NetFlowV9SequenceEvent
    template_events: tuple[NetFlowV9TemplateEvent, ...]
    data_sets: tuple[NetFlowV9DataSet, ...]
    quarantine_events: tuple[NetFlowV9QuarantineEvent, ...]


@dataclass(slots=True)
class _QuarantinedFlowSet:
    key: NetFlowV9TemplateKey
    header: NetFlowV9Header
    flowset: NetFlowV9WireFlowSet
    packet_sha256: str
    received_monotonic: float


class NetFlowV9Processor:
    """Stateful v9 template, sequence and data-before-template processor."""

    def __init__(
        self,
        *,
        parser: NetFlowV9Parser | None = None,
        limits: NetFlowV9ProcessorLimits | None = None,
        clock_seconds: Callable[[], float] = time.monotonic,
    ) -> None:
        self._parser = parser or NetFlowV9Parser()
        self._limits = limits or NetFlowV9ProcessorLimits()
        self._clock_seconds = clock_seconds
        self._sequence = NetFlowV9SequenceLedger()
        self._templates: dict[NetFlowV9TemplateKey, NetFlowV9TemplateGeneration] = {}
        self._generation_counters: dict[NetFlowV9TemplateKey, int] = {}
        self._quarantine: list[_QuarantinedFlowSet] = []

    def process_datagram(
        self,
        data: bytes,
        *,
        listener_instance: str,
        exporter_source_address: str,
        exporter_source_port_or_session: int | str,
        collector_destination_address: str,
        collector_destination_port: int,
        transport_protocol: str = "UDP",
    ) -> NetFlowV9ProcessResult:
        packet = self._parser.parse(data)
        scope = NetFlowV9ExporterScope(
            listener_instance=listener_instance,
            wire_version=9,
            transport_protocol=transport_protocol.upper(),
            exporter_source_address=exporter_source_address,
            exporter_source_port_or_session=exporter_source_port_or_session,
            collector_destination_address=collector_destination_address,
            collector_destination_port=collector_destination_port,
            source_id=packet.header.source_id,
        )
        now = self._clock_seconds()
        template_events = self._expire_templates(now)
        quarantine_events = self._expire_quarantine(now)
        sequence = self._sequence.observe(
            scope,
            sequence=packet.header.packet_sequence,
            sys_uptime_ms=packet.header.sys_uptime_ms,
        )
        if sequence.exporter_rebooted:
            template_events.extend(self._expire_exporter(scope))
            quarantine_events.extend(self._expire_exporter_quarantine(scope))

        decoded: list[NetFlowV9DataSet] = []
        decoded_records = 0
        for flowset in packet.flowsets:
            if flowset.flowset_id == 0:
                definitions = self._parse_template_flowset(flowset)
                for template_id, definition in definitions:
                    generation, lifecycle = self._install_template(
                        scope, template_id, definition, now
                    )
                    template_events.append(lifecycle)
                    late_sets, late_events = self._decode_late(
                        generation,
                        record_budget=self._limits.max_decoded_records_per_packet - decoded_records,
                    )
                    decoded.extend(late_sets)
                    decoded_records += sum(len(data_set.records) for data_set in late_sets)
                    quarantine_events.extend(late_events)
            elif flowset.flowset_id == 1:
                definitions = self._parse_options_template_flowset(flowset)
                for template_id, definition in definitions:
                    generation, lifecycle = self._install_template(
                        scope, template_id, definition, now
                    )
                    template_events.append(lifecycle)
                    late_sets, late_events = self._decode_late(
                        generation,
                        record_budget=self._limits.max_decoded_records_per_packet - decoded_records,
                    )
                    decoded.extend(late_sets)
                    decoded_records += sum(len(data_set.records) for data_set in late_sets)
                    quarantine_events.extend(late_events)
            else:
                key = NetFlowV9TemplateKey.from_scope(scope, flowset.flowset_id)
                generation = self._templates.get(key)
                if generation is None:
                    quarantine_events.extend(
                        self._quarantine_flowset(
                            key, packet.header, flowset, packet.raw_sha256, now
                        )
                    )
                    continue
                data_set = self._decode_data_set(
                    generation,
                    packet.header,
                    flowset,
                    order_violation=False,
                    packet_sha256=packet.raw_sha256,
                )
                decoded_records += len(data_set.records)
                if decoded_records > self._limits.max_decoded_records_per_packet:
                    raise NetFlowV9Error(
                        "FLOW_V9_DECODED_RECORD_LIMIT",
                        "decoded record count exceeds packet limit",
                    )
                decoded.append(data_set)
        return NetFlowV9ProcessResult(
            packet=packet,
            exporter=scope,
            sequence=sequence,
            template_events=tuple(template_events),
            data_sets=tuple(decoded),
            quarantine_events=tuple(quarantine_events),
        )

    @staticmethod
    def _parse_template_flowset(
        flowset: NetFlowV9WireFlowSet,
    ) -> tuple[tuple[int, NetFlowV9TemplateDefinition], ...]:
        body = flowset.body
        offset = 0
        definitions: list[tuple[int, NetFlowV9TemplateDefinition]] = []
        while offset < len(body):
            remaining = body[offset:]
            if len(remaining) <= 3 and not any(remaining):
                break
            if len(remaining) < _TEMPLATE_HEADER.size:
                raise NetFlowV9Error("FLOW_V9_TEMPLATE_TRUNCATED", "incomplete template header")
            start = offset
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += _TEMPLATE_HEADER.size
            if template_id < 256:
                raise NetFlowV9Error(
                    "FLOW_V9_TEMPLATE_ID_INVALID", "template ID must be at least 256"
                )
            if field_count < 1:
                raise NetFlowV9Error(
                    "FLOW_V9_WITHDRAWAL_UNSUPPORTED",
                    "v9 field_count zero is not interpreted as withdrawal",
                )
            needed = field_count * _FIELD.size
            if len(body) - offset < needed:
                raise NetFlowV9Error(
                    "FLOW_V9_TEMPLATE_FIELDS_TRUNCATED", "template fields are incomplete"
                )
            fields = []
            for _ in range(field_count):
                field_type, length = _FIELD.unpack_from(body, offset)
                offset += _FIELD.size
                if length < 1:
                    raise NetFlowV9Error(
                        "FLOW_V9_FIELD_LENGTH_INVALID", "field length must be positive"
                    )
                fields.append(NetFlowV9FieldSpecifier(field_type, length))
            raw = body[start:offset]
            definitions.append(
                (
                    template_id,
                    NetFlowV9TemplateDefinition(
                        NetFlowV9TemplateKind.DATA,
                        tuple(fields),
                        raw,
                        hashlib.sha256(raw).hexdigest(),
                    ),
                )
            )
        return tuple(definitions)

    @staticmethod
    def _parse_options_template_flowset(
        flowset: NetFlowV9WireFlowSet,
    ) -> tuple[tuple[int, NetFlowV9TemplateDefinition], ...]:
        body = flowset.body
        offset = 0
        definitions: list[tuple[int, NetFlowV9TemplateDefinition]] = []
        while offset < len(body):
            remaining = body[offset:]
            if len(remaining) <= 3 and not any(remaining):
                break
            if len(remaining) < _OPTIONS_TEMPLATE_HEADER.size:
                raise NetFlowV9Error(
                    "FLOW_V9_OPTIONS_TEMPLATE_TRUNCATED", "incomplete options header"
                )
            start = offset
            template_id, scope_length, option_length = _OPTIONS_TEMPLATE_HEADER.unpack_from(
                body, offset
            )
            offset += _OPTIONS_TEMPLATE_HEADER.size
            if template_id < 256:
                raise NetFlowV9Error(
                    "FLOW_V9_TEMPLATE_ID_INVALID", "template ID must be at least 256"
                )
            if scope_length % _FIELD.size or option_length % _FIELD.size:
                raise NetFlowV9Error(
                    "FLOW_V9_OPTIONS_LENGTH_INVALID",
                    "scope and option descriptor lengths must be multiples of four",
                )
            total = scope_length + option_length
            if total == 0:
                raise NetFlowV9Error(
                    "FLOW_V9_WITHDRAWAL_UNSUPPORTED",
                    "empty v9 options template is not interpreted as withdrawal",
                )
            if len(body) - offset < total:
                raise NetFlowV9Error(
                    "FLOW_V9_OPTIONS_FIELDS_TRUNCATED", "options fields are incomplete"
                )
            fields: list[NetFlowV9FieldSpecifier] = []
            for index in range(total // _FIELD.size):
                field_type, length = _FIELD.unpack_from(body, offset)
                offset += _FIELD.size
                if length < 1:
                    raise NetFlowV9Error(
                        "FLOW_V9_FIELD_LENGTH_INVALID", "field length must be positive"
                    )
                fields.append(
                    NetFlowV9FieldSpecifier(
                        field_type,
                        length,
                        scope=index < (scope_length // _FIELD.size),
                    )
                )
            raw = body[start:offset]
            definitions.append(
                (
                    template_id,
                    NetFlowV9TemplateDefinition(
                        NetFlowV9TemplateKind.OPTIONS,
                        tuple(fields),
                        raw,
                        hashlib.sha256(raw).hexdigest(),
                    ),
                )
            )
        return tuple(definitions)

    def _install_template(
        self,
        scope: NetFlowV9ExporterScope,
        template_id: int,
        definition: NetFlowV9TemplateDefinition,
        now: float,
    ) -> tuple[NetFlowV9TemplateGeneration, NetFlowV9TemplateEvent]:
        key = NetFlowV9TemplateKey.from_scope(scope, template_id)
        previous = self._templates.get(key)
        if previous is None:
            reason = NetFlowV9TemplateReason.NEW
        elif previous.definition.kind is not definition.kind:
            reason = NetFlowV9TemplateReason.KIND_REDEFINITION
        elif previous.definition.definition_sha256 == definition.definition_sha256:
            reason = NetFlowV9TemplateReason.REFRESH
        else:
            reason = NetFlowV9TemplateReason.REDEFINITION
        generation_number = self._generation_counters.get(key, 0) + 1
        generation = NetFlowV9TemplateGeneration(key, generation_number, definition, now)
        self._generation_counters[key] = generation_number
        self._templates[key] = generation
        if len(self._templates) > self._limits.max_templates:
            self._templates.pop(key, None)
            raise NetFlowV9Error("FLOW_V9_TEMPLATE_LIMIT", "template cache limit exceeded")
        event = NetFlowV9TemplateEvent(
            key,
            generation_number,
            reason,
            previous.generation if previous is not None else None,
            definition.kind,
            definition.definition_sha256,
        )
        return generation, event

    def _decode_data_set(
        self,
        generation: NetFlowV9TemplateGeneration,
        header: NetFlowV9Header,
        flowset: NetFlowV9WireFlowSet,
        *,
        order_violation: bool,
        packet_sha256: str,
    ) -> NetFlowV9DataSet:
        record_length = generation.definition.record_length
        if record_length < 1:
            raise NetFlowV9Error("FLOW_V9_TEMPLATE_EMPTY", "template record length is zero")
        candidates: list[tuple[int, int]] = []
        for padding_length in range(4):
            payload_length = len(flowset.body) - padding_length
            if payload_length < record_length or payload_length % record_length:
                continue
            if padding_length and any(flowset.body[-padding_length:]):
                continue
            candidates.append((payload_length // record_length, padding_length))
        if not candidates:
            raise NetFlowV9Error(
                "FLOW_V9_RECORD_BOUNDARY_INVALID", "data does not fit template and padding"
            )
        if len(candidates) != 1:
            raise NetFlowV9Error(
                "FLOW_V9_RECORD_BOUNDARY_AMBIGUOUS", "multiple record/padding layouts fit"
            )
        record_count, padding_length = candidates[0]
        if record_count > self._limits.max_decoded_records_per_packet:
            raise NetFlowV9Error(
                "FLOW_V9_DECODED_RECORD_LIMIT", "decoded record count exceeds limit"
            )
        payload_end = len(flowset.body) - padding_length if padding_length else len(flowset.body)
        records: list[NetFlowV9DataRecord] = []
        for index in range(record_count):
            record_raw = flowset.body[index * record_length : (index + 1) * record_length]
            values: list[NetFlowV9FieldValue] = []
            offset = 0
            first_ms: int | None = None
            last_ms: int | None = None
            for field in generation.definition.fields:
                field_raw = record_raw[offset : offset + field.length]
                offset += field.length
                value: int | str | bytes
                if field.field_type in _IPV4_FIELDS and field.length == 4:
                    value = str(ipaddress.IPv4Address(field_raw))
                elif field.length in {1, 2, 4, 8}:
                    value = int.from_bytes(field_raw, "big")
                else:
                    value = field_raw
                if field.field_type == 22 and isinstance(value, int):
                    first_ms = value
                elif field.field_type == 21 and isinstance(value, int):
                    last_ms = value
                field_name = (
                    _SCOPE_NAMES.get(field.field_type)
                    if field.scope
                    else _FIELD_NAMES.get(field.field_type)
                )
                values.append(NetFlowV9FieldValue(field, field_name, value, field_raw))
            start_ns = self._uptime_to_time(header, first_ms) if first_ms is not None else None
            end_ns = self._uptime_to_time(header, last_ms) if last_ms is not None else None
            if start_ns is not None and end_ns is not None and start_ns > end_ns:
                raise NetFlowV9Error("FLOW_V9_TIME_ORDER_INVALID", "record starts after it ends")
            records.append(NetFlowV9DataRecord(index, tuple(values), start_ns, end_ns, record_raw))
        return NetFlowV9DataSet(
            template_key=generation.key,
            template_generation=generation.generation,
            template_kind=generation.definition.kind,
            records=tuple(records),
            padding=flowset.body[payload_end:],
            raw=flowset.raw,
            order_violation=order_violation,
            original_packet_sha256=packet_sha256,
        )

    @staticmethod
    def _uptime_to_time(header: NetFlowV9Header, uptime_ms: int) -> int:
        age_ms = (header.sys_uptime_ms - uptime_ms) & _UINT32_MASK
        value = header.export_time_ns - (age_ms * 1_000_000)
        if value < 0:
            raise NetFlowV9Error(
                "FLOW_V9_ABSOLUTE_TIME_INVALID", "uptime-derived time precedes epoch"
            )
        return value

    def _quarantine_flowset(
        self,
        key: NetFlowV9TemplateKey,
        header: NetFlowV9Header,
        flowset: NetFlowV9WireFlowSet,
        packet_sha256: str,
        now: float,
    ) -> list[NetFlowV9QuarantineEvent]:
        entry = _QuarantinedFlowSet(key, header, flowset, packet_sha256, now)
        self._quarantine.append(entry)
        events = [
            self._quarantine_event(NetFlowV9QuarantineAction.QUARANTINED, entry, "ORDER_VIOLATION")
        ]
        limits = self._limits.quarantine
        while self._quarantine and (
            sum(len(item.flowset.raw) for item in self._quarantine) > limits.max_bytes
            or len({item.packet_sha256 for item in self._quarantine}) > limits.max_datagrams
            or len(self._quarantine) > limits.max_data_flowsets
        ):
            evicted = self._quarantine.pop(0)
            events.append(
                self._quarantine_event(
                    NetFlowV9QuarantineAction.TEMPLATE_MISSING,
                    evicted,
                    "QUARANTINE_LIMIT_EVICTION",
                )
            )
        return events

    def _decode_late(
        self,
        generation: NetFlowV9TemplateGeneration,
        *,
        record_budget: int,
    ) -> tuple[list[NetFlowV9DataSet], list[NetFlowV9QuarantineEvent]]:
        decoded: list[NetFlowV9DataSet] = []
        events: list[NetFlowV9QuarantineEvent] = []
        retained: list[_QuarantinedFlowSet] = []
        for entry in self._quarantine:
            if entry.key != generation.key:
                retained.append(entry)
                continue
            data_set = self._decode_data_set(
                generation,
                entry.header,
                entry.flowset,
                order_violation=True,
                packet_sha256=entry.packet_sha256,
            )
            if len(data_set.records) > record_budget:
                raise NetFlowV9Error(
                    "FLOW_V9_DECODED_RECORD_LIMIT",
                    "late-decoded record count exceeds packet limit",
                )
            record_budget -= len(data_set.records)
            decoded.append(data_set)
            events.append(
                self._quarantine_event(
                    NetFlowV9QuarantineAction.LATE_DECODED,
                    entry,
                    "ORDER_VIOLATION_PRESERVED",
                )
            )
        self._quarantine = retained
        return decoded, events

    def _expire_quarantine(self, now: float) -> list[NetFlowV9QuarantineEvent]:
        events: list[NetFlowV9QuarantineEvent] = []
        retained: list[_QuarantinedFlowSet] = []
        for entry in self._quarantine:
            if now - entry.received_monotonic >= self._limits.quarantine.ttl_seconds:
                events.append(
                    self._quarantine_event(
                        NetFlowV9QuarantineAction.TEMPLATE_MISSING,
                        entry,
                        "QUARANTINE_TTL_EXPIRED",
                    )
                )
            else:
                retained.append(entry)
        self._quarantine = retained
        return events

    @staticmethod
    def _quarantine_event(
        action: NetFlowV9QuarantineAction,
        entry: _QuarantinedFlowSet,
        reason: str,
    ) -> NetFlowV9QuarantineEvent:
        return NetFlowV9QuarantineEvent(
            action,
            entry.key,
            entry.packet_sha256,
            hashlib.sha256(entry.flowset.raw).hexdigest(),
            reason,
        )

    def _expire_templates(self, now: float) -> list[NetFlowV9TemplateEvent]:
        events: list[NetFlowV9TemplateEvent] = []
        for key, generation in tuple(self._templates.items()):
            if now - generation.installed_monotonic < self._limits.template_ttl_seconds:
                continue
            self._templates.pop(key)
            events.append(
                NetFlowV9TemplateEvent(
                    key,
                    generation.generation,
                    NetFlowV9TemplateReason.EXPIRY,
                    generation.generation,
                    generation.definition.kind,
                    generation.definition.definition_sha256,
                )
            )
        return events

    def _expire_exporter(self, scope: NetFlowV9ExporterScope) -> list[NetFlowV9TemplateEvent]:
        events: list[NetFlowV9TemplateEvent] = []
        for key, generation in tuple(self._templates.items()):
            if key != NetFlowV9TemplateKey.from_scope(scope, key.template_id):
                continue
            self._templates.pop(key)
            events.append(
                NetFlowV9TemplateEvent(
                    key,
                    generation.generation,
                    NetFlowV9TemplateReason.EXPORTER_REBOOT,
                    generation.generation,
                    generation.definition.kind,
                    generation.definition.definition_sha256,
                )
            )
        return events

    def _expire_exporter_quarantine(
        self,
        scope: NetFlowV9ExporterScope,
    ) -> list[NetFlowV9QuarantineEvent]:
        events: list[NetFlowV9QuarantineEvent] = []
        retained: list[_QuarantinedFlowSet] = []
        for entry in self._quarantine:
            if entry.key == NetFlowV9TemplateKey.from_scope(scope, entry.key.template_id):
                events.append(
                    self._quarantine_event(
                        NetFlowV9QuarantineAction.TEMPLATE_MISSING,
                        entry,
                        "EXPORTER_REBOOT",
                    )
                )
            else:
                retained.append(entry)
        self._quarantine = retained
        return events


@dataclass(frozen=True, slots=True)
class NetFlowV9CollectorStats:
    datagrams_received: int
    packets_processed: int
    records_decoded: int
    parse_errors: int
    event_notifications_dropped: int


class NetFlowV9Collector:
    """Loopback UDP v9 collector with bounded event delivery."""

    def __init__(
        self,
        listener_instance: str,
        *,
        processor: NetFlowV9Processor | None = None,
        event_queue_size: int = 200,
    ) -> None:
        if not listener_instance.strip():
            raise ValueError("listener_instance must not be blank")
        if event_queue_size < 1:
            raise ValueError("event_queue_size must be positive")
        self._listener_instance = listener_instance
        self._processor = processor or NetFlowV9Processor()
        self._events: asyncio.Queue[NetFlowV9ProcessResult] = asyncio.Queue(
            maxsize=event_queue_size
        )
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._datagrams_received = 0
        self._packets_processed = 0
        self._records_decoded = 0
        self._parse_errors = 0
        self._event_notifications_dropped = 0
        self._last_error: NetFlowV9Error | None = None

    @classmethod
    async def start(
        cls,
        listener_instance: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        processor: NetFlowV9Processor | None = None,
        event_queue_size: int = 200,
    ) -> NetFlowV9Collector:
        address = ipaddress.ip_address(host)
        if address.version != 4 or address.is_multicast:
            raise ValueError("NetFlow v9 collector host must be an IPv4 unicast address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        collector = cls(listener_instance, processor=processor, event_queue_size=event_queue_size)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _CollectorProtocol(collector),
            local_addr=(host, port),
        )
        collector._transport = transport
        return collector

    @property
    def local_address(self) -> tuple[str, int]:
        if self._transport is None:
            raise RuntimeError("NetFlow v9 collector is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> NetFlowV9CollectorStats:
        return NetFlowV9CollectorStats(
            self._datagrams_received,
            self._packets_processed,
            self._records_decoded,
            self._parse_errors,
            self._event_notifications_dropped,
        )

    @property
    def last_error(self) -> NetFlowV9Error | None:
        return self._last_error

    async def receive(self, *, timeout_seconds: float = 1.0) -> NetFlowV9ProcessResult:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        return await asyncio.wait_for(self._events.get(), timeout_seconds)

    async def close(self) -> None:
        if self._transport is None:
            return
        self._transport.close()
        await self._closed.wait()
        self._transport = None

    def _datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        self._datagrams_received += 1
        host, port = self.local_address
        try:
            result = self._processor.process_datagram(
                data,
                listener_instance=self._listener_instance,
                exporter_source_address=str(address[0]),
                exporter_source_port_or_session=int(address[1]),
                collector_destination_address=host,
                collector_destination_port=port,
            )
        except NetFlowV9Error as cause:
            self._parse_errors += 1
            self._last_error = cause
            return
        self._packets_processed += 1
        self._records_decoded += sum(len(data_set.records) for data_set in result.data_sets)
        try:
            self._events.put_nowait(result)
        except asyncio.QueueFull:
            self._event_notifications_dropped += 1

    def _connection_lost(self) -> None:
        self._closed.set()


class _CollectorProtocol(asyncio.DatagramProtocol):
    def __init__(self, collector: NetFlowV9Collector) -> None:
        self._collector = collector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._collector._datagram_received(data, addr)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._collector._connection_lost()
