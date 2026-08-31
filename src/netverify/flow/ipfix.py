"""RFC 7011 IPFIX decoder, template state and loopback UDP collector."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

_HEADER = struct.Struct("!HHIII")
_SET_HEADER = struct.Struct("!HH")
_TEMPLATE_HEADER = struct.Struct("!HH")
_FIELD = struct.Struct("!HH")
_PEN = struct.Struct("!I")
_UINT32_MASK = (1 << 32) - 1
_VARIABLE_LENGTH = 65_535
_MAX_MESSAGE_BYTES = 65_535


class IpfixError(ValueError):
    """A stable IPFIX wire or state error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class IpfixTemplateKind(str, Enum):
    DATA = "DATA"
    OPTIONS = "OPTIONS"


class IpfixTemplateReason(str, Enum):
    NEW = "NEW"
    REFRESH = "REFRESH"
    REDEFINITION = "REDEFINITION"
    KIND_REDEFINITION = "KIND_REDEFINITION"
    WITHDRAWAL = "WITHDRAWAL"
    EXPIRY = "EXPIRY"
    EXPORTER_REBOOT = "EXPORTER_REBOOT"


class IpfixSequenceClassification(str, Enum):
    INITIAL = "INITIAL"
    CONTIGUOUS = "CONTIGUOUS"
    WRAP = "WRAP"
    GAP = "GAP"
    DUPLICATE = "DUPLICATE"
    RESET = "RESET"
    UNVERIFIABLE = "UNVERIFIABLE"


class IpfixQuarantineAction(str, Enum):
    QUARANTINED = "QUARANTINED"
    LATE_DECODED = "LATE_DECODED"
    TEMPLATE_MISSING = "TEMPLATE_MISSING"


@dataclass(frozen=True, slots=True)
class IpfixHeader:
    version: int
    length: int
    export_time_seconds: int
    sequence_number: int
    observation_domain_id: int

    @property
    def export_time_ns(self) -> int:
        return self.export_time_seconds * 1_000_000_000


@dataclass(frozen=True, slots=True)
class IpfixWireSet:
    set_id: int
    length: int
    body: bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class IpfixWireMessage:
    header: IpfixHeader
    sets: tuple[IpfixWireSet, ...]
    raw: bytes
    raw_sha256: str


class IpfixParser:
    """Parse one exact IPFIX message and bounded Set boundaries."""

    def parse(self, data: bytes | bytearray | memoryview) -> IpfixWireMessage:
        raw = bytes(data)
        if len(raw) < _HEADER.size:
            raise IpfixError("IPFIX_HEADER_TRUNCATED", "message is shorter than 16 bytes")
        if len(raw) > _MAX_MESSAGE_BYTES:
            raise IpfixError("IPFIX_MESSAGE_TOO_LARGE", "message exceeds 65,535 bytes")
        version, declared_length, export_time, sequence, domain_id = _HEADER.unpack_from(raw)
        if version != 10:
            raise IpfixError("IPFIX_VERSION_UNSUPPORTED", f"expected version 10, got {version}")
        if declared_length != len(raw):
            raise IpfixError(
                "IPFIX_MESSAGE_LENGTH_MISMATCH",
                f"header declares {declared_length} bytes, got {len(raw)}",
            )
        sets: list[IpfixWireSet] = []
        offset = _HEADER.size
        while offset < len(raw):
            if len(raw) - offset < _SET_HEADER.size:
                raise IpfixError("IPFIX_SET_HEADER_TRUNCATED", "incomplete Set header")
            set_id, set_length = _SET_HEADER.unpack_from(raw, offset)
            if set_id in {0, 1} or 4 <= set_id <= 255:
                raise IpfixError("IPFIX_SET_ID_RESERVED", f"Set ID {set_id} is reserved")
            if set_length < _SET_HEADER.size:
                raise IpfixError("IPFIX_SET_LENGTH_INVALID", "Set length is less than 4")
            end = offset + set_length
            if end > len(raw):
                raise IpfixError("IPFIX_SET_TRUNCATED", "Set exceeds message length")
            set_raw = raw[offset:end]
            sets.append(IpfixWireSet(set_id, set_length, set_raw[4:], set_raw))
            offset = end
        return IpfixWireMessage(
            IpfixHeader(10, declared_length, export_time, sequence, domain_id),
            tuple(sets),
            raw,
            hashlib.sha256(raw).hexdigest(),
        )


@dataclass(frozen=True, slots=True)
class IpfixExporterScope:
    listener_instance: str
    wire_version: int
    transport_protocol: str
    exporter_source_address: str
    exporter_source_port_or_session: int | str
    collector_destination_address: str
    collector_destination_port: int
    observation_domain_id: int


@dataclass(frozen=True, slots=True)
class IpfixTemplateKey:
    listener_instance: str
    wire_version: int
    transport_protocol: str
    exporter_source_address: str
    exporter_source_port_or_session: int | str
    collector_destination_address: str
    collector_destination_port: int
    observation_domain_id: int
    template_id: int

    @classmethod
    def from_scope(cls, scope: IpfixExporterScope, template_id: int) -> IpfixTemplateKey:
        return cls(
            scope.listener_instance,
            scope.wire_version,
            scope.transport_protocol,
            scope.exporter_source_address,
            scope.exporter_source_port_or_session,
            scope.collector_destination_address,
            scope.collector_destination_port,
            scope.observation_domain_id,
            template_id,
        )


_CANONICAL_LENGTHS = {
    1: 8,
    2: 8,
    4: 1,
    5: 1,
    6: 2,
    7: 2,
    8: 4,
    9: 1,
    10: 4,
    11: 2,
    12: 4,
    13: 1,
    14: 4,
    15: 4,
    16: 4,
    17: 4,
    21: 4,
    22: 4,
    34: 4,
    35: 1,
    150: 4,
    151: 4,
    152: 8,
    153: 8,
}
_FIELD_NAMES = {
    1: "octetDeltaCount",
    2: "packetDeltaCount",
    4: "protocolIdentifier",
    5: "ipClassOfService",
    6: "tcpControlBits",
    7: "sourceTransportPort",
    8: "sourceIPv4Address",
    9: "sourceIPv4PrefixLength",
    10: "ingressInterface",
    11: "destinationTransportPort",
    12: "destinationIPv4Address",
    13: "destinationIPv4PrefixLength",
    14: "egressInterface",
    15: "ipNextHopIPv4Address",
    16: "bgpSourceAsNumber",
    17: "bgpDestinationAsNumber",
    21: "flowEndSysUpTime",
    22: "flowStartSysUpTime",
    34: "samplingInterval",
    35: "samplingAlgorithm",
    150: "flowStartSeconds",
    151: "flowEndSeconds",
    152: "flowStartMilliseconds",
    153: "flowEndMilliseconds",
}
_IPV4_FIELDS = {8, 12, 15}
_REDUCED_SIZE_ALLOWED = {1, 2, 4, 5, 6, 7, 9, 10, 11, 13, 14, 16, 17, 21, 22, 34, 35}


@dataclass(frozen=True, slots=True)
class IpfixFieldSpecifier:
    element_id: int
    length: int
    enterprise_number: int | None
    scope: bool
    raw: bytes
    reduced_size: bool

    @property
    def variable_length(self) -> bool:
        return self.length == _VARIABLE_LENGTH


@dataclass(frozen=True, slots=True)
class IpfixTemplateDefinition:
    kind: IpfixTemplateKind
    fields: tuple[IpfixFieldSpecifier, ...]
    raw: bytes
    definition_sha256: str

    @property
    def minimum_record_length(self) -> int:
        return sum(1 if field.variable_length else field.length for field in self.fields)


@dataclass(frozen=True, slots=True)
class IpfixTemplateGeneration:
    key: IpfixTemplateKey
    generation: int
    definition: IpfixTemplateDefinition
    installed_monotonic: float


@dataclass(frozen=True, slots=True)
class IpfixTemplateEvent:
    key: IpfixTemplateKey
    generation: int
    reason: IpfixTemplateReason
    previous_generation: int | None
    kind: IpfixTemplateKind
    definition_sha256: str


@dataclass(frozen=True, slots=True)
class IpfixSequenceEvent:
    exporter: IpfixExporterScope
    classification: IpfixSequenceClassification
    previous_sequence: int | None
    previous_data_record_count: int | None
    expected_sequence: int | None
    observed_sequence: int

    @property
    def exporter_rebooted(self) -> bool:
        return self.classification is IpfixSequenceClassification.RESET


class IpfixSequenceLedger:
    """Track the sequence of Data Records preceding each IPFIX message."""

    def __init__(self) -> None:
        self._previous: dict[IpfixExporterScope, tuple[int, int | None]] = {}

    def observe(self, exporter: IpfixExporterScope, *, sequence: int) -> IpfixSequenceEvent:
        prior = self._previous.get(exporter)
        self._previous[exporter] = (sequence, None)
        if prior is None:
            return IpfixSequenceEvent(
                exporter,
                IpfixSequenceClassification.INITIAL,
                None,
                None,
                None,
                sequence,
            )
        previous_sequence, previous_count = prior
        if previous_count is None:
            classification = (
                IpfixSequenceClassification.RESET
                if sequence == 0 and previous_sequence < 0xF0000000
                else IpfixSequenceClassification.UNVERIFIABLE
            )
            return IpfixSequenceEvent(
                exporter,
                classification,
                previous_sequence,
                None,
                None,
                sequence,
            )
        expected = (previous_sequence + previous_count) & _UINT32_MASK
        if sequence == expected:
            classification = (
                IpfixSequenceClassification.WRAP
                if expected < previous_sequence
                else IpfixSequenceClassification.CONTIGUOUS
            )
        elif sequence == previous_sequence:
            classification = IpfixSequenceClassification.DUPLICATE
        elif sequence == 0 and previous_sequence < 0xF0000000:
            classification = IpfixSequenceClassification.RESET
        else:
            classification = IpfixSequenceClassification.GAP
        return IpfixSequenceEvent(
            exporter,
            classification,
            previous_sequence,
            previous_count,
            expected,
            sequence,
        )

    def commit_data_record_count(
        self,
        exporter: IpfixExporterScope,
        *,
        sequence: int,
        data_record_count: int | None,
    ) -> None:
        if self._previous.get(exporter, (None, None))[0] != sequence:
            raise RuntimeError("IPFIX sequence ledger changed before count commit")
        self._previous[exporter] = (sequence, data_record_count)

    def _snapshot(self) -> dict[IpfixExporterScope, tuple[int, int | None]]:
        return dict(self._previous)

    def _restore(self, state: dict[IpfixExporterScope, tuple[int, int | None]]) -> None:
        self._previous = state


@dataclass(frozen=True, slots=True)
class IpfixFieldValue:
    specifier: IpfixFieldSpecifier
    name: str | None
    value: int | str | bytes
    raw: bytes
    length_prefix_raw: bytes


@dataclass(frozen=True, slots=True)
class IpfixDataRecord:
    index: int
    fields: tuple[IpfixFieldValue, ...]
    start_time_ns: int | None
    end_time_ns: int | None
    raw: bytes


@dataclass(frozen=True, slots=True)
class IpfixDataSet:
    template_key: IpfixTemplateKey
    template_generation: int
    template_kind: IpfixTemplateKind
    records: tuple[IpfixDataRecord, ...]
    sampling_metadata: tuple[tuple[str, int | bytes], ...]
    padding: bytes
    raw: bytes
    order_violation: bool
    original_message_sha256: str


@dataclass(frozen=True, slots=True)
class IpfixQuarantineEvent:
    action: IpfixQuarantineAction
    template_key: IpfixTemplateKey
    original_message_sha256: str
    raw_set_sha256: str
    reason: str


@dataclass(frozen=True, slots=True)
class IpfixQuarantineLimits:
    max_bytes: int = 1_048_576
    max_messages: int = 256
    max_data_sets: int = 1_024
    ttl_seconds: float = 30.0

    def __post_init__(self) -> None:
        if self.max_bytes < 1 or self.max_messages < 1 or self.max_data_sets < 1:
            raise ValueError("quarantine bounds must be positive")
        if self.ttl_seconds <= 0:
            raise ValueError("quarantine ttl_seconds must be positive")


@dataclass(frozen=True, slots=True)
class IpfixTransportPolicy:
    approved_withdrawal_transports: frozenset[str] = frozenset()
    reliable_transports: frozenset[str] = frozenset({"TCP", "SCTP"})

    def __post_init__(self) -> None:
        approved = frozenset(value.upper() for value in self.approved_withdrawal_transports)
        reliable = frozenset(value.upper() for value in self.reliable_transports)
        if "UDP" in approved:
            raise ValueError("IPFIX/UDP withdrawal cannot be approved")
        if not approved <= reliable:
            raise ValueError("withdrawal approval requires a reliable transport")
        object.__setattr__(self, "approved_withdrawal_transports", approved)
        object.__setattr__(self, "reliable_transports", reliable)

    def is_reliable(self, transport_protocol: str) -> bool:
        return transport_protocol.upper() in self.reliable_transports

    def allows_withdrawal(self, transport_protocol: str) -> bool:
        protocol = transport_protocol.upper()
        return protocol != "UDP" and protocol in self.approved_withdrawal_transports


@dataclass(frozen=True, slots=True)
class IpfixProcessorLimits:
    max_templates: int = 4_096
    udp_template_ttl_seconds: float = 1_800.0
    max_decoded_records_per_message: int = 10_000
    max_variable_field_bytes: int = 65_535
    quarantine: IpfixQuarantineLimits = IpfixQuarantineLimits()

    def __post_init__(self) -> None:
        if self.max_templates < 1 or self.max_decoded_records_per_message < 1:
            raise ValueError("template and decoded-record limits must be positive")
        if self.udp_template_ttl_seconds <= 0 or self.max_variable_field_bytes < 1:
            raise ValueError("template TTL and variable-field limit must be positive")


@dataclass(frozen=True, slots=True)
class IpfixProcessResult:
    message: IpfixWireMessage
    exporter: IpfixExporterScope
    sequence: IpfixSequenceEvent
    data_record_count: int | None
    template_events: tuple[IpfixTemplateEvent, ...]
    data_sets: tuple[IpfixDataSet, ...]
    quarantine_events: tuple[IpfixQuarantineEvent, ...]


@dataclass(frozen=True, slots=True)
class _ParsedTemplateRecord:
    template_id: int
    kind: IpfixTemplateKind
    definition: IpfixTemplateDefinition | None
    withdraw_all: bool = False


@dataclass(slots=True)
class _QuarantinedSet:
    key: IpfixTemplateKey
    header: IpfixHeader
    wire_set: IpfixWireSet
    message_sha256: str
    received_monotonic: float


class _CandidateInvalid(Exception):
    pass


class IpfixProcessor:
    """Independent IPFIX state; it intentionally shares no v9 cache or ledger."""

    def __init__(
        self,
        *,
        parser: IpfixParser | None = None,
        limits: IpfixProcessorLimits | None = None,
        transport_policy: IpfixTransportPolicy | None = None,
        clock_seconds: Callable[[], float] = time.monotonic,
    ) -> None:
        self._parser = parser or IpfixParser()
        self._limits = limits or IpfixProcessorLimits()
        self._transport_policy = transport_policy or IpfixTransportPolicy()
        self._clock_seconds = clock_seconds
        self._sequence = IpfixSequenceLedger()
        self._templates: dict[IpfixTemplateKey, IpfixTemplateGeneration] = {}
        self._generation_counters: dict[IpfixTemplateKey, int] = {}
        self._quarantine: list[_QuarantinedSet] = []

    def process_message(
        self,
        data: bytes,
        *,
        listener_instance: str,
        exporter_source_address: str,
        exporter_source_port_or_session: int | str,
        collector_destination_address: str,
        collector_destination_port: int,
        transport_protocol: str = "UDP",
    ) -> IpfixProcessResult:
        message = self._parser.parse(data)
        protocol = transport_protocol.upper()
        scope = IpfixExporterScope(
            listener_instance,
            10,
            protocol,
            exporter_source_address,
            exporter_source_port_or_session,
            collector_destination_address,
            collector_destination_port,
            message.header.observation_domain_id,
        )
        template_snapshot = dict(self._templates)
        counter_snapshot = dict(self._generation_counters)
        quarantine_snapshot = list(self._quarantine)
        sequence_snapshot = self._sequence._snapshot()
        try:
            return self._process_message(message, scope)
        except Exception:
            self._templates = template_snapshot
            self._generation_counters = counter_snapshot
            self._quarantine = quarantine_snapshot
            self._sequence._restore(sequence_snapshot)
            raise

    def _process_message(
        self,
        message: IpfixWireMessage,
        scope: IpfixExporterScope,
    ) -> IpfixProcessResult:
        now = self._clock_seconds()
        template_events = self._expire_templates(now)
        quarantine_events = self._expire_quarantine(now)
        sequence = self._sequence.observe(scope, sequence=message.header.sequence_number)
        if sequence.exporter_rebooted:
            template_events.extend(self._expire_exporter(scope))
            quarantine_events.extend(self._expire_exporter_quarantine(scope, "EXPORTER_REBOOT"))

        data_sets: list[IpfixDataSet] = []
        current_record_count = 0
        current_count_known = True
        decoded_budget = self._limits.max_decoded_records_per_message
        for wire_set in message.sets:
            if wire_set.set_id == 2:
                for parsed in self._parse_template_set(wire_set):
                    if parsed.definition is None:
                        events, missing = self._withdraw(scope, parsed)
                        template_events.extend(events)
                        quarantine_events.extend(missing)
                        continue
                    generation, event = self._install_template(
                        scope, parsed.template_id, parsed.definition, now
                    )
                    template_events.append(event)
                    late, late_events = self._decode_late(generation, record_budget=decoded_budget)
                    decoded_budget -= sum(len(item.records) for item in late)
                    data_sets.extend(late)
                    quarantine_events.extend(late_events)
            elif wire_set.set_id == 3:
                for parsed in self._parse_options_template_set(wire_set):
                    if parsed.definition is None:
                        events, missing = self._withdraw(scope, parsed)
                        template_events.extend(events)
                        quarantine_events.extend(missing)
                        continue
                    generation, event = self._install_template(
                        scope, parsed.template_id, parsed.definition, now
                    )
                    template_events.append(event)
                    late, late_events = self._decode_late(generation, record_budget=decoded_budget)
                    decoded_budget -= sum(len(item.records) for item in late)
                    data_sets.extend(late)
                    quarantine_events.extend(late_events)
            else:
                key = IpfixTemplateKey.from_scope(scope, wire_set.set_id)
                generation = self._templates.get(key)
                if generation is None:
                    current_count_known = False
                    quarantine_events.extend(
                        self._quarantine_set(key, message.header, wire_set, message.raw_sha256, now)
                    )
                    continue
                decoded = self._decode_data_set(
                    generation,
                    message.header,
                    wire_set,
                    order_violation=False,
                    message_sha256=message.raw_sha256,
                    record_budget=decoded_budget,
                )
                decoded_budget -= len(decoded.records)
                current_record_count += len(decoded.records)
                data_sets.append(decoded)

        committed_count = current_record_count if current_count_known else None
        self._sequence.commit_data_record_count(
            scope,
            sequence=message.header.sequence_number,
            data_record_count=committed_count,
        )
        return IpfixProcessResult(
            message,
            scope,
            sequence,
            committed_count,
            tuple(template_events),
            tuple(data_sets),
            tuple(quarantine_events),
        )

    @classmethod
    def _parse_template_set(cls, wire_set: IpfixWireSet) -> tuple[_ParsedTemplateRecord, ...]:
        body = wire_set.body
        offset = 0
        parsed: list[_ParsedTemplateRecord] = []
        while offset < len(body):
            remaining = body[offset:]
            if len(remaining) <= 3 and not any(remaining):
                break
            if len(remaining) < _TEMPLATE_HEADER.size:
                raise IpfixError("IPFIX_TEMPLATE_TRUNCATED", "incomplete Template Record")
            start = offset
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += 4
            if field_count == 0:
                if template_id != 2 and template_id < 256:
                    raise IpfixError(
                        "IPFIX_TEMPLATE_ID_INVALID", "withdrawal Template ID is invalid"
                    )
                parsed.append(
                    _ParsedTemplateRecord(
                        template_id, IpfixTemplateKind.DATA, None, template_id == 2
                    )
                )
                continue
            if template_id < 256:
                raise IpfixError("IPFIX_TEMPLATE_ID_INVALID", "Template ID must be at least 256")
            fields, offset = cls._parse_fields(body, offset, field_count, scope_count=0)
            raw = body[start:offset]
            parsed.append(
                _ParsedTemplateRecord(
                    template_id,
                    IpfixTemplateKind.DATA,
                    IpfixTemplateDefinition(
                        IpfixTemplateKind.DATA,
                        fields,
                        raw,
                        hashlib.sha256(raw).hexdigest(),
                    ),
                )
            )
        return tuple(parsed)

    @classmethod
    def _parse_options_template_set(
        cls, wire_set: IpfixWireSet
    ) -> tuple[_ParsedTemplateRecord, ...]:
        body = wire_set.body
        offset = 0
        parsed: list[_ParsedTemplateRecord] = []
        while offset < len(body):
            remaining = body[offset:]
            if len(remaining) <= 3 and not any(remaining):
                break
            if len(remaining) < _TEMPLATE_HEADER.size:
                raise IpfixError(
                    "IPFIX_OPTIONS_TEMPLATE_TRUNCATED", "incomplete Options Template Record"
                )
            start = offset
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += 4
            if field_count == 0:
                if template_id != 3 and template_id < 256:
                    raise IpfixError(
                        "IPFIX_TEMPLATE_ID_INVALID", "withdrawal Template ID is invalid"
                    )
                parsed.append(
                    _ParsedTemplateRecord(
                        template_id, IpfixTemplateKind.OPTIONS, None, template_id == 3
                    )
                )
                continue
            if len(body) - offset < 2:
                raise IpfixError("IPFIX_OPTIONS_TEMPLATE_TRUNCATED", "scope count is incomplete")
            scope_count = int.from_bytes(body[offset : offset + 2], "big")
            offset += 2
            if template_id < 256:
                raise IpfixError("IPFIX_TEMPLATE_ID_INVALID", "Template ID must be at least 256")
            if scope_count < 1 or scope_count > field_count:
                raise IpfixError(
                    "IPFIX_OPTIONS_SCOPE_COUNT_INVALID", "scope count is outside field count"
                )
            fields, offset = cls._parse_fields(body, offset, field_count, scope_count=scope_count)
            raw = body[start:offset]
            parsed.append(
                _ParsedTemplateRecord(
                    template_id,
                    IpfixTemplateKind.OPTIONS,
                    IpfixTemplateDefinition(
                        IpfixTemplateKind.OPTIONS,
                        fields,
                        raw,
                        hashlib.sha256(raw).hexdigest(),
                    ),
                )
            )
        return tuple(parsed)

    @staticmethod
    def _parse_fields(
        body: bytes,
        offset: int,
        field_count: int,
        *,
        scope_count: int,
    ) -> tuple[tuple[IpfixFieldSpecifier, ...], int]:
        fields: list[IpfixFieldSpecifier] = []
        for index in range(field_count):
            start = offset
            if len(body) - offset < _FIELD.size:
                raise IpfixError("IPFIX_TEMPLATE_FIELDS_TRUNCATED", "field specifier is incomplete")
            raw_id, length = _FIELD.unpack_from(body, offset)
            offset += 4
            enterprise = bool(raw_id & 0x8000)
            element_id = raw_id & 0x7FFF
            pen: int | None = None
            if enterprise:
                if len(body) - offset < _PEN.size:
                    raise IpfixError("IPFIX_ENTERPRISE_NUMBER_TRUNCATED", "PEN is incomplete")
                pen = _PEN.unpack_from(body, offset)[0]
                offset += 4
            if length == 0:
                raise IpfixError("IPFIX_FIELD_LENGTH_INVALID", "field length must not be zero")
            canonical = _CANONICAL_LENGTHS.get(element_id) if pen is None else None
            if canonical is not None and (length == _VARIABLE_LENGTH or length > canonical):
                raise IpfixError(
                    "IPFIX_FIELD_LENGTH_INVALID",
                    f"Information Element {element_id} exceeds its canonical fixed length",
                )
            reduced = canonical is not None and length != _VARIABLE_LENGTH and length < canonical
            if reduced and element_id not in _REDUCED_SIZE_ALLOWED:
                raise IpfixError(
                    "IPFIX_REDUCED_SIZE_INVALID",
                    f"Information Element {element_id} does not permit reduced-size encoding",
                )
            fields.append(
                IpfixFieldSpecifier(
                    element_id,
                    length,
                    pen,
                    index < scope_count,
                    body[start:offset],
                    reduced,
                )
            )
        return tuple(fields), offset

    def _install_template(
        self,
        scope: IpfixExporterScope,
        template_id: int,
        definition: IpfixTemplateDefinition,
        now: float,
    ) -> tuple[IpfixTemplateGeneration, IpfixTemplateEvent]:
        key = IpfixTemplateKey.from_scope(scope, template_id)
        previous = self._templates.get(key)
        if previous is None:
            reason = IpfixTemplateReason.NEW
        elif previous.definition.definition_sha256 == definition.definition_sha256:
            reason = IpfixTemplateReason.REFRESH
        elif self._transport_policy.is_reliable(scope.transport_protocol):
            raise IpfixError(
                "IPFIX_REDEFINITION_AMBIGUOUS",
                "reliable transport requires a valid withdrawal before differing redefinition",
            )
        elif previous.definition.kind is not definition.kind:
            reason = IpfixTemplateReason.KIND_REDEFINITION
        else:
            reason = IpfixTemplateReason.REDEFINITION
        generation_number = self._generation_counters.get(key, 0) + 1
        generation = IpfixTemplateGeneration(key, generation_number, definition, now)
        self._generation_counters[key] = generation_number
        self._templates[key] = generation
        if len(self._templates) > self._limits.max_templates:
            raise IpfixError("IPFIX_TEMPLATE_LIMIT", "template cache limit exceeded")
        return generation, IpfixTemplateEvent(
            key,
            generation_number,
            reason,
            previous.generation if previous else None,
            definition.kind,
            definition.definition_sha256,
        )

    def _withdraw(
        self,
        scope: IpfixExporterScope,
        parsed: _ParsedTemplateRecord,
    ) -> tuple[list[IpfixTemplateEvent], list[IpfixQuarantineEvent]]:
        if not self._transport_policy.allows_withdrawal(scope.transport_protocol):
            raise IpfixError(
                "IPFIX_WITHDRAWAL_UNSUPPORTED",
                "withdrawal is not approved for this transport",
            )
        events: list[IpfixTemplateEvent] = []
        target_keys: list[IpfixTemplateKey] = []
        if parsed.withdraw_all:
            for key, generation in self._templates.items():
                if (
                    self._key_matches_scope(key, scope)
                    and generation.definition.kind is parsed.kind
                ):
                    target_keys.append(key)
        else:
            key = IpfixTemplateKey.from_scope(scope, parsed.template_id)
            generation = self._templates.get(key)
            if generation is not None and generation.definition.kind is parsed.kind:
                target_keys.append(key)
        for key in target_keys:
            generation = self._templates.pop(key)
            events.append(
                IpfixTemplateEvent(
                    key,
                    generation.generation,
                    IpfixTemplateReason.WITHDRAWAL,
                    generation.generation,
                    generation.definition.kind,
                    generation.definition.definition_sha256,
                )
            )
        missing = self._expire_quarantine_keys(
            scope,
            None if parsed.withdraw_all else parsed.template_id,
            "TEMPLATE_WITHDRAWN",
        )
        return events, missing

    def _decode_data_set(
        self,
        generation: IpfixTemplateGeneration,
        header: IpfixHeader,
        wire_set: IpfixWireSet,
        *,
        order_violation: bool,
        message_sha256: str,
        record_budget: int,
    ) -> IpfixDataSet:
        minimum = generation.definition.minimum_record_length
        if minimum < 1:
            raise IpfixError("IPFIX_TEMPLATE_EMPTY", "template has no encoded record width")
        candidates: list[tuple[tuple[IpfixDataRecord, ...], int]] = []
        for padding_length in range(4):
            if padding_length >= minimum:
                continue
            if padding_length and any(wire_set.body[-padding_length:]):
                continue
            payload_end = (
                len(wire_set.body) - padding_length if padding_length else len(wire_set.body)
            )
            payload = wire_set.body[:payload_end]
            if not payload:
                continue
            try:
                records = self._parse_records(
                    payload,
                    generation.definition,
                    header,
                    record_budget=record_budget,
                )
            except _CandidateInvalid:
                continue
            candidates.append((records, padding_length))
        if not candidates:
            raise IpfixError(
                "IPFIX_RECORD_BOUNDARY_INVALID", "data does not fit template and padding"
            )
        if len(candidates) != 1:
            raise IpfixError(
                "IPFIX_RECORD_BOUNDARY_AMBIGUOUS", "multiple record/padding layouts fit"
            )
        records, padding_length = candidates[0]
        sampling: list[tuple[str, int | bytes]] = []
        for record in records:
            for field in record.fields:
                if field.specifier.enterprise_number is None and field.specifier.element_id in {
                    34,
                    35,
                }:
                    value = field.value if isinstance(field.value, int | bytes) else field.raw
                    sampling.append((field.name or str(field.specifier.element_id), value))
        payload_end = len(wire_set.body) - padding_length if padding_length else len(wire_set.body)
        return IpfixDataSet(
            generation.key,
            generation.generation,
            generation.definition.kind,
            records,
            tuple(sampling),
            wire_set.body[payload_end:],
            wire_set.raw,
            order_violation,
            message_sha256,
        )

    def _parse_records(
        self,
        payload: bytes,
        definition: IpfixTemplateDefinition,
        header: IpfixHeader,
        *,
        record_budget: int,
    ) -> tuple[IpfixDataRecord, ...]:
        records: list[IpfixDataRecord] = []
        offset = 0
        while offset < len(payload):
            if len(records) >= record_budget:
                raise IpfixError("IPFIX_DECODED_RECORD_LIMIT", "decoded record count exceeds limit")
            start = offset
            values: list[IpfixFieldValue] = []
            start_ns: int | None = None
            end_ns: int | None = None
            for field in definition.fields:
                prefix = b""
                field_length = field.length
                if field.variable_length:
                    if offset >= len(payload):
                        raise _CandidateInvalid
                    first = payload[offset]
                    offset += 1
                    prefix = bytes((first,))
                    if first < 255:
                        field_length = first
                    else:
                        if len(payload) - offset < 2:
                            raise _CandidateInvalid
                        field_length = int.from_bytes(payload[offset : offset + 2], "big")
                        prefix += payload[offset : offset + 2]
                        offset += 2
                    if field_length > self._limits.max_variable_field_bytes:
                        raise IpfixError(
                            "IPFIX_VARIABLE_FIELD_LIMIT", "variable field exceeds limit"
                        )
                if len(payload) - offset < field_length:
                    raise _CandidateInvalid
                field_raw = payload[offset : offset + field_length]
                offset += field_length
                value = self._decode_field_value(field, field_raw)
                name = (
                    _FIELD_NAMES.get(field.element_id) if field.enterprise_number is None else None
                )
                values.append(IpfixFieldValue(field, name, value, field_raw, prefix))
                if field.enterprise_number is None:
                    if field.element_id == 150 and isinstance(value, int):
                        start_ns = value * 1_000_000_000
                    elif field.element_id == 151 and isinstance(value, int):
                        end_ns = value * 1_000_000_000
                    elif field.element_id == 152 and isinstance(value, int):
                        start_ns = value * 1_000_000
                    elif field.element_id == 153 and isinstance(value, int):
                        end_ns = value * 1_000_000
            if offset == start:
                raise _CandidateInvalid
            if start_ns is not None and end_ns is not None and start_ns > end_ns:
                raise IpfixError("IPFIX_TIME_ORDER_INVALID", "record starts after it ends")
            records.append(
                IpfixDataRecord(
                    len(records), tuple(values), start_ns, end_ns, payload[start:offset]
                )
            )
        return tuple(records)

    @staticmethod
    def _decode_field_value(field: IpfixFieldSpecifier, raw: bytes) -> int | str | bytes:
        if field.enterprise_number is None and field.element_id in _IPV4_FIELDS and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if field.enterprise_number is None and field.element_id in _FIELD_NAMES and len(raw) <= 8:
            return int.from_bytes(raw, "big")
        return raw

    def _quarantine_set(
        self,
        key: IpfixTemplateKey,
        header: IpfixHeader,
        wire_set: IpfixWireSet,
        message_sha256: str,
        now: float,
    ) -> list[IpfixQuarantineEvent]:
        entry = _QuarantinedSet(key, header, wire_set, message_sha256, now)
        self._quarantine.append(entry)
        events = [
            self._quarantine_event(IpfixQuarantineAction.QUARANTINED, entry, "ORDER_VIOLATION")
        ]
        limits = self._limits.quarantine
        while self._quarantine and (
            sum(len(item.wire_set.raw) for item in self._quarantine) > limits.max_bytes
            or len({item.message_sha256 for item in self._quarantine}) > limits.max_messages
            or len(self._quarantine) > limits.max_data_sets
        ):
            evicted = self._quarantine.pop(0)
            events.append(
                self._quarantine_event(
                    IpfixQuarantineAction.TEMPLATE_MISSING,
                    evicted,
                    "QUARANTINE_LIMIT_EVICTION",
                )
            )
        return events

    def _decode_late(
        self,
        generation: IpfixTemplateGeneration,
        *,
        record_budget: int,
    ) -> tuple[list[IpfixDataSet], list[IpfixQuarantineEvent]]:
        decoded: list[IpfixDataSet] = []
        events: list[IpfixQuarantineEvent] = []
        retained: list[_QuarantinedSet] = []
        for entry in self._quarantine:
            if entry.key != generation.key:
                retained.append(entry)
                continue
            data_set = self._decode_data_set(
                generation,
                entry.header,
                entry.wire_set,
                order_violation=True,
                message_sha256=entry.message_sha256,
                record_budget=record_budget,
            )
            record_budget -= len(data_set.records)
            decoded.append(data_set)
            events.append(
                self._quarantine_event(
                    IpfixQuarantineAction.LATE_DECODED,
                    entry,
                    "ORDER_VIOLATION_PRESERVED",
                )
            )
        self._quarantine = retained
        return decoded, events

    def _expire_quarantine(self, now: float) -> list[IpfixQuarantineEvent]:
        events: list[IpfixQuarantineEvent] = []
        retained: list[_QuarantinedSet] = []
        for entry in self._quarantine:
            if now - entry.received_monotonic >= self._limits.quarantine.ttl_seconds:
                events.append(
                    self._quarantine_event(
                        IpfixQuarantineAction.TEMPLATE_MISSING,
                        entry,
                        "QUARANTINE_TTL_EXPIRED",
                    )
                )
            else:
                retained.append(entry)
        self._quarantine = retained
        return events

    def _expire_templates(self, now: float) -> list[IpfixTemplateEvent]:
        events: list[IpfixTemplateEvent] = []
        for key, generation in tuple(self._templates.items()):
            if key.transport_protocol != "UDP":
                continue
            if now - generation.installed_monotonic < self._limits.udp_template_ttl_seconds:
                continue
            self._templates.pop(key)
            events.append(
                IpfixTemplateEvent(
                    key,
                    generation.generation,
                    IpfixTemplateReason.EXPIRY,
                    generation.generation,
                    generation.definition.kind,
                    generation.definition.definition_sha256,
                )
            )
        return events

    def _expire_exporter(self, scope: IpfixExporterScope) -> list[IpfixTemplateEvent]:
        events: list[IpfixTemplateEvent] = []
        for key, generation in tuple(self._templates.items()):
            if not self._key_matches_scope(key, scope):
                continue
            self._templates.pop(key)
            events.append(
                IpfixTemplateEvent(
                    key,
                    generation.generation,
                    IpfixTemplateReason.EXPORTER_REBOOT,
                    generation.generation,
                    generation.definition.kind,
                    generation.definition.definition_sha256,
                )
            )
        return events

    def _expire_exporter_quarantine(
        self,
        scope: IpfixExporterScope,
        reason: str,
    ) -> list[IpfixQuarantineEvent]:
        return self._expire_quarantine_keys(scope, None, reason)

    def _expire_quarantine_keys(
        self,
        scope: IpfixExporterScope,
        template_id: int | None,
        reason: str,
    ) -> list[IpfixQuarantineEvent]:
        events: list[IpfixQuarantineEvent] = []
        retained: list[_QuarantinedSet] = []
        for entry in self._quarantine:
            matches = self._key_matches_scope(entry.key, scope) and (
                template_id is None or entry.key.template_id == template_id
            )
            if matches:
                events.append(
                    self._quarantine_event(IpfixQuarantineAction.TEMPLATE_MISSING, entry, reason)
                )
            else:
                retained.append(entry)
        self._quarantine = retained
        return events

    @staticmethod
    def _key_matches_scope(key: IpfixTemplateKey, scope: IpfixExporterScope) -> bool:
        return key == IpfixTemplateKey.from_scope(scope, key.template_id)

    @staticmethod
    def _quarantine_event(
        action: IpfixQuarantineAction,
        entry: _QuarantinedSet,
        reason: str,
    ) -> IpfixQuarantineEvent:
        return IpfixQuarantineEvent(
            action,
            entry.key,
            entry.message_sha256,
            hashlib.sha256(entry.wire_set.raw).hexdigest(),
            reason,
        )


@dataclass(frozen=True, slots=True)
class IpfixCollectorStats:
    messages_received: int
    messages_processed: int
    records_decoded: int
    parse_errors: int
    event_notifications_dropped: int


class IpfixCollector:
    """Loopback-only IPFIX/UDP collector with a bounded event queue."""

    def __init__(
        self,
        listener_instance: str,
        *,
        processor: IpfixProcessor | None = None,
        event_queue_size: int = 200,
    ) -> None:
        if not listener_instance.strip():
            raise ValueError("listener_instance must not be blank")
        if (
            isinstance(event_queue_size, bool)
            or not isinstance(event_queue_size, int)
            or event_queue_size < 1
        ):
            raise ValueError("event_queue_size must be positive")
        self._listener_instance = listener_instance
        self._processor = processor or IpfixProcessor()
        self._events: asyncio.Queue[IpfixProcessResult] = asyncio.Queue(maxsize=event_queue_size)
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._messages_received = 0
        self._messages_processed = 0
        self._records_decoded = 0
        self._parse_errors = 0
        self._event_notifications_dropped = 0
        self._last_error: IpfixError | None = None

    @classmethod
    async def start(
        cls,
        listener_instance: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        processor: IpfixProcessor | None = None,
        event_queue_size: int = 200,
    ) -> IpfixCollector:
        address = ipaddress.ip_address(host)
        if address.version != 4 or address.is_multicast:
            raise ValueError("IPFIX collector host must be an IPv4 unicast address")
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
            raise RuntimeError("IPFIX collector is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> IpfixCollectorStats:
        return IpfixCollectorStats(
            self._messages_received,
            self._messages_processed,
            self._records_decoded,
            self._parse_errors,
            self._event_notifications_dropped,
        )

    @property
    def last_error(self) -> IpfixError | None:
        return self._last_error

    async def receive(self, *, timeout_seconds: float = 1.0) -> IpfixProcessResult:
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
        self._messages_received += 1
        host, port = self.local_address
        try:
            result = self._processor.process_message(
                data,
                listener_instance=self._listener_instance,
                exporter_source_address=str(address[0]),
                exporter_source_port_or_session=int(address[1]),
                collector_destination_address=host,
                collector_destination_port=port,
                transport_protocol="UDP",
            )
        except IpfixError as cause:
            self._parse_errors += 1
            self._last_error = cause
            return
        self._messages_processed += 1
        self._records_decoded += sum(len(item.records) for item in result.data_sets)
        try:
            self._events.put_nowait(result)
        except asyncio.QueueFull:
            self._event_notifications_dropped += 1

    def _connection_lost(self) -> None:
        self._closed.set()


class _CollectorProtocol(asyncio.DatagramProtocol):
    def __init__(self, collector: IpfixCollector) -> None:
        self._collector = collector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._collector._datagram_received(data, addr)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._collector._connection_lost()
