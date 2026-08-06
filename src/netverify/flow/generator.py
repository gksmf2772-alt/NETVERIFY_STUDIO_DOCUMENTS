"""Independent deterministic NetFlow/IPFIX wire fixture generator and replay."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum
from itertools import pairwise

_UINT32_MASK = (1 << 32) - 1
_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")
_SET_HEADER = struct.Struct("!HH")


class FlowGeneratorError(ValueError):
    """A stable generation or replay policy failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class FlowWireProtocol(str, Enum):
    NETFLOW_V5 = "NETFLOW_V5"
    NETFLOW_V9 = "NETFLOW_V9"
    IPFIX = "IPFIX"


class FlowFixtureKind(str, Enum):
    V5_DATA = "V5_DATA"
    TEMPLATE = "TEMPLATE"
    DATA = "DATA"
    OPTIONS_TEMPLATE = "OPTIONS_TEMPLATE"
    OPTIONS_DATA = "OPTIONS_DATA"
    WITHDRAWAL = "WITHDRAWAL"
    REDEFINITION = "REDEFINITION"
    REDEFINITION_DATA = "REDEFINITION_DATA"
    REBOOT = "REBOOT"


class FlowSequenceUnit(str, Enum):
    PRECEDING_FLOW_RECORDS = "PRECEDING_FLOW_RECORDS"
    EXPORT_PACKETS = "EXPORT_PACKETS"
    PRECEDING_DATA_RECORDS = "PRECEDING_DATA_RECORDS"


class FlowReplayMode(str, Enum):
    ORIGINAL_TIMING = "ORIGINAL_TIMING"
    SPEED_MULTIPLIER = "SPEED_MULTIPLIER"
    FIXED_RATE = "FIXED_RATE"


@dataclass(frozen=True, slots=True)
class FlowGeneratorPolicy:
    approved_ipfix_withdrawal_transports: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        approved = frozenset(item.upper() for item in self.approved_ipfix_withdrawal_transports)
        if "UDP" in approved:
            raise ValueError("IPFIX/UDP withdrawal cannot be approved")
        if not approved <= {"TCP", "SCTP"}:
            raise ValueError("IPFIX withdrawal is limited to approved reliable transports")
        object.__setattr__(self, "approved_ipfix_withdrawal_transports", approved)


@dataclass(frozen=True, slots=True)
class FlowFixturePlan:
    protocol: FlowWireProtocol
    seed: int
    data_record_counts: tuple[int, ...]
    transport_protocol: str = "UDP"
    initial_sequence: int = 100
    template_id: int = 256
    source_or_domain_id: int = 77
    export_time_seconds: int = 1_700_000_000
    sys_uptime_ms: int = 100_000
    sampling_interval: int = 100
    enterprise_number: int = 32_473
    include_options: bool = False
    include_redefinition: bool = False
    include_reboot: bool = False
    inter_unit_interval_ns: int = 1_000_000

    def __post_init__(self) -> None:
        transport = self.transport_protocol.upper()
        object.__setattr__(self, "transport_protocol", transport)
        if transport not in {"UDP", "TCP", "SCTP"}:
            raise ValueError("transport_protocol must be UDP, TCP or SCTP")
        if isinstance(self.seed, bool) or not 0 <= self.seed <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("seed must be a uint64")
        if not self.data_record_counts:
            raise ValueError("data_record_counts must not be empty")
        if len(self.data_record_counts) > 4_096:
            raise ValueError("data_record_counts exceeds 4,096 batches")
        maximum = 30 if self.protocol is FlowWireProtocol.NETFLOW_V5 else 1_000
        if any(
            isinstance(value, bool) or not 1 <= value <= maximum
            for value in self.data_record_counts
        ):
            raise ValueError(f"record counts must be from 1 through {maximum}")
        if sum(self.data_record_counts) > 100_000:
            raise ValueError("total generated records exceed 100,000")
        if not 0 <= self.initial_sequence <= _UINT32_MASK:
            raise ValueError("initial_sequence must be a uint32")
        if not 256 <= self.template_id <= 65_535:
            raise ValueError("template_id must be from 256 through 65,535")
        if self.include_options and self.template_id == 65_535:
            raise ValueError("options fixture requires template_id + 1")
        if not 0 <= self.source_or_domain_id <= _UINT32_MASK:
            raise ValueError("source_or_domain_id must be a uint32")
        if not 0 <= self.export_time_seconds <= _UINT32_MASK:
            raise ValueError("export_time_seconds must be a uint32")
        if not 0 <= self.sys_uptime_ms <= _UINT32_MASK:
            raise ValueError("sys_uptime_ms must be a uint32")
        if not 0 <= self.sampling_interval <= 0x3FFF:
            raise ValueError("sampling_interval must fit 14 bits")
        if not 0 <= self.enterprise_number <= _UINT32_MASK:
            raise ValueError("enterprise_number must be a uint32")
        if self.inter_unit_interval_ns < 0:
            raise ValueError("inter_unit_interval_ns must not be negative")
        if self.protocol is FlowWireProtocol.NETFLOW_V5 and (
            self.include_options or self.include_redefinition
        ):
            raise ValueError("NetFlow v5 has neither templates nor options")


@dataclass(frozen=True, slots=True)
class FlowGeneratedUnit:
    index: int
    protocol: FlowWireProtocol
    transport_protocol: str
    fixture_kind: FlowFixtureKind
    sequence_unit: FlowSequenceUnit
    sequence: int
    data_record_count: int
    template_id: int | None
    template_generation: int | None
    scheduled_offset_ns: int
    raw: bytes
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class FlowGeneratorLedger:
    seed: int
    wire_unit_count: int
    datagram_count: int
    export_packet_count: int
    ipfix_message_count: int
    data_record_count: int
    wire_byte_count: int
    ledger_sha256: str


@dataclass(frozen=True, slots=True)
class FlowGenerationResult:
    plan: FlowFixturePlan
    units: tuple[FlowGeneratedUnit, ...]
    ledger: FlowGeneratorLedger


@dataclass(frozen=True, slots=True)
class FlowDestination:
    address: str
    port: int
    transport_protocol: str = "UDP"

    def __post_init__(self) -> None:
        try:
            address = ipaddress.ip_address(self.address)
        except ValueError as cause:
            raise ValueError("destination address must be an IP literal") from cause
        if address.is_unspecified or address.is_multicast:
            raise ValueError("unspecified and multicast destinations are forbidden")
        if address.version == 4 and str(address) == "255.255.255.255":
            raise ValueError("broadcast destination is forbidden")
        if isinstance(self.port, bool) or not 1 <= self.port <= 65_535:
            raise ValueError("destination port must be from 1 through 65,535")
        transport = self.transport_protocol.upper()
        if transport not in {"UDP", "TCP", "SCTP"}:
            raise ValueError("destination transport must be UDP, TCP or SCTP")
        object.__setattr__(self, "address", str(address))
        object.__setattr__(self, "transport_protocol", transport)


@dataclass(frozen=True, slots=True)
class FlowReplayPolicy:
    allowed_destination_cidrs: tuple[str, ...]
    max_wire_units: int
    max_data_records: int
    max_wire_bytes: int
    max_rate_per_second: float
    max_duration_seconds: float
    connect_timeout_seconds: float = 2.0

    def __post_init__(self) -> None:
        if not self.allowed_destination_cidrs:
            raise ValueError("at least one destination CIDR is required")
        for value in self.allowed_destination_cidrs:
            ipaddress.ip_network(value, strict=False)
        if self.max_wire_units < 1 or self.max_data_records < 1 or self.max_wire_bytes < 1:
            raise ValueError("replay count and byte caps must be positive")
        if self.max_rate_per_second <= 0 or self.max_duration_seconds <= 0:
            raise ValueError("replay rate and duration caps must be positive")
        if self.connect_timeout_seconds <= 0:
            raise ValueError("connect_timeout_seconds must be positive")


@dataclass(frozen=True, slots=True)
class FlowReplaySchedule:
    mode: FlowReplayMode
    speed_multiplier: float | None = None
    fixed_rate_per_second: float | None = None

    def __post_init__(self) -> None:
        if self.mode is FlowReplayMode.SPEED_MULTIPLIER:
            if self.speed_multiplier is None or self.speed_multiplier <= 0:
                raise ValueError("speed_multiplier must be positive")
            if self.fixed_rate_per_second is not None:
                raise ValueError("fixed_rate_per_second is not used in speed mode")
        elif self.mode is FlowReplayMode.FIXED_RATE:
            if self.fixed_rate_per_second is None or self.fixed_rate_per_second <= 0:
                raise ValueError("fixed_rate_per_second must be positive")
            if self.speed_multiplier is not None:
                raise ValueError("speed_multiplier is not used in fixed-rate mode")
        elif self.speed_multiplier is not None or self.fixed_rate_per_second is not None:
            raise ValueError("original timing does not take a rate parameter")


@dataclass(frozen=True, slots=True)
class FlowReplayResult:
    destination: FlowDestination
    sent_wire_units: int
    sent_data_records: int
    sent_wire_bytes: int
    started_monotonic_ns: int
    ended_monotonic_ns: int
    ledger_sha256: str


class FlowGenerator:
    """Generate wire bytes without importing or reusing collector codecs."""

    def __init__(self, *, policy: FlowGeneratorPolicy | None = None) -> None:
        self._policy = policy or FlowGeneratorPolicy()

    def generate(self, plan: FlowFixturePlan) -> FlowGenerationResult:
        units: list[FlowGeneratedUnit] = []

        def append(
            kind: FlowFixtureKind,
            sequence_unit: FlowSequenceUnit,
            sequence: int,
            record_count: int,
            raw: bytes,
            *,
            template_id: int | None = None,
            generation: int | None = None,
        ) -> None:
            index = len(units)
            units.append(
                FlowGeneratedUnit(
                    index,
                    plan.protocol,
                    plan.transport_protocol,
                    kind,
                    sequence_unit,
                    sequence,
                    record_count,
                    template_id,
                    generation,
                    index * plan.inter_unit_interval_ns,
                    raw,
                    hashlib.sha256(raw).hexdigest(),
                )
            )

        if plan.protocol is FlowWireProtocol.NETFLOW_V5:
            self._generate_v5(plan, append)
        elif plan.protocol is FlowWireProtocol.NETFLOW_V9:
            self._generate_v9(plan, append)
        else:
            self._generate_ipfix(plan, append)
        return FlowGenerationResult(plan, tuple(units), self._ledger(plan, units))

    @staticmethod
    def _generate_v5(plan: FlowFixturePlan, append: object) -> None:
        sequence = plan.initial_sequence
        for batch_index, count in enumerate(plan.data_record_counts):
            raw = _build_v5_packet(plan, sequence, count, batch_index, reboot=False)
            append(
                FlowFixtureKind.V5_DATA,
                FlowSequenceUnit.PRECEDING_FLOW_RECORDS,
                sequence,
                count,
                raw,
            )
            sequence = (sequence + count) & _UINT32_MASK
        if plan.include_reboot:
            raw = _build_v5_packet(plan, 0, 1, len(plan.data_record_counts), reboot=True)
            append(
                FlowFixtureKind.REBOOT,
                FlowSequenceUnit.PRECEDING_FLOW_RECORDS,
                0,
                1,
                raw,
            )

    @staticmethod
    def _generate_v9(plan: FlowFixturePlan, append: object) -> None:
        sequence = plan.initial_sequence
        generation = 1
        append(
            FlowFixtureKind.TEMPLATE,
            FlowSequenceUnit.EXPORT_PACKETS,
            sequence,
            0,
            _build_v9_packet(plan, sequence, (_v9_template_set(plan, redefined=False),)),
            template_id=plan.template_id,
            generation=generation,
        )
        sequence = (sequence + 1) & _UINT32_MASK
        for batch_index, count in enumerate(plan.data_record_counts):
            append(
                FlowFixtureKind.DATA,
                FlowSequenceUnit.EXPORT_PACKETS,
                sequence,
                count,
                _build_v9_packet(
                    plan,
                    sequence,
                    (_v9_data_set(plan, count, batch_index, redefined=False),),
                ),
                template_id=plan.template_id,
                generation=generation,
            )
            sequence = (sequence + 1) & _UINT32_MASK
        if plan.include_options:
            append(
                FlowFixtureKind.OPTIONS_TEMPLATE,
                FlowSequenceUnit.EXPORT_PACKETS,
                sequence,
                0,
                _build_v9_packet(plan, sequence, (_v9_options_template_set(plan),)),
                template_id=plan.template_id + 1,
                generation=1,
            )
            sequence = (sequence + 1) & _UINT32_MASK
            append(
                FlowFixtureKind.OPTIONS_DATA,
                FlowSequenceUnit.EXPORT_PACKETS,
                sequence,
                1,
                _build_v9_packet(plan, sequence, (_v9_options_data_set(plan),)),
                template_id=plan.template_id + 1,
                generation=1,
            )
            sequence = (sequence + 1) & _UINT32_MASK
        if plan.include_redefinition:
            generation += 1
            append(
                FlowFixtureKind.REDEFINITION,
                FlowSequenceUnit.EXPORT_PACKETS,
                sequence,
                0,
                _build_v9_packet(plan, sequence, (_v9_template_set(plan, redefined=True),)),
                template_id=plan.template_id,
                generation=generation,
            )
            sequence = (sequence + 1) & _UINT32_MASK
            append(
                FlowFixtureKind.REDEFINITION_DATA,
                FlowSequenceUnit.EXPORT_PACKETS,
                sequence,
                1,
                _build_v9_packet(
                    plan,
                    sequence,
                    (_v9_data_set(plan, 1, 99, redefined=True),),
                ),
                template_id=plan.template_id,
                generation=generation,
            )
            sequence = (sequence + 1) & _UINT32_MASK
        if plan.include_reboot:
            append(
                FlowFixtureKind.REBOOT,
                FlowSequenceUnit.EXPORT_PACKETS,
                0,
                0,
                _build_v9_packet(
                    plan,
                    0,
                    (_v9_template_set(plan, redefined=False),),
                    reboot=True,
                ),
                template_id=plan.template_id,
                generation=generation + 1,
            )

    def _generate_ipfix(self, plan: FlowFixturePlan, append: object) -> None:
        sequence = plan.initial_sequence
        generation = 1
        append(
            FlowFixtureKind.TEMPLATE,
            FlowSequenceUnit.PRECEDING_DATA_RECORDS,
            sequence,
            0,
            _build_ipfix_message(plan, sequence, (_ipfix_template_set(plan, redefined=False),)),
            template_id=plan.template_id,
            generation=generation,
        )
        for batch_index, count in enumerate(plan.data_record_counts):
            append(
                FlowFixtureKind.DATA,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                sequence,
                count,
                _build_ipfix_message(
                    plan,
                    sequence,
                    (_ipfix_data_set(plan, count, batch_index, redefined=False),),
                ),
                template_id=plan.template_id,
                generation=generation,
            )
            sequence = (sequence + count) & _UINT32_MASK
        if plan.include_options:
            append(
                FlowFixtureKind.OPTIONS_TEMPLATE,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                sequence,
                0,
                _build_ipfix_message(plan, sequence, (_ipfix_options_template_set(plan),)),
                template_id=plan.template_id + 1,
                generation=1,
            )
            append(
                FlowFixtureKind.OPTIONS_DATA,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                sequence,
                1,
                _build_ipfix_message(plan, sequence, (_ipfix_options_data_set(plan),)),
                template_id=plan.template_id + 1,
                generation=1,
            )
            sequence = (sequence + 1) & _UINT32_MASK
        if plan.include_redefinition:
            if plan.transport_protocol in {"TCP", "SCTP"}:
                if plan.transport_protocol not in self._policy.approved_ipfix_withdrawal_transports:
                    raise FlowGeneratorError(
                        "FLOW_IPFIX_WITHDRAWAL_NOT_APPROVED",
                        "reliable IPFIX redefinition requires approved withdrawal",
                    )
                append(
                    FlowFixtureKind.WITHDRAWAL,
                    FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                    sequence,
                    0,
                    _build_ipfix_message(plan, sequence, (_ipfix_withdrawal_set(plan),)),
                    template_id=plan.template_id,
                    generation=generation,
                )
            generation += 1
            append(
                FlowFixtureKind.REDEFINITION,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                sequence,
                0,
                _build_ipfix_message(plan, sequence, (_ipfix_template_set(plan, redefined=True),)),
                template_id=plan.template_id,
                generation=generation,
            )
            append(
                FlowFixtureKind.REDEFINITION_DATA,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                sequence,
                1,
                _build_ipfix_message(
                    plan,
                    sequence,
                    (_ipfix_data_set(plan, 1, 99, redefined=True),),
                ),
                template_id=plan.template_id,
                generation=generation,
            )
            sequence = (sequence + 1) & _UINT32_MASK
        if plan.include_reboot:
            append(
                FlowFixtureKind.REBOOT,
                FlowSequenceUnit.PRECEDING_DATA_RECORDS,
                0,
                0,
                _build_ipfix_message(plan, 0, (_ipfix_template_set(plan, redefined=False),)),
                template_id=plan.template_id,
                generation=generation + 1,
            )

    @staticmethod
    def _ledger(plan: FlowFixturePlan, units: list[FlowGeneratedUnit]) -> FlowGeneratorLedger:
        rows = [
            {
                "index": unit.index,
                "protocol": unit.protocol.value,
                "transport": unit.transport_protocol,
                "kind": unit.fixture_kind.value,
                "sequence_unit": unit.sequence_unit.value,
                "sequence": unit.sequence,
                "records": unit.data_record_count,
                "template_id": unit.template_id,
                "generation": unit.template_generation,
                "offset_ns": unit.scheduled_offset_ns,
                "bytes": len(unit.raw),
                "sha256": unit.raw_sha256,
            }
            for unit in units
        ]
        canonical = json.dumps(
            {"seed": plan.seed, "rows": rows},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        udp = plan.transport_protocol == "UDP"
        return FlowGeneratorLedger(
            seed=plan.seed,
            wire_unit_count=len(units),
            datagram_count=len(units) if udp else 0,
            export_packet_count=len(units) if plan.protocol is not FlowWireProtocol.IPFIX else 0,
            ipfix_message_count=len(units) if plan.protocol is FlowWireProtocol.IPFIX else 0,
            data_record_count=sum(unit.data_record_count for unit in units),
            wire_byte_count=sum(len(unit.raw) for unit in units),
            ledger_sha256=hashlib.sha256(canonical).hexdigest(),
        )

    async def replay(
        self,
        generated: FlowGenerationResult,
        destination: FlowDestination,
        *,
        policy: FlowReplayPolicy,
        schedule: FlowReplaySchedule,
    ) -> FlowReplayResult:
        offsets = self._authorize_replay(generated, destination, policy, schedule)
        if destination.transport_protocol == "UDP":
            loop = asyncio.get_running_loop()
            started = time.monotonic_ns()
            address = ipaddress.ip_address(destination.address)
            family = socket.AF_INET if address.version == 4 else socket.AF_INET6
            with socket.socket(family, socket.SOCK_DGRAM) as replay_socket:
                replay_socket.setblocking(False)
                for unit, offset in zip(generated.units, offsets, strict=True):
                    await _wait_until(started + offset)
                    try:
                        await asyncio.wait_for(
                            loop.sock_sendto(
                                replay_socket,
                                unit.raw,
                                (destination.address, destination.port),
                            ),
                            timeout=policy.connect_timeout_seconds,
                        )
                    except TimeoutError as cause:
                        raise FlowGeneratorError(
                            "FLOW_REPLAY_SEND_TIMEOUT",
                            "UDP replay send did not complete within the configured timeout",
                        ) from cause
                    except OSError as cause:
                        raise FlowGeneratorError(
                            "FLOW_REPLAY_SEND_FAILED",
                            str(cause),
                        ) from cause
        elif destination.transport_protocol == "TCP":
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(destination.address, destination.port),
                    timeout=policy.connect_timeout_seconds,
                )
            except (TimeoutError, OSError) as cause:
                raise FlowGeneratorError("FLOW_REPLAY_CONNECT_FAILED", str(cause)) from cause
            started = time.monotonic_ns()
            try:
                for unit, offset in zip(generated.units, offsets, strict=True):
                    await _wait_until(started + offset)
                    writer.write(unit.raw)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        else:
            raise FlowGeneratorError(
                "FLOW_REPLAY_TRANSPORT_UNAVAILABLE",
                "SCTP replay is not available in the local runtime",
            )
        ended = time.monotonic_ns()
        return FlowReplayResult(
            destination,
            len(generated.units),
            generated.ledger.data_record_count,
            generated.ledger.wire_byte_count,
            started,
            ended,
            generated.ledger.ledger_sha256,
        )

    @staticmethod
    def _authorize_replay(
        generated: FlowGenerationResult,
        destination: FlowDestination,
        policy: FlowReplayPolicy,
        schedule: FlowReplaySchedule,
    ) -> tuple[int, ...]:
        if generated.plan.transport_protocol != destination.transport_protocol:
            raise FlowGeneratorError(
                "FLOW_REPLAY_TRANSPORT_MISMATCH", "plan and destination differ"
            )
        address = ipaddress.ip_address(destination.address)
        if not any(
            address in ipaddress.ip_network(cidr, strict=False)
            for cidr in policy.allowed_destination_cidrs
        ):
            raise FlowGeneratorError(
                "FLOW_REPLAY_DESTINATION_DENIED", "destination is outside allowlist"
            )
        ledger = generated.ledger
        if ledger.wire_unit_count > policy.max_wire_units:
            raise FlowGeneratorError("FLOW_REPLAY_UNIT_LIMIT", "wire-unit cap exceeded")
        if ledger.data_record_count > policy.max_data_records:
            raise FlowGeneratorError("FLOW_REPLAY_RECORD_LIMIT", "data-record cap exceeded")
        if ledger.wire_byte_count > policy.max_wire_bytes:
            raise FlowGeneratorError("FLOW_REPLAY_BYTE_LIMIT", "wire-byte cap exceeded")
        offsets: list[int] = []
        for index, unit in enumerate(generated.units):
            if schedule.mode is FlowReplayMode.ORIGINAL_TIMING:
                offset = unit.scheduled_offset_ns
            elif schedule.mode is FlowReplayMode.SPEED_MULTIPLIER:
                assert schedule.speed_multiplier is not None
                offset = round(unit.scheduled_offset_ns / schedule.speed_multiplier)
            else:
                assert schedule.fixed_rate_per_second is not None
                offset = round(index * 1_000_000_000 / schedule.fixed_rate_per_second)
            offsets.append(offset)
        duration_seconds = (offsets[-1] / 1_000_000_000) if offsets else 0.0
        if duration_seconds > policy.max_duration_seconds:
            raise FlowGeneratorError(
                "FLOW_REPLAY_DURATION_LIMIT", "scheduled duration cap exceeded"
            )
        if len(offsets) > 1:
            deltas = [later - earlier for earlier, later in pairwise(offsets)]
            if min(deltas) <= 0:
                raise FlowGeneratorError(
                    "FLOW_REPLAY_RATE_LIMIT", "schedule has simultaneous wire units"
                )
            peak_rate = 1_000_000_000 / min(deltas)
            if peak_rate > policy.max_rate_per_second:
                raise FlowGeneratorError("FLOW_REPLAY_RATE_LIMIT", "scheduled rate cap exceeded")
        return tuple(offsets)


async def _wait_until(target_ns: int) -> None:
    remaining = target_ns - time.monotonic_ns()
    if remaining > 0:
        await asyncio.sleep(remaining / 1_000_000_000)


def _derived(seed: int, label: str, index: int, length: int) -> bytes:
    material = seed.to_bytes(8, "big") + label.encode("ascii") + index.to_bytes(4, "big")
    digest = hashlib.sha256(material).digest()
    while len(digest) < length:
        digest += hashlib.sha256(digest).digest()
    return digest[:length]


def _ipv4(seed: int, label: str, index: int) -> int:
    value = _derived(seed, label, index, 3)
    return int(ipaddress.IPv4Address(bytes((10, value[0], value[1], max(1, value[2])))))


def _build_v5_packet(
    plan: FlowFixturePlan,
    sequence: int,
    count: int,
    batch_index: int,
    *,
    reboot: bool,
) -> bytes:
    uptime = 1_000 if reboot else (plan.sys_uptime_ms + batch_index * 1_000) & _UINT32_MASK
    header = _V5_HEADER.pack(
        5,
        count,
        uptime,
        plan.export_time_seconds + batch_index,
        123_456_789,
        sequence,
        1,
        7,
        (1 << 14) | plan.sampling_interval,
    )
    records = []
    for index in range(count):
        first = (uptime - 500) & _UINT32_MASK
        last = (uptime - 100) & _UINT32_MASK
        derived = _derived(plan.seed, "v5", batch_index * 1_000 + index, 8)
        records.append(
            _V5_RECORD.pack(
                _ipv4(plan.seed, "v5-src", batch_index * 1_000 + index),
                int(ipaddress.IPv4Address("192.0.2.10")),
                int(ipaddress.IPv4Address("192.0.2.1")),
                12,
                34,
                int.from_bytes(derived[:4], "big") or 1,
                int.from_bytes(derived[4:], "big") or 1,
                first,
                last,
                10_000 + (index % 50_000),
                443,
                0,
                0x12,
                6,
                0,
                64_500,
                64_501,
                24,
                24,
                0,
            )
        )
    return header + b"".join(records)


def _flowset(flowset_id: int, body: bytes) -> bytes:
    padding = b"\x00" * ((-(4 + len(body))) % 4)
    payload = body + padding
    return _SET_HEADER.pack(flowset_id, 4 + len(payload)) + payload


def _build_v9_packet(
    plan: FlowFixturePlan,
    sequence: int,
    flowsets: tuple[bytes, ...],
    *,
    reboot: bool = False,
) -> bytes:
    uptime = 1_000 if reboot else plan.sys_uptime_ms
    return _V9_HEADER.pack(
        9,
        len(flowsets),
        uptime,
        plan.export_time_seconds,
        sequence,
        plan.source_or_domain_id,
    ) + b"".join(flowsets)


def _v9_template_set(plan: FlowFixturePlan, *, redefined: bool) -> bytes:
    fields = ((8, 4), (1 if redefined else 2, 8 if redefined else 4), (40_000, 4))
    body = struct.pack("!HH", plan.template_id, len(fields)) + b"".join(
        struct.pack("!HH", field_type, length) for field_type, length in fields
    )
    return _flowset(0, body)


def _v9_data_set(
    plan: FlowFixturePlan,
    count: int,
    batch_index: int,
    *,
    redefined: bool,
) -> bytes:
    records = []
    for index in range(count):
        serial = batch_index * 1_000 + index
        counter_length = 8 if redefined else 4
        counter = (
            int.from_bytes(_derived(plan.seed, "v9-count", serial, counter_length), "big") or 1
        )
        records.append(
            _ipv4(plan.seed, "v9-src", serial).to_bytes(4, "big")
            + counter.to_bytes(counter_length, "big")
            + _derived(plan.seed, "v9-unknown", serial, 4)
        )
    return _flowset(plan.template_id, b"".join(records))


def _v9_options_template_set(plan: FlowFixturePlan) -> bytes:
    body = struct.pack(
        "!HHHHHHH",
        plan.template_id + 1,
        4,
        4,
        1,
        4,
        34,
        4,
    )
    return _flowset(1, body)


def _v9_options_data_set(plan: FlowFixturePlan) -> bytes:
    return _flowset(
        plan.template_id + 1,
        (42).to_bytes(4, "big") + plan.sampling_interval.to_bytes(4, "big"),
    )


def _ipfix_set(set_id: int, body: bytes) -> bytes:
    return _flowset(set_id, body)


def _build_ipfix_message(
    plan: FlowFixturePlan,
    sequence: int,
    sets: tuple[bytes, ...],
) -> bytes:
    length = 16 + sum(len(item) for item in sets)
    return _IPFIX_HEADER.pack(
        10,
        length,
        plan.export_time_seconds,
        sequence,
        plan.source_or_domain_id,
    ) + b"".join(sets)


def _ipfix_template_set(plan: FlowFixturePlan, *, redefined: bool) -> bytes:
    counter_length = 8 if redefined else 4
    body = (
        struct.pack("!HH", plan.template_id, 3)
        + struct.pack("!HH", 8, 4)
        + struct.pack("!HH", 1 if redefined else 2, counter_length)
        + struct.pack("!HHI", 0x8000 | 100, 0xFFFF, plan.enterprise_number)
    )
    return _ipfix_set(2, body)


def _ipfix_data_set(
    plan: FlowFixturePlan,
    count: int,
    batch_index: int,
    *,
    redefined: bool,
) -> bytes:
    records = []
    counter_length = 8 if redefined else 4
    for index in range(count):
        serial = batch_index * 1_000 + index
        value = _derived(plan.seed, "ipfix-var", serial, 3 + (serial % 5))
        prefix = bytes((len(value),))
        counter = (
            int.from_bytes(_derived(plan.seed, "ipfix-count", serial, counter_length), "big") or 1
        )
        records.append(
            _ipv4(plan.seed, "ipfix-src", serial).to_bytes(4, "big")
            + counter.to_bytes(counter_length, "big")
            + prefix
            + value
        )
    return _ipfix_set(plan.template_id, b"".join(records))


def _ipfix_options_template_set(plan: FlowFixturePlan) -> bytes:
    body = (
        struct.pack("!HHH", plan.template_id + 1, 2, 1)
        + struct.pack("!HH", 10, 4)
        + struct.pack("!HH", 34, 2)
    )
    return _ipfix_set(3, body)


def _ipfix_options_data_set(plan: FlowFixturePlan) -> bytes:
    return _ipfix_set(
        plan.template_id + 1,
        (12).to_bytes(4, "big") + plan.sampling_interval.to_bytes(2, "big"),
    )


def _ipfix_withdrawal_set(plan: FlowFixturePlan) -> bytes:
    return _ipfix_set(2, struct.pack("!HH", plan.template_id, 0))
