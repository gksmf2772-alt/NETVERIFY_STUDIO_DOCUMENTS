"""Strict, bounded NetFlow v5 decoder and loopback UDP collector."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import struct
from dataclasses import dataclass
from enum import Enum

_HEADER = struct.Struct("!HHIIIIBBH")
_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
_MAX_RECORDS = 30
_MAX_DATAGRAM_BYTES = _HEADER.size + (_MAX_RECORDS * _RECORD.size)
_UINT32_MASK = (1 << 32) - 1


class NetFlowV5Error(ValueError):
    """A stable, machine-readable v5 wire validation failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class NetFlowV5SamplingMode(str, Enum):
    NONE = "NONE"
    DETERMINISTIC = "DETERMINISTIC"
    RANDOM = "RANDOM"
    RESERVED = "RESERVED"


@dataclass(frozen=True, slots=True)
class NetFlowV5Header:
    version: int
    count: int
    sys_uptime_ms: int
    unix_seconds: int
    unix_nanoseconds: int
    flow_sequence: int
    engine_type: int
    engine_id: int
    sampling_mode: NetFlowV5SamplingMode
    sampling_interval: int
    raw_sampling_interval: int

    @property
    def export_time_ns(self) -> int:
        return (self.unix_seconds * 1_000_000_000) + self.unix_nanoseconds


@dataclass(frozen=True, slots=True)
class NetFlowV5Record:
    source_address: str
    destination_address: str
    next_hop_address: str
    input_interface: int
    output_interface: int
    packet_count: int
    octet_count: int
    first_uptime_ms: int
    last_uptime_ms: int
    start_time_ns: int
    end_time_ns: int
    source_port: int
    destination_port: int
    tcp_flags: int
    protocol: int
    type_of_service: int
    source_as: int
    destination_as: int
    source_prefix_length: int
    destination_prefix_length: int
    observation_direction: str
    padding_one: int
    padding_two: int
    raw: bytes


@dataclass(frozen=True, slots=True)
class NetFlowV5Packet:
    header: NetFlowV5Header
    records: tuple[NetFlowV5Record, ...]
    raw: bytes
    raw_sha256: str


class NetFlowV5Parser:
    """Decode only the fixed 24-byte-header/48-byte-record v5 contract."""

    def parse(self, data: bytes | bytearray | memoryview) -> NetFlowV5Packet:
        raw = bytes(data)
        if len(raw) < _HEADER.size:
            raise NetFlowV5Error("FLOW_V5_HEADER_TRUNCATED", "datagram is shorter than 24 bytes")
        if len(raw) > _MAX_DATAGRAM_BYTES:
            raise NetFlowV5Error("FLOW_V5_DATAGRAM_TOO_LARGE", "datagram exceeds 30 records")

        (
            version,
            count,
            sys_uptime_ms,
            unix_seconds,
            unix_nanoseconds,
            flow_sequence,
            engine_type,
            engine_id,
            raw_sampling_interval,
        ) = _HEADER.unpack_from(raw)
        if version != 5:
            raise NetFlowV5Error(
                "FLOW_V5_VERSION_UNSUPPORTED", f"expected version 5, got {version}"
            )
        if not 1 <= count <= _MAX_RECORDS:
            raise NetFlowV5Error("FLOW_V5_COUNT_INVALID", "record count must be from 1 through 30")
        expected_size = _HEADER.size + (count * _RECORD.size)
        if len(raw) != expected_size:
            raise NetFlowV5Error(
                "FLOW_V5_SIZE_MISMATCH",
                f"count {count} requires {expected_size} bytes, got {len(raw)}",
            )
        if unix_nanoseconds >= 1_000_000_000:
            raise NetFlowV5Error(
                "FLOW_V5_NANOSECONDS_INVALID",
                "unix_nanoseconds must be less than 1,000,000,000",
            )

        sampling_bits = raw_sampling_interval >> 14
        sampling_mode = (
            NetFlowV5SamplingMode.NONE,
            NetFlowV5SamplingMode.DETERMINISTIC,
            NetFlowV5SamplingMode.RANDOM,
            NetFlowV5SamplingMode.RESERVED,
        )[sampling_bits]
        header = NetFlowV5Header(
            version=version,
            count=count,
            sys_uptime_ms=sys_uptime_ms,
            unix_seconds=unix_seconds,
            unix_nanoseconds=unix_nanoseconds,
            flow_sequence=flow_sequence,
            engine_type=engine_type,
            engine_id=engine_id,
            sampling_mode=sampling_mode,
            sampling_interval=raw_sampling_interval & 0x3FFF,
            raw_sampling_interval=raw_sampling_interval,
        )

        records: list[NetFlowV5Record] = []
        for index in range(count):
            offset = _HEADER.size + (index * _RECORD.size)
            record_raw = raw[offset : offset + _RECORD.size]
            values = _RECORD.unpack(record_raw)
            first_uptime_ms = values[7]
            last_uptime_ms = values[8]
            start_time_ns = self._absolute_time_ns(header, first_uptime_ms)
            end_time_ns = self._absolute_time_ns(header, last_uptime_ms)
            if start_time_ns > end_time_ns:
                raise NetFlowV5Error(
                    "FLOW_V5_TIME_ORDER_INVALID",
                    f"record {index} starts after it ends",
                )
            source_mask, destination_mask = values[17], values[18]
            if source_mask > 32 or destination_mask > 32:
                raise NetFlowV5Error(
                    "FLOW_V5_PREFIX_LENGTH_INVALID",
                    f"record {index} contains a prefix length greater than 32",
                )
            records.append(
                NetFlowV5Record(
                    source_address=str(ipaddress.IPv4Address(values[0])),
                    destination_address=str(ipaddress.IPv4Address(values[1])),
                    next_hop_address=str(ipaddress.IPv4Address(values[2])),
                    input_interface=values[3],
                    output_interface=values[4],
                    packet_count=values[5],
                    octet_count=values[6],
                    first_uptime_ms=first_uptime_ms,
                    last_uptime_ms=last_uptime_ms,
                    start_time_ns=start_time_ns,
                    end_time_ns=end_time_ns,
                    source_port=values[9],
                    destination_port=values[10],
                    padding_one=values[11],
                    tcp_flags=values[12],
                    protocol=values[13],
                    type_of_service=values[14],
                    source_as=values[15],
                    destination_as=values[16],
                    source_prefix_length=source_mask,
                    destination_prefix_length=destination_mask,
                    padding_two=values[19],
                    observation_direction="INGRESS",
                    raw=record_raw,
                )
            )
        return NetFlowV5Packet(
            header=header,
            records=tuple(records),
            raw=raw,
            raw_sha256=hashlib.sha256(raw).hexdigest(),
        )

    @staticmethod
    def _absolute_time_ns(header: NetFlowV5Header, uptime_ms: int) -> int:
        # Router uptime and record timestamps are uint32 millisecond counters.
        age_ms = (header.sys_uptime_ms - uptime_ms) & _UINT32_MASK
        absolute = header.export_time_ns - (age_ms * 1_000_000)
        if absolute < 0:
            raise NetFlowV5Error(
                "FLOW_V5_ABSOLUTE_TIME_INVALID",
                "uptime-derived timestamp precedes the Unix epoch",
            )
        return absolute


@dataclass(frozen=True, slots=True)
class NetFlowV5ExporterKey:
    listener_id: str
    exporter_address: str
    exporter_source_port: int
    engine_type: int
    engine_id: int


class NetFlowV5SequenceClassification(str, Enum):
    INITIAL = "INITIAL"
    CONTIGUOUS = "CONTIGUOUS"
    WRAP = "WRAP"
    GAP = "GAP"
    DUPLICATE = "DUPLICATE"
    RESET = "RESET"


@dataclass(frozen=True, slots=True)
class NetFlowV5SequenceEvent:
    exporter: NetFlowV5ExporterKey
    classification: NetFlowV5SequenceClassification
    previous_sequence: int | None
    previous_record_count: int | None
    expected_sequence: int | None
    observed_sequence: int
    current_record_count: int
    missing_record_count: int | None


class NetFlowV5SequenceLedger:
    """Track v5 sequence numbers as cumulative exported records, not packets."""

    def __init__(self) -> None:
        self._previous: dict[NetFlowV5ExporterKey, tuple[int, int]] = {}

    def observe(
        self,
        exporter: NetFlowV5ExporterKey,
        *,
        sequence: int,
        record_count: int,
    ) -> NetFlowV5SequenceEvent:
        if not 0 <= sequence <= _UINT32_MASK:
            raise ValueError("sequence must be a uint32")
        if not 1 <= record_count <= _MAX_RECORDS:
            raise ValueError("record_count must be from 1 through 30")
        prior = self._previous.get(exporter)
        self._previous[exporter] = (sequence, record_count)
        if prior is None:
            return NetFlowV5SequenceEvent(
                exporter,
                NetFlowV5SequenceClassification.INITIAL,
                None,
                None,
                None,
                sequence,
                record_count,
                None,
            )

        previous_sequence, previous_count = prior
        expected = (previous_sequence + previous_count) & _UINT32_MASK
        missing: int | None = None
        if sequence == expected:
            classification = (
                NetFlowV5SequenceClassification.WRAP
                if expected < previous_sequence
                else NetFlowV5SequenceClassification.CONTIGUOUS
            )
        elif sequence == previous_sequence:
            classification = NetFlowV5SequenceClassification.DUPLICATE
        elif sequence == 0 or sequence < expected:
            classification = NetFlowV5SequenceClassification.RESET
        else:
            classification = NetFlowV5SequenceClassification.GAP
            missing = sequence - expected
        return NetFlowV5SequenceEvent(
            exporter=exporter,
            classification=classification,
            previous_sequence=previous_sequence,
            previous_record_count=previous_count,
            expected_sequence=expected,
            observed_sequence=sequence,
            current_record_count=record_count,
            missing_record_count=missing,
        )


@dataclass(frozen=True, slots=True)
class NetFlowV5CollectorEvent:
    listener_id: str
    source_address: str
    source_port: int
    packet: NetFlowV5Packet
    sequence: NetFlowV5SequenceEvent


@dataclass(frozen=True, slots=True)
class NetFlowV5CollectorStats:
    datagrams_received: int
    packets_decoded: int
    records_decoded: int
    parse_errors: int
    event_notifications_dropped: int


class NetFlowV5Collector:
    """Loopback-only UDP collector with a bounded result-notification queue."""

    def __init__(
        self,
        listener_id: str,
        *,
        parser: NetFlowV5Parser | None = None,
        event_queue_size: int = 200,
    ) -> None:
        if not listener_id.strip():
            raise ValueError("listener_id must not be blank")
        if (
            isinstance(event_queue_size, bool)
            or not isinstance(event_queue_size, int)
            or event_queue_size < 1
        ):
            raise ValueError("event_queue_size must be a positive integer")
        self._listener_id = listener_id
        self._parser = parser or NetFlowV5Parser()
        self._ledger = NetFlowV5SequenceLedger()
        self._events: asyncio.Queue[NetFlowV5CollectorEvent] = asyncio.Queue(
            maxsize=event_queue_size
        )
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._datagrams_received = 0
        self._packets_decoded = 0
        self._records_decoded = 0
        self._parse_errors = 0
        self._event_notifications_dropped = 0
        self._last_error: NetFlowV5Error | None = None

    @classmethod
    async def start(
        cls,
        listener_id: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        parser: NetFlowV5Parser | None = None,
        event_queue_size: int = 200,
    ) -> NetFlowV5Collector:
        address = ipaddress.ip_address(host)
        if address.version != 4 or address.is_multicast:
            raise ValueError("NetFlow v5 collector host must be an IPv4 unicast address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        collector = cls(listener_id, parser=parser, event_queue_size=event_queue_size)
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
            raise RuntimeError("NetFlow v5 collector is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> NetFlowV5CollectorStats:
        return NetFlowV5CollectorStats(
            self._datagrams_received,
            self._packets_decoded,
            self._records_decoded,
            self._parse_errors,
            self._event_notifications_dropped,
        )

    @property
    def last_error(self) -> NetFlowV5Error | None:
        return self._last_error

    async def receive(self, *, timeout_seconds: float = 1.0) -> NetFlowV5CollectorEvent:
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
        try:
            packet = self._parser.parse(data)
        except NetFlowV5Error as cause:
            self._parse_errors += 1
            self._last_error = cause
            return
        self._packets_decoded += 1
        self._records_decoded += packet.header.count
        exporter = NetFlowV5ExporterKey(
            listener_id=self._listener_id,
            exporter_address=str(address[0]),
            exporter_source_port=int(address[1]),
            engine_type=packet.header.engine_type,
            engine_id=packet.header.engine_id,
        )
        sequence = self._ledger.observe(
            exporter,
            sequence=packet.header.flow_sequence,
            record_count=packet.header.count,
        )
        event = NetFlowV5CollectorEvent(
            listener_id=self._listener_id,
            source_address=str(address[0]),
            source_port=int(address[1]),
            packet=packet,
            sequence=sequence,
        )
        try:
            self._events.put_nowait(event)
        except asyncio.QueueFull:
            self._event_notifications_dropped += 1

    def _connection_lost(self) -> None:
        self._closed.set()


class _CollectorProtocol(asyncio.DatagramProtocol):
    def __init__(self, collector: NetFlowV5Collector) -> None:
        self._collector = collector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._collector._datagram_received(data, addr)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._collector._connection_lost()
