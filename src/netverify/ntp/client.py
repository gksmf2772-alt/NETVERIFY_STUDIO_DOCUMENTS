"""Bounded NTPv4 query client with exact fixed-point timestamp evidence."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import socket
import struct
import time
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Protocol

_NTP_UNIX_EPOCH_SECONDS = 2_208_988_800
_NTP_ERA_SECONDS = 1 << 32
_NTP_FRACTION_SCALE = 1 << 32
_NANOSECONDS = 1_000_000_000
_PACKET_BYTES = 48


class NtpClientError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        request_sha256: str | None = None,
        response_sha256: str | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.request_sha256 = request_sha256
        self.response_sha256 = response_sha256


class NtpSampleStatus(str, Enum):
    VALID = "valid"
    KISS_OF_DEATH = "kiss_of_death"
    UNSYNCHRONIZED = "unsynchronized"


class NtpClock(Protocol):
    def wall_time_ns(self) -> int: ...

    def monotonic_ns(self) -> int: ...


class SystemNtpClock:
    def wall_time_ns(self) -> int:
        return time.time_ns()

    def monotonic_ns(self) -> int:
        return time.monotonic_ns()


@dataclass(frozen=True, slots=True)
class NtpClientConfig:
    server_host: str
    server_port: int = 123
    local_host: str = "0.0.0.0"
    timeout_seconds: float = 1.0
    max_retries: int = 2
    sample_count: int = 3
    sample_interval_seconds: float = 0.02
    max_response_bytes: int = 512
    inbox_packets: int = 32
    max_root_distance_ns: int = 5_000_000_000
    max_wall_monotonic_divergence_ns: int = 100_000_000
    calibration_samples: int = 32

    def __post_init__(self) -> None:
        server = ipaddress.ip_address(self.server_host)
        local = ipaddress.ip_address(self.local_host)
        if server.version != local.version and not local.is_unspecified:
            raise ValueError("NTP server and local address families must match")
        if not 1 <= self.server_port <= 65535:
            raise ValueError("NTP server port must be between 1 and 65535")
        if self.timeout_seconds <= 0 or self.max_retries < 0:
            raise ValueError("NTP timeout/retry policy is invalid")
        if self.sample_count <= 0 or self.sample_count % 2 == 0:
            raise ValueError("NTP sample count must be a positive odd number")
        if self.sample_interval_seconds < 0:
            raise ValueError("NTP sample interval must not be negative")
        for name in (
            "max_response_bytes",
            "inbox_packets",
            "max_root_distance_ns",
            "max_wall_monotonic_divergence_ns",
            "calibration_samples",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


@dataclass(frozen=True, slots=True)
class NtpTimestamp:
    seconds_field: int
    fraction_field: int
    era: int
    unix_ns: int

    @property
    def raw_u64(self) -> int:
        return (self.seconds_field << 32) | self.fraction_field


@dataclass(frozen=True, slots=True)
class NtpSchedulerCalibration:
    samples_ns: tuple[int, ...]
    p99_ns: int
    tolerance_ns: int
    method: str = "asyncio.sleep(0)-monotonic-v1"

    @property
    def profile_sha256(self) -> str:
        payload = {
            "method": self.method,
            "p99_ns": self.p99_ns,
            "samples_ns": list(self.samples_ns),
            "tolerance_formula": "max(20000000,p99_ns)",
            "tolerance_ns": self.tolerance_ns,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class NtpSample:
    status: NtpSampleStatus
    request_endpoint: tuple[str, int]
    response_endpoint: tuple[str, int]
    local_endpoint: tuple[str, int]
    leap_indicator: int
    version: int
    mode: int
    stratum: int
    poll: int
    precision: int
    root_delay_ns: int
    root_dispersion_ns: int
    root_distance_ns: int
    reference_id_raw: bytes
    reference_id_text: str
    kiss_code: str | None
    reference_timestamp: NtpTimestamp | None
    client_transmit_timestamp: NtpTimestamp
    server_receive_timestamp: NtpTimestamp | None
    server_transmit_timestamp: NtpTimestamp | None
    client_receive_timestamp: NtpTimestamp
    offset_ns: int | None
    delay_ns: int | None
    monotonic_elapsed_ns: int
    wall_monotonic_divergence_ns: int
    attempt_count: int
    request_attempt_sha256: tuple[str, ...]
    request_raw: bytes
    response_raw: bytes
    request_sha256: str
    response_sha256: str
    calibration_profile_sha256: str
    calibrated_tolerance_ns: int

    @property
    def result_key(self) -> str:
        payload = _jsonable(asdict(self))
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class NtpQueryResult:
    samples: tuple[NtpSample, ...]
    valid_sample_count: int
    median_offset_ns: int | None
    median_delay_ns: int | None
    median_root_distance_ns: int | None
    calibrated_p99_scheduler_jitter_ns: int
    acceptance_tolerance_ns: int
    calibration_profile_sha256: str


@dataclass(frozen=True, slots=True)
class NtpMutationBoundary:
    host_clock_discipline: str = "forbidden"
    w32time_configuration_change: str = "forbidden"
    nts: str = "unsupported(v1)"


class _NtpProtocol(asyncio.DatagramProtocol):
    def __init__(self, clock: NtpClock, limit: int) -> None:
        self.clock = clock
        self.queue: asyncio.Queue[tuple[bytes, tuple[str, int], int, int]] = asyncio.Queue(
            maxsize=limit
        )
        self.transport: asyncio.DatagramTransport | None = None
        self.dropped = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        wall_ns = self.clock.wall_time_ns()
        monotonic_ns = self.clock.monotonic_ns()
        try:
            self.queue.put_nowait(
                (bytes(data), (str(addr[0]), int(addr[1])), wall_ns, monotonic_ns)
            )
        except asyncio.QueueFull:
            self.dropped += 1


class NtpClient:
    mutation_boundary = NtpMutationBoundary()

    def __init__(
        self,
        config: NtpClientConfig,
        *,
        clock: NtpClock | None = None,
        calibration: NtpSchedulerCalibration | None = None,
    ) -> None:
        self.config = config
        self.clock = clock or SystemNtpClock()
        self.calibration = calibration

    async def query(self, *, sample_count: int | None = None) -> NtpQueryResult:
        count = self.config.sample_count if sample_count is None else sample_count
        if count <= 0 or count % 2 == 0:
            raise ValueError("NTP query sample count must be a positive odd number")
        calibration = self.calibration or await calibrate_scheduler_jitter(
            self.clock,
            sample_count=self.config.calibration_samples,
        )
        samples: list[NtpSample] = []
        for index in range(count):
            sample = await self.query_sample(calibration=calibration)
            samples.append(sample)
            if sample.status is NtpSampleStatus.KISS_OF_DEATH:
                break
            if index + 1 < count and self.config.sample_interval_seconds:
                await asyncio.sleep(self.config.sample_interval_seconds)
        valid = tuple(sample for sample in samples if sample.status is NtpSampleStatus.VALID)
        return NtpQueryResult(
            samples=tuple(samples),
            valid_sample_count=len(valid),
            median_offset_ns=_integer_median([sample.offset_ns for sample in valid]),
            median_delay_ns=_integer_median([sample.delay_ns for sample in valid]),
            median_root_distance_ns=_integer_median([sample.root_distance_ns for sample in valid]),
            calibrated_p99_scheduler_jitter_ns=calibration.p99_ns,
            acceptance_tolerance_ns=calibration.tolerance_ns,
            calibration_profile_sha256=calibration.profile_sha256,
        )

    async def query_sample(
        self,
        *,
        calibration: NtpSchedulerCalibration | None = None,
    ) -> NtpSample:
        actual_calibration = (
            calibration
            or self.calibration
            or await calibrate_scheduler_jitter(
                self.clock,
                sample_count=self.config.calibration_samples,
            )
        )
        loop = asyncio.get_running_loop()
        protocol = _NtpProtocol(self.clock, self.config.inbox_packets)
        local_host = self.config.local_host
        if ipaddress.ip_address(local_host).is_unspecified:
            local_host = _route_local_address(self.config.server_host, self.config.server_port)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(local_host, 0),
            family=socket.AF_INET
            if ipaddress.ip_address(self.config.server_host).version == 4
            else socket.AF_INET6,
        )
        request_endpoint = (
            str(ipaddress.ip_address(self.config.server_host)),
            self.config.server_port,
        )
        host, port = transport.get_extra_info("sockname")[:2]
        local_endpoint = (str(ipaddress.ip_address(host)), int(port))
        attempt_hashes: list[str] = []
        last_request = b""
        try:
            for attempt in range(1, self.config.max_retries + 2):
                t1_wall_ns = self.clock.wall_time_ns()
                t1_mono_ns = self.clock.monotonic_ns()
                t1_raw = encode_ntp_timestamp(t1_wall_ns)
                request = bytearray(_PACKET_BYTES)
                request[0] = (4 << 3) | 3
                request[40:48] = t1_raw.to_bytes(8, "big")
                last_request = bytes(request)
                request_hash = hashlib.sha256(last_request).hexdigest()
                attempt_hashes.append(request_hash)
                transport.sendto(last_request, request_endpoint)
                try:
                    response, raw_endpoint, t4_wall_ns, t4_mono_ns = await asyncio.wait_for(
                        protocol.queue.get(),
                        timeout=self.config.timeout_seconds,
                    )
                except TimeoutError:
                    if attempt > self.config.max_retries:
                        raise NtpClientError(
                            "ntp_timeout",
                            "NTP query retry limit exceeded",
                            request_sha256=request_hash,
                        ) from None
                    continue
                response_endpoint = (str(ipaddress.ip_address(raw_endpoint[0])), raw_endpoint[1])
                if response_endpoint != request_endpoint:
                    raise NtpClientError(
                        "ntp_source",
                        "NTP response endpoint differs from request endpoint",
                        request_sha256=request_hash,
                        response_sha256=hashlib.sha256(response).hexdigest(),
                    )
                return _parse_response(
                    config=self.config,
                    request=last_request,
                    response=response,
                    request_endpoint=request_endpoint,
                    response_endpoint=response_endpoint,
                    local_endpoint=local_endpoint,
                    t1_wall_ns=t1_wall_ns,
                    t1_mono_ns=t1_mono_ns,
                    t4_wall_ns=t4_wall_ns,
                    t4_mono_ns=t4_mono_ns,
                    attempt=attempt,
                    attempt_hashes=tuple(attempt_hashes),
                    calibration=actual_calibration,
                )
            raise AssertionError("unreachable")
        finally:
            transport.close()
            await asyncio.sleep(0)


async def calibrate_scheduler_jitter(
    clock: NtpClock,
    *,
    sample_count: int = 32,
) -> NtpSchedulerCalibration:
    if sample_count <= 0:
        raise ValueError("scheduler calibration sample count must be positive")
    samples: list[int] = []
    for _ in range(sample_count):
        before = clock.monotonic_ns()
        await asyncio.sleep(0)
        after = clock.monotonic_ns()
        samples.append(max(0, after - before))
    ordered = sorted(samples)
    index = max(0, math.ceil(len(ordered) * 0.99) - 1)
    p99 = ordered[index]
    return NtpSchedulerCalibration(
        samples_ns=tuple(samples),
        p99_ns=p99,
        tolerance_ns=max(20_000_000, p99),
    )


def encode_ntp_timestamp(unix_ns: int) -> int:
    ntp_ns = unix_ns + _NTP_UNIX_EPOCH_SECONDS * _NANOSECONDS
    seconds, nanoseconds = divmod(ntp_ns, _NANOSECONDS)
    fraction = _round_ratio(nanoseconds * _NTP_FRACTION_SCALE, _NANOSECONDS)
    if fraction == _NTP_FRACTION_SCALE:
        seconds += 1
        fraction = 0
    return ((seconds & 0xFFFFFFFF) << 32) | fraction


def decode_ntp_timestamp(raw_u64: int, *, pivot_unix_ns: int) -> NtpTimestamp:
    if not 0 <= raw_u64 < 1 << 64:
        raise ValueError("NTP timestamp must be an unsigned 64-bit value")
    seconds_field = raw_u64 >> 32
    fraction_field = raw_u64 & 0xFFFFFFFF
    pivot_ntp_seconds = pivot_unix_ns // _NANOSECONDS + _NTP_UNIX_EPOCH_SECONDS
    pivot_era = pivot_ntp_seconds // _NTP_ERA_SECONDS
    candidates = []
    for era in (pivot_era - 1, pivot_era, pivot_era + 1):
        full_seconds = era * _NTP_ERA_SECONDS + seconds_field
        distance = abs(full_seconds - pivot_ntp_seconds)
        candidates.append((distance, era, full_seconds))
    candidates.sort()
    if len(candidates) > 1 and candidates[0][0] == candidates[1][0]:
        raise NtpClientError("ntp_era_ambiguous", "NTP timestamp is ambiguous across eras")
    _distance, era, full_seconds = candidates[0]
    unix_seconds = full_seconds - _NTP_UNIX_EPOCH_SECONDS
    fraction_ns = _round_ratio(fraction_field * _NANOSECONDS, _NTP_FRACTION_SCALE)
    if fraction_ns == _NANOSECONDS:
        unix_seconds += 1
        fraction_ns = 0
    return NtpTimestamp(
        seconds_field=seconds_field,
        fraction_field=fraction_field,
        era=era,
        unix_ns=unix_seconds * _NANOSECONDS + fraction_ns,
    )


def _parse_response(
    *,
    config: NtpClientConfig,
    request: bytes,
    response: bytes,
    request_endpoint: tuple[str, int],
    response_endpoint: tuple[str, int],
    local_endpoint: tuple[str, int],
    t1_wall_ns: int,
    t1_mono_ns: int,
    t4_wall_ns: int,
    t4_mono_ns: int,
    attempt: int,
    attempt_hashes: tuple[str, ...],
    calibration: NtpSchedulerCalibration,
) -> NtpSample:
    request_hash = hashlib.sha256(request).hexdigest()
    response_hash = hashlib.sha256(response).hexdigest()
    if len(response) != _PACKET_BYTES or len(response) > config.max_response_bytes:
        raise NtpClientError(
            "ntp_packet_size",
            "NTP response must be exactly 48 bytes in V1",
            request_sha256=request_hash,
            response_sha256=response_hash,
        )
    first, stratum, poll, precision = struct.unpack("!BBBB", response[:4])
    leap = first >> 6
    version = (first >> 3) & 0x7
    mode = first & 0x7
    poll = _signed_octet(poll)
    precision = _signed_octet(precision)
    if version != 4 or mode != 4:
        raise NtpClientError("ntp_header", "NTP response must be version 4 server mode")
    root_delay_raw = struct.unpack("!i", response[4:8])[0]
    root_dispersion_raw = struct.unpack("!I", response[8:12])[0]
    root_delay_ns = _fixed_16_16_ns(root_delay_raw)
    root_dispersion_ns = _fixed_16_16_ns(root_dispersion_raw)
    root_distance_ns = _round_ratio(root_delay_ns, 2) + root_dispersion_ns
    if root_distance_ns < 0 or root_distance_ns > config.max_root_distance_ns:
        raise NtpClientError("ntp_root_distance", "NTP root distance is outside policy")
    reference_id = response[12:16]
    reference_id_text = _reference_id_text(reference_id, stratum)
    reference_raw = int.from_bytes(response[16:24], "big")
    originate_raw = int.from_bytes(response[24:32], "big")
    receive_raw = int.from_bytes(response[32:40], "big")
    transmit_raw = int.from_bytes(response[40:48], "big")
    request_transmit_raw = int.from_bytes(request[40:48], "big")
    if originate_raw == 0 or originate_raw != request_transmit_raw:
        raise NtpClientError(
            "ntp_originate",
            "NTP originate timestamp does not match the request",
            request_sha256=request_hash,
            response_sha256=response_hash,
        )
    t1 = decode_ntp_timestamp(request_transmit_raw, pivot_unix_ns=t1_wall_ns)
    t4 = NtpTimestamp(
        seconds_field=encode_ntp_timestamp(t4_wall_ns) >> 32,
        fraction_field=encode_ntp_timestamp(t4_wall_ns) & 0xFFFFFFFF,
        era=(t4_wall_ns // _NANOSECONDS + _NTP_UNIX_EPOCH_SECONDS) // _NTP_ERA_SECONDS,
        unix_ns=t4_wall_ns,
    )
    reference = (
        None
        if reference_raw == 0
        else decode_ntp_timestamp(reference_raw, pivot_unix_ns=t4_wall_ns)
    )
    t2 = None if receive_raw == 0 else decode_ntp_timestamp(receive_raw, pivot_unix_ns=t4_wall_ns)
    t3 = None if transmit_raw == 0 else decode_ntp_timestamp(transmit_raw, pivot_unix_ns=t4_wall_ns)
    monotonic_elapsed = t4_mono_ns - t1_mono_ns
    wall_elapsed = t4_wall_ns - t1_wall_ns
    divergence = abs(wall_elapsed - monotonic_elapsed)
    if monotonic_elapsed < 0 or divergence > max(
        config.max_wall_monotonic_divergence_ns,
        calibration.tolerance_ns,
    ):
        raise NtpClientError("ntp_host_clock_changed", "host wall clock changed during NTP query")
    status = NtpSampleStatus.VALID
    kiss_code: str | None = None
    offset_ns: int | None = None
    delay_ns: int | None = None
    if stratum == 0:
        status = NtpSampleStatus.KISS_OF_DEATH
        kiss_code = reference_id.decode("ascii", errors="replace")
        if not kiss_code.strip():
            raise NtpClientError("ntp_kod_code", "KoD response has an empty kiss code")
    elif leap == 3 or stratum >= 16:
        status = NtpSampleStatus.UNSYNCHRONIZED
    elif not 1 <= stratum <= 15:
        raise NtpClientError("ntp_stratum", "NTP stratum is invalid")
    else:
        if t2 is None or t3 is None or reference is None:
            raise NtpClientError(
                "ntp_zero_timestamp", "synchronized NTP response contains a zero timestamp"
            )
        if t3.unix_ns < t2.unix_ns:
            raise NtpClientError(
                "ntp_server_time", "NTP transmit timestamp precedes receive timestamp"
            )
        offset_ns = _round_ratio((t2.unix_ns - t1.unix_ns) + (t3.unix_ns - t4.unix_ns), 2)
        delay_ns = (t4.unix_ns - t1.unix_ns) - (t3.unix_ns - t2.unix_ns)
        if delay_ns < -calibration.tolerance_ns:
            raise NtpClientError(
                "ntp_negative_delay", "NTP delay is negative beyond calibrated tolerance"
            )
    return NtpSample(
        status=status,
        request_endpoint=request_endpoint,
        response_endpoint=response_endpoint,
        local_endpoint=local_endpoint,
        leap_indicator=leap,
        version=version,
        mode=mode,
        stratum=stratum,
        poll=poll,
        precision=precision,
        root_delay_ns=root_delay_ns,
        root_dispersion_ns=root_dispersion_ns,
        root_distance_ns=root_distance_ns,
        reference_id_raw=reference_id,
        reference_id_text=reference_id_text,
        kiss_code=kiss_code,
        reference_timestamp=reference,
        client_transmit_timestamp=t1,
        server_receive_timestamp=t2,
        server_transmit_timestamp=t3,
        client_receive_timestamp=t4,
        offset_ns=offset_ns,
        delay_ns=delay_ns,
        monotonic_elapsed_ns=monotonic_elapsed,
        wall_monotonic_divergence_ns=divergence,
        attempt_count=attempt,
        request_attempt_sha256=attempt_hashes,
        request_raw=request,
        response_raw=response,
        request_sha256=request_hash,
        response_sha256=response_hash,
        calibration_profile_sha256=calibration.profile_sha256,
        calibrated_tolerance_ns=calibration.tolerance_ns,
    )


def _fixed_16_16_ns(value: int) -> int:
    return _round_ratio(value * _NANOSECONDS, 1 << 16)


def _round_ratio(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        raise ValueError("denominator must be positive")
    sign = -1 if numerator < 0 else 1
    absolute = abs(numerator)
    quotient, remainder = divmod(absolute, denominator)
    if remainder * 2 >= denominator:
        quotient += 1
    return sign * quotient


def _integer_median(values: list[int | None]) -> int | None:
    actual = sorted(value for value in values if value is not None)
    if not actual:
        return None
    middle = len(actual) // 2
    if len(actual) % 2:
        return actual[middle]
    return _round_ratio(actual[middle - 1] + actual[middle], 2)


def _signed_octet(value: int) -> int:
    return value - 256 if value >= 128 else value


def _reference_id_text(reference_id: bytes, stratum: int) -> str:
    if stratum in {0, 1}:
        return reference_id.decode("ascii", errors="replace")
    return reference_id.hex()


def _route_local_address(server_host: str, server_port: int) -> str:
    family = socket.AF_INET if ipaddress.ip_address(server_host).version == 4 else socket.AF_INET6
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.connect((server_host, server_port))
        return str(ipaddress.ip_address(probe.getsockname()[0]))
    finally:
        probe.close()


def _jsonable(value: object) -> object:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value
