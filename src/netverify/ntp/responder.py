"""Bounded NTPv4 virtual-clock responder with fail-closed listener policy."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import secrets
import socket
import struct
import time
from collections import deque
from dataclasses import asdict, dataclass
from enum import Enum

from netverify.windows import (
    AddressFamily,
    ListenerEndpointPlan,
    ListenerScope,
    TransportProtocol,
    WindowsPreflightLease,
    WindowsPreflightPlan,
    WindowsPreflightService,
)

from .client import NtpMutationBoundary, encode_ntp_timestamp

_PACKET_BYTES = 48
_NANOSECONDS = 1_000_000_000
_MAX_LEASE_SECONDS = 24 * 60 * 60


class NtpResponderError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class NtpResponderDisposition(str, Enum):
    SENT = "sent"
    DROPPED_PROFILE = "dropped_profile"
    MALFORMED_SENT = "malformed_sent"
    DENIED_CIDR = "denied_cidr"
    DENIED_RATE = "denied_rate"
    DENIED_LEASE = "denied_lease"
    DENIED_LIMIT = "denied_limit"
    INVALID_REQUEST = "invalid_request"


@dataclass(frozen=True, slots=True)
class NtpVirtualClockProfile:
    offset_ns: int = 0
    drift_ppb: int = 0
    jitter_ns: int = 0
    jitter_seed: int = 0
    stratum: int = 2
    leap_indicator: int = 0
    kiss_code: str | None = None
    response_delay_seconds: float = 0.0
    drop_every_n: int = 0
    malformed_every_n: int = 0
    malformed_response_bytes: int = 20
    root_delay_ns: int = 2_000_000
    root_dispersion_ns: int = 1_000_000
    reference_id: bytes = bytes((192, 0, 2, 1))

    def __post_init__(self) -> None:
        if isinstance(self.offset_ns, bool) or not isinstance(self.offset_ns, int):
            raise TypeError("NTP virtual clock offset must be an integer")
        if isinstance(self.drift_ppb, bool) or not isinstance(self.drift_ppb, int):
            raise TypeError("NTP virtual clock drift must be an integer")
        if abs(self.drift_ppb) > 1_000_000_000:
            raise ValueError("NTP virtual clock drift exceeds the bounded profile")
        if isinstance(self.jitter_ns, bool) or not isinstance(self.jitter_ns, int):
            raise TypeError("NTP jitter must be an integer")
        if isinstance(self.jitter_seed, bool) or not isinstance(self.jitter_seed, int):
            raise TypeError("NTP jitter seed must be an integer")
        if (
            isinstance(self.response_delay_seconds, bool)
            or not isinstance(self.response_delay_seconds, int | float)
            or self.response_delay_seconds < 0
            or self.response_delay_seconds > 60
            or not math.isfinite(self.response_delay_seconds)
        ):
            raise ValueError("NTP response delay must be finite and between 0 and 60 seconds")
        if not 0 <= self.leap_indicator <= 3:
            raise ValueError("NTP leap indicator must be between 0 and 3")
        if self.kiss_code is None:
            if not 1 <= self.stratum <= 16:
                raise ValueError("NTP responder stratum must be between 1 and 16")
        else:
            try:
                encoded_kiss = self.kiss_code.encode("ascii")
            except UnicodeEncodeError as cause:
                raise ValueError("NTP kiss code must be ASCII") from cause
            if len(encoded_kiss) != 4:
                raise ValueError("NTP kiss code must be exactly four ASCII bytes")
        for name in ("drop_every_n", "malformed_every_n"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not 1 <= self.malformed_response_bytes < _PACKET_BYTES:
            raise ValueError("malformed NTP response length must be between 1 and 47")
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in (self.root_delay_ns, self.root_dispersion_ns)
        ):
            raise TypeError("NTP root delay and dispersion must be integers")
        if self.root_dispersion_ns < 0:
            raise ValueError("NTP root dispersion must not be negative")
        _encode_signed_fixed(self.root_delay_ns)
        _encode_unsigned_fixed(self.root_dispersion_ns)
        if not isinstance(self.reference_id, bytes) or len(self.reference_id) != 4:
            raise ValueError("NTP reference ID must be exactly four bytes")

    @property
    def manifest(self) -> dict[str, object]:
        payload = asdict(self)
        payload["reference_id"] = self.reference_id.hex()
        payload["type"] = "netverify.ntp.virtual-clock.v1"
        return payload

    @property
    def profile_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class NtpResponderConfig:
    host: str = "127.0.0.1"
    port: int = 123
    client_cidrs: tuple[str, ...] = ("127.0.0.0/8",)
    max_requests_per_second: int = 100
    max_requests: int = 100_000
    max_inflight_requests: int = 256
    max_tracked_clients: int = 1_024
    max_request_bytes: int = 512
    lease_seconds: int = 300
    selected_interface_index: int | None = None
    firewall_rule_name: str | None = None
    program_path: str | None = None
    lease_id: str | None = None

    def __post_init__(self) -> None:
        host = ipaddress.ip_address(self.host)
        if host.is_unspecified or host.is_multicast:
            raise ValueError("NTP responder requires one exact loopback or lab-NIC address")
        if not 0 <= self.port <= 65535:
            raise ValueError("NTP responder port must be between 0 and 65535")
        if not self.client_cidrs:
            raise ValueError("NTP responder requires a client CIDR allowlist")
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in self.client_cidrs)
        if any(network.version != host.version for network in networks):
            raise ValueError("NTP responder client CIDRs must match the listener address family")
        if len(networks) != len(set(networks)):
            raise ValueError("NTP responder client CIDRs must be unique")
        for name in (
            "max_requests_per_second",
            "max_requests",
            "max_inflight_requests",
            "max_tracked_clients",
            "max_request_bytes",
            "lease_seconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_request_bytes < _PACKET_BYTES:
            raise ValueError("NTP request byte limit must accept one base packet")
        if self.lease_seconds > _MAX_LEASE_SECONDS:
            raise ValueError("NTP responder lease exceeds 24 hours")
        if not host.is_loopback:
            if self.port == 0:
                raise ValueError("lab-NIC NTP responder requires an explicit port")


@dataclass(frozen=True, slots=True)
class NtpResponderPreflightReceipt:
    mode: str
    ready: bool
    checked_at_ns: int
    endpoint_set_sha256: str
    issue_codes: tuple[str, ...]
    owner_check: str
    excluded_range_check: str
    firewall_check: str
    w32time_check: str
    service_actions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NtpResponderLedgerEntry:
    run_id: str
    sequence: int
    client_endpoint: tuple[str, int]
    disposition: NtpResponderDisposition
    reason: str
    request_bytes: int
    response_bytes: int
    request_sha256: str
    response_sha256: str | None
    received_real_ns: int
    server_receive_virtual_ns: int | None
    server_transmit_virtual_ns: int | None
    injected_jitter_ns: int | None
    injected_delay_ns: int
    profile_sha256: str
    lease_id: str

    @property
    def result_key(self) -> str:
        payload = asdict(self)
        payload["disposition"] = self.disposition.value
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class NtpResponderStats:
    received: int
    sent: int
    malformed_sent: int
    dropped_profile: int
    denied_cidr: int
    denied_rate: int
    denied_lease: int
    denied_limit: int
    invalid_request: int
    response_bytes: int


class _NtpResponderProtocol(asyncio.DatagramProtocol):
    def __init__(self, responder: NtpResponder) -> None:
        self.responder = responder
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.responder._receive(bytes(data), (str(addr[0]), int(addr[1])))


class NtpResponder:
    mutation_boundary = NtpMutationBoundary()

    def __init__(
        self,
        config: NtpResponderConfig,
        profile: NtpVirtualClockProfile,
        *,
        preflight_service: WindowsPreflightService | None = None,
    ) -> None:
        self.config = config
        self.profile = profile
        self.preflight_service = preflight_service
        self.run_id = secrets.token_hex(16)
        self.lease_id = config.lease_id or self.run_id
        self.ledger: list[NtpResponderLedgerEntry] = []
        self.preflight_receipt: NtpResponderPreflightReceipt | None = None
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _NtpResponderProtocol | None = None
        self._preflight_lease: WindowsPreflightLease | None = None
        self._bound_endpoint: tuple[str, int] | None = None
        self._real_anchor_ns = 0
        self._monotonic_anchor_ns = 0
        self._lease_expires_ns = 0
        self._sequence = 0
        self._client_windows: dict[str, deque[int]] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._closed = False
        self._counts = {disposition: 0 for disposition in NtpResponderDisposition}
        self._response_bytes = 0

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._bound_endpoint is None:
            raise NtpResponderError("ntp_responder_state", "NTP responder is not running")
        return self._bound_endpoint

    @property
    def stats(self) -> NtpResponderStats:
        return NtpResponderStats(
            received=self._sequence,
            sent=self._counts[NtpResponderDisposition.SENT],
            malformed_sent=self._counts[NtpResponderDisposition.MALFORMED_SENT],
            dropped_profile=self._counts[NtpResponderDisposition.DROPPED_PROFILE],
            denied_cidr=self._counts[NtpResponderDisposition.DENIED_CIDR],
            denied_rate=self._counts[NtpResponderDisposition.DENIED_RATE],
            denied_lease=self._counts[NtpResponderDisposition.DENIED_LEASE],
            denied_limit=self._counts[NtpResponderDisposition.DENIED_LIMIT],
            invalid_request=self._counts[NtpResponderDisposition.INVALID_REQUEST],
            response_bytes=self._response_bytes,
        )

    async def start(self) -> tuple[str, int]:
        if self._transport is not None:
            return self.endpoint
        if self._closed:
            raise NtpResponderError("ntp_responder_state", "closed responder cannot restart")
        host = ipaddress.ip_address(self.config.host)
        requires_windows_preflight = self.config.port == 123 and host.is_loopback
        bound_socket: socket.socket | None = None
        if not host.is_loopback:
            family = socket.AF_INET if host.version == 4 else socket.AF_INET6
            bound_socket = socket.socket(family, socket.SOCK_DGRAM)
            try:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    bound_socket.setsockopt(
                        socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1
                    )
                bound_socket.bind((self.config.host, self.config.port))
                bound_socket.setblocking(False)
            except OSError as cause:
                bound_socket.close()
                raise NtpResponderError(
                    "ntp_lab_bind_failed",
                    f"{self.config.host}:{self.config.port} UDP 소켓을 열지 못했습니다: {cause}",
                ) from cause
            endpoint_payload = (
                f"UDP|{host}|{self.config.port}|{','.join(self.config.client_cidrs)}|"
                f"{self.lease_id}"
            ).encode()
            self.preflight_receipt = NtpResponderPreflightReceipt(
                mode="lab_exact_bind_user_confirmed",
                ready=True,
                checked_at_ns=time.time_ns(),
                endpoint_set_sha256=hashlib.sha256(endpoint_payload).hexdigest(),
                issue_codes=(),
                owner_check="exclusive_bind",
                excluded_range_check="exclusive_bind",
                firewall_check="user_confirmed_external_rule",
                w32time_check="exclusive_bind",
            )
        elif requires_windows_preflight:
            if self.preflight_service is None:
                raise NtpResponderError(
                    "ntp_preflight_required",
                    "UDP/123 and lab-NIC listeners require Windows owner/range/firewall preflight",
                )
            plan = self._preflight_plan(host)
            self._preflight_lease = self.preflight_service.preflight(plan)
            report = self._preflight_lease.report
            self.preflight_receipt = NtpResponderPreflightReceipt(
                mode="windows_read_only_prebound",
                ready=report.ready,
                checked_at_ns=report.checked_at_ns,
                endpoint_set_sha256=report.endpoint_set_sha256,
                issue_codes=tuple(issue.code for issue in report.issues),
                owner_check="checked_no_service_stop",
                excluded_range_check="checked",
                firewall_check=report.firewall.state,
                w32time_check="owner_service_inspected_no_mutation",
            )
            if not report.ready:
                issue_codes = ", ".join(issue.code for issue in report.issues)
                local_reason = report.local.reason or report.local.error_code or "unknown"
                owner_issue = next(
                    (
                        issue
                        for issue in report.issues
                        if issue.code == "ENDPOINT_OWNED_BY_ANOTHER_PROCESS"
                    ),
                    None,
                )
                self._preflight_lease.close()
                if owner_issue is not None and "W32Time" in owner_issue.message:
                    raise NtpResponderError(
                        "ntp_udp123_owned_by_w32time",
                        "UDP/123을 Windows 시간 서비스(W32Time)가 사용 중입니다. "
                        "표준 포트로 실행하려면 W32Time을 먼저 중지해야 합니다.",
                    )
                raise NtpResponderError(
                    "ntp_preflight_failed",
                    "Windows UDP listener preflight failed: "
                    f"{local_reason}"
                    + (f" (issues: {issue_codes})" if issue_codes else ""),
                )
            sockets = self._preflight_lease.take_bound_sockets()
            if len(sockets) != 1:
                for item in sockets:
                    item.close()
                raise NtpResponderError(
                    "ntp_preflight_socket", "preflight returned an invalid socket set"
                )
            bound_socket = sockets[0]
            bound_socket.setblocking(False)
        else:
            endpoint_payload = f"UDP|{host}|{self.config.port}|{self.lease_id}".encode()
            self.preflight_receipt = NtpResponderPreflightReceipt(
                mode="loopback_dynamic_no_mutation",
                ready=True,
                checked_at_ns=time.time_ns(),
                endpoint_set_sha256=hashlib.sha256(endpoint_payload).hexdigest(),
                issue_codes=(),
                owner_check="exclusive_bind",
                excluded_range_check="not_required_non_udp123",
                firewall_check="loopback_no_rule",
                w32time_check="not_required_non_udp123",
            )
        loop = asyncio.get_running_loop()
        try:
            if bound_socket is None:
                transport, protocol = await loop.create_datagram_endpoint(
                    lambda: _NtpResponderProtocol(self),
                    local_addr=(self.config.host, self.config.port),
                    family=socket.AF_INET if host.version == 4 else socket.AF_INET6,
                )
            else:
                transport, protocol = await loop.create_datagram_endpoint(
                    lambda: _NtpResponderProtocol(self),
                    sock=bound_socket,
                )
        except Exception:
            if bound_socket is not None:
                bound_socket.close()
            if self._preflight_lease is not None:
                self._preflight_lease.close()
            raise
        self._transport = transport
        self._protocol = protocol
        bound_host, bound_port = transport.get_extra_info("sockname")[:2]
        self._bound_endpoint = (str(ipaddress.ip_address(bound_host)), int(bound_port))
        self._real_anchor_ns = time.time_ns()
        self._monotonic_anchor_ns = time.monotonic_ns()
        self._lease_expires_ns = (
            self._monotonic_anchor_ns + self.config.lease_seconds * _NANOSECONDS
        )
        return self.endpoint

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._transport is not None:
            self._transport.close()
        for task in tuple(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*tuple(self._tasks), return_exceptions=True)
        if self._preflight_lease is not None:
            self._preflight_lease.close()
        await asyncio.sleep(0)

    async def __aenter__(self) -> NtpResponder:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _preflight_plan(
        self, host: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> WindowsPreflightPlan:
        scope = ListenerScope.LOOPBACK if host.is_loopback else ListenerScope.LAB_NIC
        endpoint = ListenerEndpointPlan(
            endpoint_id=f"ntp-{self.run_id}",
            family=AddressFamily.IPV4 if host.version == 4 else AddressFamily.IPV6,
            protocol=TransportProtocol.UDP,
            address=str(host),
            port=self.config.port,
            scope=scope,
            selected_interface_index=self.config.selected_interface_index,
            remote_cidrs=self.config.client_cidrs,
            firewall_rule_name=self.config.firewall_rule_name,
            program_path=self.config.program_path,
            lease_id=self.config.lease_id,
            lease_seconds=self.config.lease_seconds,
        )
        return WindowsPreflightPlan(
            endpoints=(endpoint,),
            safety_classes=frozenset({"LAB_LISTENER", "NTP_VIRTUAL_CLOCK"}),
            require_firewall_scoped=False,
            require_remote_probe_verified=False,
        )

    def _receive(self, request: bytes, raw_client: tuple[str, int]) -> None:
        if self._closed or self._transport is None:
            return
        self._sequence += 1
        sequence = self._sequence
        received_real_ns = time.time_ns()
        client = (str(ipaddress.ip_address(raw_client[0])), int(raw_client[1]))
        if sequence > self.config.max_requests:
            if sequence == self.config.max_requests + 1:
                self._record_denial(
                    sequence,
                    client,
                    request,
                    received_real_ns,
                    NtpResponderDisposition.DENIED_LIMIT,
                    "request_limit",
                )
            return
        client_address = ipaddress.ip_address(client[0])
        if not any(
            client_address in ipaddress.ip_network(cidr, strict=False)
            for cidr in self.config.client_cidrs
        ):
            self._record_denial(
                sequence,
                client,
                request,
                received_real_ns,
                NtpResponderDisposition.DENIED_CIDR,
                "client_cidr",
            )
            return
        monotonic_ns = time.monotonic_ns()
        if monotonic_ns >= self._lease_expires_ns:
            self._record_denial(
                sequence,
                client,
                request,
                received_real_ns,
                NtpResponderDisposition.DENIED_LEASE,
                "lease_expired",
            )
            return
        if not self._admit_rate(client[0], monotonic_ns):
            self._record_denial(
                sequence,
                client,
                request,
                received_real_ns,
                NtpResponderDisposition.DENIED_RATE,
                "client_rate",
            )
            return
        if (
            len(request) != _PACKET_BYTES
            or len(request) > self.config.max_request_bytes
            or ((request[0] >> 3) & 0x7) != 4
            or (request[0] & 0x7) != 3
            or int.from_bytes(request[40:48], "big") == 0
        ):
            self._record_denial(
                sequence,
                client,
                request,
                received_real_ns,
                NtpResponderDisposition.INVALID_REQUEST,
                "ntpv4_client_request",
            )
            return
        jitter_ns = self._jitter(sequence)
        receive_virtual_ns = self._virtual_time(received_real_ns, jitter_ns)
        if self.profile.drop_every_n and sequence % self.profile.drop_every_n == 0:
            self._record(
                sequence=sequence,
                client=client,
                disposition=NtpResponderDisposition.DROPPED_PROFILE,
                reason="profile_drop",
                request=request,
                response=None,
                received_real_ns=received_real_ns,
                receive_virtual_ns=receive_virtual_ns,
                transmit_virtual_ns=None,
                jitter_ns=jitter_ns,
            )
            return
        if len(self._tasks) >= self.config.max_inflight_requests:
            self._record_denial(
                sequence,
                client,
                request,
                received_real_ns,
                NtpResponderDisposition.DENIED_LIMIT,
                "inflight_limit",
            )
            return
        task = asyncio.create_task(
            self._respond(
                sequence, client, request, received_real_ns, receive_virtual_ns, jitter_ns
            )
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _respond(
        self,
        sequence: int,
        client: tuple[str, int],
        request: bytes,
        received_real_ns: int,
        receive_virtual_ns: int,
        jitter_ns: int,
    ) -> None:
        if self.profile.response_delay_seconds:
            await asyncio.sleep(self.profile.response_delay_seconds)
        if self._closed or self._transport is None:
            return
        transmit_virtual_ns = self._virtual_time(time.time_ns(), jitter_ns)
        response = self._response_packet(request, receive_virtual_ns, transmit_virtual_ns)
        malformed = bool(
            self.profile.malformed_every_n and sequence % self.profile.malformed_every_n == 0
        )
        if malformed:
            response = response[: self.profile.malformed_response_bytes]
            disposition = NtpResponderDisposition.MALFORMED_SENT
            reason = "profile_malformed"
        else:
            disposition = NtpResponderDisposition.SENT
            reason = "response"
        if len(response) > len(request):
            raise NtpResponderError("ntp_amplification", "response exceeds request size")
        self._transport.sendto(response, client)
        self._response_bytes += len(response)
        self._record(
            sequence=sequence,
            client=client,
            disposition=disposition,
            reason=reason,
            request=request,
            response=response,
            received_real_ns=received_real_ns,
            receive_virtual_ns=receive_virtual_ns,
            transmit_virtual_ns=transmit_virtual_ns,
            jitter_ns=jitter_ns,
        )

    def _response_packet(
        self,
        request: bytes,
        receive_virtual_ns: int,
        transmit_virtual_ns: int,
    ) -> bytes:
        stratum = 0 if self.profile.kiss_code is not None else self.profile.stratum
        reference_id = (
            self.profile.kiss_code.encode("ascii")
            if self.profile.kiss_code is not None
            else self.profile.reference_id
        )
        return struct.pack(
            "!BBBbiI4sQQQQ",
            (self.profile.leap_indicator << 6) | (4 << 3) | 4,
            stratum,
            request[2],
            -20,
            _encode_signed_fixed(self.profile.root_delay_ns),
            _encode_unsigned_fixed(self.profile.root_dispersion_ns),
            reference_id,
            encode_ntp_timestamp(transmit_virtual_ns - _NANOSECONDS),
            int.from_bytes(request[40:48], "big"),
            encode_ntp_timestamp(receive_virtual_ns),
            encode_ntp_timestamp(transmit_virtual_ns),
        )

    def _virtual_time(self, real_ns: int, jitter_ns: int) -> int:
        elapsed_ns = real_ns - self._real_anchor_ns
        drift_ns = _round_ratio(elapsed_ns * self.profile.drift_ppb, _NANOSECONDS)
        return real_ns + self.profile.offset_ns + drift_ns + jitter_ns

    def _jitter(self, sequence: int) -> int:
        if self.profile.jitter_ns == 0:
            return 0
        payload = f"{self.profile.jitter_seed}:{sequence}".encode("ascii")
        raw = int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")
        width = self.profile.jitter_ns * 2 + 1
        return raw % width - self.profile.jitter_ns

    def _admit_rate(self, client_address: str, now_ns: int) -> bool:
        window = self._client_windows.get(client_address)
        if window is None:
            if len(self._client_windows) >= self.config.max_tracked_clients:
                return False
            window = deque()
            self._client_windows[client_address] = window
        threshold = now_ns - _NANOSECONDS
        while window and window[0] <= threshold:
            window.popleft()
        if len(window) >= self.config.max_requests_per_second:
            return False
        window.append(now_ns)
        return True

    def _record_denial(
        self,
        sequence: int,
        client: tuple[str, int],
        request: bytes,
        received_real_ns: int,
        disposition: NtpResponderDisposition,
        reason: str,
    ) -> None:
        self._record(
            sequence=sequence,
            client=client,
            disposition=disposition,
            reason=reason,
            request=request,
            response=None,
            received_real_ns=received_real_ns,
            receive_virtual_ns=None,
            transmit_virtual_ns=None,
            jitter_ns=None,
        )

    def _record(
        self,
        *,
        sequence: int,
        client: tuple[str, int],
        disposition: NtpResponderDisposition,
        reason: str,
        request: bytes,
        response: bytes | None,
        received_real_ns: int,
        receive_virtual_ns: int | None,
        transmit_virtual_ns: int | None,
        jitter_ns: int | None,
    ) -> None:
        self._counts[disposition] += 1
        self.ledger.append(
            NtpResponderLedgerEntry(
                run_id=self.run_id,
                sequence=sequence,
                client_endpoint=client,
                disposition=disposition,
                reason=reason,
                request_bytes=len(request),
                response_bytes=0 if response is None else len(response),
                request_sha256=hashlib.sha256(request).hexdigest(),
                response_sha256=None if response is None else hashlib.sha256(response).hexdigest(),
                received_real_ns=received_real_ns,
                server_receive_virtual_ns=receive_virtual_ns,
                server_transmit_virtual_ns=transmit_virtual_ns,
                injected_jitter_ns=jitter_ns,
                injected_delay_ns=round(self.profile.response_delay_seconds * _NANOSECONDS),
                profile_sha256=self.profile.profile_sha256,
                lease_id=self.lease_id,
            )
        )


def _encode_signed_fixed(nanoseconds: int) -> int:
    value = _round_ratio(nanoseconds * (1 << 16), _NANOSECONDS)
    if not -(1 << 31) <= value < (1 << 31):
        raise ValueError("signed NTP 16.16 value is outside range")
    return value


def _encode_unsigned_fixed(nanoseconds: int) -> int:
    value = _round_ratio(nanoseconds * (1 << 16), _NANOSECONDS)
    if not 0 <= value < 1 << 32:
        raise ValueError("unsigned NTP 16.16 value is outside range")
    return value


def _round_ratio(numerator: int, denominator: int) -> int:
    sign = -1 if numerator < 0 else 1
    quotient, remainder = divmod(abs(numerator), denominator)
    if remainder * 2 >= denominator:
        quotient += 1
    return sign * quotient
