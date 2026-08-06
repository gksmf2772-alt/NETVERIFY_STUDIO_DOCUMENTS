"""Bounded TFTP server with per-request TIDs and atomic WRQ publication."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import struct
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol

from .path_policy import (
    FileTransferPathError,
    resolve_ftp_path,
    secure_root_usage,
    verify_open_handle,
)

_RRQ = 1
_WRQ = 2
_DATA = 3
_ACK = 4
_ERROR = 5
_OACK = 6
_DEFAULT_BLOCK_SIZE = 512
_MAX_BLOCK_SIZE = 65464


class TftpServerError(RuntimeError):
    def __init__(self, code: str, message: str, *, protocol_error: int = 0) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.protocol_error = protocol_error


@dataclass(frozen=True, slots=True)
class TftpServerBenchmarkProfile:
    block_size: int
    file_size: int
    rate_bytes_per_second: int
    concurrency: int
    duration_seconds: float

    def __post_init__(self) -> None:
        if not 8 <= self.block_size <= _MAX_BLOCK_SIZE:
            raise ValueError("TFTP server benchmark block size is outside RFC limits")
        if self.file_size < 0:
            raise ValueError("TFTP server benchmark file size must not be negative")
        if self.rate_bytes_per_second <= 0 or self.concurrency <= 0 or self.duration_seconds <= 0:
            raise ValueError(
                "TFTP server benchmark rate, concurrency, and duration must be positive"
            )

    @property
    def manifest(self) -> dict[str, object]:
        return {
            "block_size": self.block_size,
            "concurrency": self.concurrency,
            "duration_seconds": self.duration_seconds,
            "file_size": self.file_size,
            "rate_bytes_per_second": self.rate_bytes_per_second,
            "rate_scope": "per_transfer",
            "type": "netverify.tftp.server-benchmark.v1",
        }

    @property
    def profile_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TftpFirewallLease:
    lease_id: str
    run_id: str
    local_address: str
    local_port: int
    remote_address: str
    acquired_ns: int


class TftpFirewallLeaseBackend(Protocol):
    async def acquire(
        self,
        *,
        run_id: str,
        local_address: str,
        local_port: int,
        remote_address: str,
    ) -> TftpFirewallLease: ...

    async def release(self, lease: TftpFirewallLease) -> None: ...

    def active_for_run(self, run_id: str) -> tuple[TftpFirewallLease, ...]: ...


class LoopbackTftpFirewallLeaseBackend:
    """No OS mutation: a lease proof valid only for loopback-only traffic."""

    def __init__(self) -> None:
        self._active: dict[str, TftpFirewallLease] = {}

    async def acquire(
        self,
        *,
        run_id: str,
        local_address: str,
        local_port: int,
        remote_address: str,
    ) -> TftpFirewallLease:
        if (
            not ipaddress.ip_address(local_address).is_loopback
            or not ipaddress.ip_address(remote_address).is_loopback
        ):
            raise TftpServerError(
                "tftp_firewall_backend",
                "loopback firewall backend cannot authorize non-loopback traffic",
            )
        lease = TftpFirewallLease(
            lease_id=secrets.token_hex(16),
            run_id=run_id,
            local_address=str(ipaddress.ip_address(local_address)),
            local_port=local_port,
            remote_address=str(ipaddress.ip_address(remote_address)),
            acquired_ns=time.monotonic_ns(),
        )
        self._active[lease.lease_id] = lease
        return lease

    async def release(self, lease: TftpFirewallLease) -> None:
        self._active.pop(lease.lease_id, None)

    def active_for_run(self, run_id: str) -> tuple[TftpFirewallLease, ...]:
        return tuple(lease for lease in self._active.values() if lease.run_id == run_id)


@dataclass(frozen=True, slots=True)
class TftpServerConfig:
    root: Path
    host: str = "127.0.0.1"
    port: int = 1069
    client_cidrs: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    allow_read: bool = True
    allow_write: bool = True
    allow_overwrite: bool = False
    quota_bytes: int = 64 * 1024 * 1024
    max_file_bytes: int = 16 * 1024 * 1024
    max_sessions: int = 32
    timeout_seconds: float = 2.0
    max_timeout_option: int = 10
    max_retries: int = 5
    max_block_size: int = 1428
    max_packets_per_session: int = 1_000_000
    inbox_packets: int = 1024
    max_request_bytes: int = 4096
    max_options: int = 8
    max_quota_scan_entries: int = 100_000
    benchmark_profile: TftpServerBenchmarkProfile | None = None

    def __post_init__(self) -> None:
        root = Path(self.root)
        if not root.is_dir():
            raise ValueError("TFTP root must be an existing directory")
        ipaddress.ip_address(self.host)
        for cidr in self.client_cidrs:
            ipaddress.ip_network(cidr, strict=False)
        if not 0 <= self.port <= 65535:
            raise ValueError("TFTP port must be between 0 and 65535")
        if (
            self.quota_bytes <= 0
            or self.max_file_bytes <= 0
            or self.max_file_bytes > self.quota_bytes
        ):
            raise ValueError("TFTP file and quota limits are invalid")
        if not 8 <= self.max_block_size <= _MAX_BLOCK_SIZE:
            raise ValueError("TFTP maximum block size is outside RFC limits")
        if (
            self.timeout_seconds <= 0
            or not 1 <= self.max_timeout_option <= 255
            or self.max_retries < 0
        ):
            raise ValueError("TFTP timeout/retry policy is invalid")
        for name in (
            "max_sessions",
            "max_packets_per_session",
            "inbox_packets",
            "max_request_bytes",
            "max_options",
            "max_quota_scan_entries",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.benchmark_profile is not None:
            if self.benchmark_profile.block_size > self.max_block_size:
                raise ValueError("benchmark block size exceeds server limit")
            if self.benchmark_profile.file_size > self.max_file_bytes:
                raise ValueError("benchmark file size exceeds server limit")


@dataclass(frozen=True, slots=True)
class TftpServerTransferLedger:
    run_id: str
    operation: str
    request_endpoint: tuple[str, int]
    client_tid: tuple[str, int]
    server_tid: tuple[str, int]
    firewall_lease_id: str
    requested_options: tuple[tuple[str, str], ...]
    negotiated_options: tuple[tuple[str, str], ...]
    option_fallback: bool
    requested_path: str
    canonical_path: str | None
    opened_path: str | None
    path_policy_result: str
    block_size: int
    final_block: int | None
    blocks_transferred: int
    retry_count: int
    duplicate_count: int
    unknown_tid_count: int
    packet_send_count: int
    packet_receive_count: int
    byte_count: int
    final_sha256: str | None
    temporary_path: str | None
    cleanup_succeeded: bool
    result: str
    duration_ns: int
    measured_rate_bytes_per_second: float
    benchmark_profile_sha256: str | None

    @property
    def result_key(self) -> str:
        payload = {
            key: value.value if isinstance(value, Enum) else value
            for key, value in asdict(self).items()
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


class _MainProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: TftpServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        task = asyncio.create_task(
            self.server._handle_request(bytes(data), (str(addr[0]), int(addr[1])))
        )
        self.server._tasks.add(task)
        task.add_done_callback(self.server._tasks.discard)


class _SessionProtocol(asyncio.DatagramProtocol):
    def __init__(self, limit: int) -> None:
        self.queue: asyncio.Queue[tuple[bytes, tuple[str, int]]] = asyncio.Queue(maxsize=limit)
        self.transport: asyncio.DatagramTransport | None = None
        self.dropped = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            self.queue.put_nowait((bytes(data), (str(addr[0]), int(addr[1]))))
        except asyncio.QueueFull:
            self.dropped += 1


@dataclass(slots=True)
class _SessionStats:
    operation: str
    requested_path: str
    requested_options: tuple[tuple[str, str], ...]
    started_ns: int = field(default_factory=time.monotonic_ns)
    negotiated_options: tuple[tuple[str, str], ...] = ()
    option_fallback: bool = False
    canonical_path: str | None = None
    opened_path: str | None = None
    path_result: str = "not_checked"
    block_size: int = _DEFAULT_BLOCK_SIZE
    final_block: int | None = None
    blocks: int = 0
    retries: int = 0
    duplicates: int = 0
    unknown_tids: int = 0
    sent: int = 0
    received: int = 0
    byte_count: int = 0
    final_hash: str | None = None
    temporary_path: str | None = None
    cleanup: bool = True


class TftpServer:
    def __init__(
        self,
        config: TftpServerConfig,
        *,
        firewall_backend: TftpFirewallLeaseBackend | None = None,
    ) -> None:
        self.config = config
        self.run_id = secrets.token_hex(16)
        self.firewall_backend = firewall_backend or LoopbackTftpFirewallLeaseBackend()
        self.transfer_ledgers: list[TftpServerTransferLedger] = []
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _MainProtocol | None = None
        self._bound_endpoint: tuple[str, int] | None = None
        self._sessions: dict[tuple[tuple[str, int], int, str], _TftpSession] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._session_lock = asyncio.Lock()
        self._publish_lock = asyncio.Lock()
        self._closed = False
        self._benchmark_started: float | None = None

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._bound_endpoint is None:
            raise TftpServerError("tftp_server_state", "TFTP server is not running")
        return self._bound_endpoint

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

    @property
    def benchmark_manifest(self) -> dict[str, object] | None:
        return (
            None
            if self.config.benchmark_profile is None
            else self.config.benchmark_profile.manifest
        )

    async def start(self) -> tuple[str, int]:
        if self._transport is not None:
            return self.endpoint
        if (
            isinstance(self.firewall_backend, LoopbackTftpFirewallLeaseBackend)
            and not ipaddress.ip_address(self.config.host).is_loopback
        ):
            raise TftpServerError(
                "tftp_firewall_backend",
                "non-loopback listener requires an external firewall lease backend",
            )
        loop = asyncio.get_running_loop()
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: _MainProtocol(self),
            local_addr=(self.config.host, self.config.port),
            family=socket.AF_INET
            if ipaddress.ip_address(self.config.host).version == 4
            else socket.AF_INET6,
        )
        self._transport = transport
        self._protocol = protocol
        host, port = transport.get_extra_info("sockname")[:2]
        self._bound_endpoint = (str(ipaddress.ip_address(host)), int(port))
        if self.config.benchmark_profile is not None:
            self._benchmark_started = loop.time()
        return self.endpoint

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._transport is not None:
            self._transport.close()
        tasks = tuple(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)
        if self.firewall_backend.active_for_run(self.run_id):
            raise TftpServerError(
                "tftp_firewall_residual", "firewall leases remain after server close"
            )

    async def __aenter__(self) -> TftpServer:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _handle_request(self, packet: bytes, raw_client: tuple[str, int]) -> None:
        if self._closed or self._transport is None:
            return
        client = (str(ipaddress.ip_address(raw_client[0])), raw_client[1])
        if len(packet) > self.config.max_request_bytes:
            self._transport.sendto(_error_packet(4, "Request exceeds limit"), client)
            return
        try:
            opcode, filename, options = _parse_request(packet, self.config.max_options)
        except TftpServerError as exc:
            self._transport.sendto(_error_packet(exc.protocol_error or 4, exc.message), client)
            return
        client_ip = ipaddress.ip_address(client[0])
        if not any(
            client_ip in ipaddress.ip_network(cidr, strict=False)
            for cidr in self.config.client_cidrs
        ):
            self._transport.sendto(_error_packet(2, "Client address denied"), client)
            return
        key = (client, opcode, filename)
        async with self._session_lock:
            existing = self._sessions.get(key)
            if existing is not None:
                existing.retransmit_last_request_response()
                return
            limit = self.config.max_sessions
            if self.config.benchmark_profile is not None:
                limit = min(limit, self.config.benchmark_profile.concurrency)
                if (
                    self._benchmark_started is not None
                    and asyncio.get_running_loop().time() - self._benchmark_started
                    > self.config.benchmark_profile.duration_seconds
                ):
                    self._transport.sendto(_error_packet(0, "Benchmark duration elapsed"), client)
                    return
            if len(self._sessions) >= limit:
                self._transport.sendto(_error_packet(0, "Server session limit reached"), client)
                return
            try:
                session = await _TftpSession.create(self, key, client, opcode, filename, options)
            except Exception:
                self._transport.sendto(_error_packet(0, "Dynamic TID lease failed"), client)
                return
            self._sessions[key] = session
            task = asyncio.create_task(self._run_session(key, session))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _run_session(
        self,
        key: tuple[tuple[str, int], int, str],
        session: _TftpSession,
    ) -> None:
        result = "cancelled"
        try:
            result = await session.run()
        finally:
            try:
                await session.close()
            except Exception:
                session.stats.cleanup = False
                if result == "complete":
                    result = "cleanup_failed"
            active_lease_ids = {
                lease.lease_id for lease in self.firewall_backend.active_for_run(self.run_id)
            }
            session.stats.cleanup = (
                session.stats.cleanup and session.lease.lease_id not in active_lease_ids
            )
            session._record(result)
            async with self._session_lock:
                self._sessions.pop(key, None)


class _TftpSession:
    def __init__(
        self,
        server: TftpServer,
        key: tuple[tuple[str, int], int, str],
        client: tuple[str, int],
        opcode: int,
        filename: str,
        options: dict[str, str],
        transport: asyncio.DatagramTransport,
        protocol: _SessionProtocol,
        lease: TftpFirewallLease,
    ) -> None:
        self.server = server
        self.config = server.config
        self.key = key
        self.client = client
        self.opcode = opcode
        self.filename = filename
        self.options = options
        self.transport = transport
        self.protocol = protocol
        self.lease = lease
        self.server_tid = self._endpoint()
        self.stats = _SessionStats(
            operation="rrq" if opcode == _RRQ else "wrq",
            requested_path=filename,
            requested_options=tuple(options.items()),
        )
        self.last_packet: bytes | None = None
        self.effective_timeout = self.config.timeout_seconds
        self._closed = False

    @classmethod
    async def create(
        cls,
        server: TftpServer,
        key: tuple[tuple[str, int], int, str],
        client: tuple[str, int],
        opcode: int,
        filename: str,
        options: dict[str, str],
    ) -> _TftpSession:
        loop = asyncio.get_running_loop()
        protocol = _SessionProtocol(server.config.inbox_packets)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(server.config.host, 0),
            family=socket.AF_INET
            if ipaddress.ip_address(server.config.host).version == 4
            else socket.AF_INET6,
        )
        host, port = transport.get_extra_info("sockname")[:2]
        try:
            lease = await server.firewall_backend.acquire(
                run_id=server.run_id,
                local_address=str(ipaddress.ip_address(host)),
                local_port=int(port),
                remote_address=client[0],
            )
        except Exception:
            transport.close()
            raise
        return cls(server, key, client, opcode, filename, options, transport, protocol, lease)

    async def run(self) -> str:
        result = "complete"
        try:
            if self.opcode == _RRQ:
                await self._run_rrq()
            else:
                await self._run_wrq()
        except BaseException as exc:
            result = getattr(
                exc, "code", "cancelled" if isinstance(exc, asyncio.CancelledError) else "failed"
            )
            if not isinstance(exc, asyncio.CancelledError):
                error_code = getattr(exc, "protocol_error", 0) or _protocol_error_for(exc)
                self._send(_error_packet(error_code, _safe_error_text(exc)))
            if isinstance(exc, asyncio.CancelledError):
                raise
        return result

    async def _run_rrq(self) -> None:
        if not self.config.allow_read:
            raise TftpServerError("tftp_read_denied", "Read access denied", protocol_error=2)
        path = self._resolve_path()
        if not path.is_file():
            raise TftpServerError("tftp_not_found", "File not found", protocol_error=1)
        if path.stat().st_size > self.config.max_file_bytes:
            raise TftpServerError("tftp_file_limit", "File exceeds server limit", protocol_error=3)
        with path.open("rb") as opened:
            final_path = verify_open_handle(opened, self.config.root)
            content = opened.read(self.config.max_file_bytes + 1)
        self.stats.opened_path = str(final_path)
        self.stats.path_result = "allowed"
        negotiated = self._negotiate_options(rrq=True, transfer_size=len(content))
        self.stats.final_hash = hashlib.sha256(content).hexdigest()
        self.stats.byte_count = len(content)
        if negotiated:
            oack = _oack_packet(negotiated)
            response = await self._send_and_wait(oack, expected_opcode=_ACK, expected_block=0)
            if response[1] != 0:
                raise TftpServerError("tftp_sequence", "Expected ACK block 0", protocol_error=4)
        block_index = 0
        offset = 0
        while True:
            block_index += 1
            block = block_index & 0xFFFF
            payload = content[offset : offset + self.stats.block_size]
            offset += len(payload)
            packet = _data_packet(block, payload)
            await self._send_and_wait(packet, expected_opcode=_ACK, expected_block=block)
            self.stats.blocks += 1
            self.stats.final_block = block
            if self.server.config.benchmark_profile is not None:
                expected_elapsed = (
                    offset / self.server.config.benchmark_profile.rate_bytes_per_second
                )
                actual_elapsed = (time.monotonic_ns() - self.stats.started_ns) / 1_000_000_000
                if expected_elapsed > actual_elapsed:
                    await asyncio.sleep(expected_elapsed - actual_elapsed)
            if len(payload) < self.stats.block_size:
                break

    async def _run_wrq(self) -> None:
        if not self.config.allow_write:
            raise TftpServerError("tftp_write_denied", "Write access denied", protocol_error=2)
        path = self._resolve_path()
        if path.exists() and not path.is_file():
            raise TftpServerError(
                "tftp_target_type", "Target is not a regular file", protocol_error=2
            )
        if path.exists() and not self.config.allow_overwrite:
            raise TftpServerError("tftp_exists", "File already exists", protocol_error=6)
        if not path.parent.is_dir():
            raise TftpServerError(
                "tftp_parent", "Parent directory does not exist", protocol_error=2
            )
        negotiated = self._negotiate_options(rrq=False, transfer_size=None)
        declared_size = int(negotiated["tsize"]) if "tsize" in negotiated else None
        temporary = path.with_name(f".{path.name}.nvs-{secrets.token_hex(8)}.part")
        self.stats.temporary_path = str(temporary)
        output = None
        hasher = hashlib.sha256()
        try:
            output = temporary.open("xb")
            verify_open_handle(output, self.config.root)
            initial = _oack_packet(negotiated) if negotiated else _ack_packet(0)
            self._send(initial)
            expected_block = 1
            last_ack = initial
            retries_for_block = 0
            while True:
                try:
                    opcode, body = await self._receive()
                except TimeoutError:
                    if retries_for_block >= self.config.max_retries:
                        raise TftpServerError(
                            "tftp_retry_limit", "WRQ retry limit exceeded", protocol_error=0
                        ) from None
                    retries_for_block += 1
                    self.stats.retries += 1
                    self._send(last_ack)
                    continue
                if opcode == _ERROR:
                    raise TftpServerError(
                        "tftp_client_error", "Client aborted transfer", protocol_error=0
                    )
                if opcode != _DATA:
                    raise TftpServerError("tftp_sequence", "Expected DATA packet", protocol_error=4)
                block, payload = body
                previous = (expected_block - 1) & 0xFFFF
                if block == previous:
                    self.stats.duplicates += 1
                    self._send(_ack_packet(block))
                    continue
                if block != expected_block:
                    self.stats.duplicates += 1
                    self._send(_ack_packet(previous))
                    continue
                if len(payload) > self.stats.block_size:
                    raise TftpServerError(
                        "tftp_block_size", "DATA exceeds negotiated block size", protocol_error=4
                    )
                self.stats.byte_count += len(payload)
                if self.stats.byte_count > self.config.max_file_bytes:
                    raise TftpServerError(
                        "tftp_file_limit", "Upload exceeds file limit", protocol_error=3
                    )
                output.write(payload)
                hasher.update(payload)
                self.stats.blocks += 1
                self.stats.final_block = block
                last_ack = _ack_packet(block)
                retries_for_block = 0
                if len(payload) < self.stats.block_size:
                    break
                self._send(last_ack)
                expected_block = (expected_block + 1) & 0xFFFF
            output.flush()
            os.fsync(output.fileno())
            output.close()
            output = None
            self.stats.final_hash = hasher.hexdigest()
            if declared_size is not None and declared_size != self.stats.byte_count:
                raise TftpServerError(
                    "tftp_tsize", "Upload size differs from tsize", protocol_error=3
                )
            if temporary.stat().st_size != self.stats.byte_count:
                raise TftpServerError(
                    "tftp_temp_size", "Temporary upload size mismatch", protocol_error=3
                )
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != self.stats.final_hash:
                raise TftpServerError(
                    "tftp_temp_hash", "Temporary upload hash mismatch", protocol_error=3
                )
            async with self.server._publish_lock:
                used = secure_root_usage(
                    self.config.root, max_entries=self.config.max_quota_scan_entries
                )
                prior = path.stat().st_size if path.exists() else 0
                used_without_temp = used - temporary.stat().st_size
                if used_without_temp - prior + self.stats.byte_count > self.config.quota_bytes:
                    raise TftpServerError("tftp_quota", "User quota exceeded", protocol_error=3)
                if path.exists() and not self.config.allow_overwrite:
                    raise TftpServerError(
                        "tftp_overwrite_race", "Target appeared before publish", protocol_error=6
                    )
                os.replace(temporary, path)
                with path.open("rb") as published:
                    self.stats.opened_path = str(verify_open_handle(published, self.config.root))
            self.stats.cleanup = not temporary.exists()
            self.stats.path_result = "allowed"
            self._send(last_ack)
            await self._dally_final_wrq(last_ack, self.stats.final_block)
        finally:
            if output is not None:
                output.close()
            temporary.unlink(missing_ok=True)
            self.stats.cleanup = not temporary.exists()

    def _resolve_path(self) -> Path:
        try:
            path, _virtual = resolve_ftp_path(self.config.root, (), self.filename)
        except FileTransferPathError as exc:
            self.stats.path_result = exc.code
            raise TftpServerError(exc.code, exc.message, protocol_error=2) from exc
        self.stats.canonical_path = str(path)
        self.stats.path_result = "canonical_allowed"
        return path

    async def _dally_final_wrq(self, final_ack: bytes, final_block: int | None) -> None:
        if final_block is None:
            return
        duplicates = 0
        while duplicates <= self.config.max_retries:
            try:
                opcode, body = await self._receive()
            except TimeoutError:
                return
            if opcode == _DATA and body[0] == final_block:
                self.stats.duplicates += 1
                duplicates += 1
                self._send(final_ack)
                continue
            if opcode == _ERROR:
                return
            self.stats.duplicates += 1
        return

    def _negotiate_options(self, *, rrq: bool, transfer_size: int | None) -> dict[str, str]:
        negotiated: dict[str, str] = {}
        for key, value in self.options.items():
            try:
                number = int(value)
            except ValueError as exc:
                raise TftpServerError(
                    "tftp_option_value", "Option value must be numeric", protocol_error=8
                ) from exc
            if key == "blksize":
                if not 8 <= number <= self.config.max_block_size:
                    raise TftpServerError(
                        "tftp_option_blksize", "blksize exceeds profile", protocol_error=8
                    )
                negotiated[key] = str(number)
                self.stats.block_size = number
            elif key == "timeout":
                if not 1 <= number <= self.config.max_timeout_option:
                    raise TftpServerError(
                        "tftp_option_timeout", "timeout exceeds profile", protocol_error=8
                    )
                negotiated[key] = str(number)
                self.effective_timeout = float(number)
            elif key == "tsize":
                if rrq:
                    negotiated[key] = str(transfer_size)
                else:
                    if number < 0 or number > self.config.max_file_bytes:
                        raise TftpServerError(
                            "tftp_option_tsize", "tsize exceeds profile", protocol_error=8
                        )
                    negotiated[key] = str(number)
        if self.config.benchmark_profile is not None:
            profile = self.config.benchmark_profile
            if int(negotiated.get("blksize", _DEFAULT_BLOCK_SIZE)) != profile.block_size:
                raise TftpServerError(
                    "tftp_benchmark_blksize",
                    "Request differs from benchmark blksize",
                    protocol_error=8,
                )
            actual_size = transfer_size if rrq else int(negotiated.get("tsize", "-1"))
            if actual_size != profile.file_size:
                raise TftpServerError(
                    "tftp_benchmark_size",
                    "Transfer differs from benchmark file size",
                    protocol_error=8,
                )
        self.stats.negotiated_options = tuple(negotiated.items())
        self.stats.option_fallback = bool(self.options) and not negotiated
        return negotiated

    async def _send_and_wait(
        self,
        packet: bytes,
        *,
        expected_opcode: int,
        expected_block: int,
    ) -> tuple[int, object]:
        for attempt in range(self.config.max_retries + 1):
            self._send(packet)
            try:
                opcode, body = await self._receive()
            except TimeoutError:
                if attempt >= self.config.max_retries:
                    raise TftpServerError("tftp_retry_limit", "TFTP retry limit exceeded") from None
                self.stats.retries += 1
                continue
            if opcode == _ERROR:
                raise TftpServerError("tftp_client_error", "Client aborted transfer")
            if opcode == expected_opcode and body == expected_block:
                return opcode, body
            if opcode == expected_opcode and body == ((expected_block - 1) & 0xFFFF):
                self.stats.duplicates += 1
                continue
            self.stats.duplicates += 1
        raise AssertionError("unreachable")

    async def _receive(self) -> tuple[int, object]:
        deadline = asyncio.get_running_loop().time() + self.effective_timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError
            packet, raw_addr = await asyncio.wait_for(self.protocol.queue.get(), timeout=remaining)
            self.stats.received += 1
            if self.stats.received > self.config.max_packets_per_session:
                raise TftpServerError("tftp_packet_limit", "Session receive packet limit exceeded")
            addr = (str(ipaddress.ip_address(raw_addr[0])), raw_addr[1])
            if addr != self.client:
                self._send_to(_error_packet(5, "Unknown transfer ID"), addr)
                self.stats.unknown_tids += 1
                continue
            try:
                return _parse_session_packet(packet)
            except TftpServerError:
                self._send(_error_packet(4, "Illegal TFTP operation"))
                raise

    def _send(self, packet: bytes) -> None:
        self.last_packet = packet
        self._send_to(packet, self.client)

    def _send_to(self, packet: bytes, endpoint: tuple[str, int]) -> None:
        self.stats.sent += 1
        if self.stats.sent > self.config.max_packets_per_session:
            raise TftpServerError("tftp_packet_limit", "Session send packet limit exceeded")
        self.transport.sendto(packet, endpoint)

    def retransmit_last_request_response(self) -> None:
        if self.last_packet is not None:
            self.stats.retries += 1
            self._send(self.last_packet)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.transport.close()
        await self.server.firewall_backend.release(self.lease)
        await asyncio.sleep(0)

    def _endpoint(self) -> tuple[str, int]:
        host, port = self.transport.get_extra_info("sockname")[:2]
        return str(ipaddress.ip_address(host)), int(port)

    def _record(self, result: str) -> None:
        duration = time.monotonic_ns() - self.stats.started_ns
        rate = self.stats.byte_count / (duration / 1_000_000_000) if duration > 0 else 0.0
        self.server.transfer_ledgers.append(
            TftpServerTransferLedger(
                run_id=self.server.run_id,
                operation=self.stats.operation,
                request_endpoint=self.server.endpoint,
                client_tid=self.client,
                server_tid=self.server_tid,
                firewall_lease_id=self.lease.lease_id,
                requested_options=self.stats.requested_options,
                negotiated_options=self.stats.negotiated_options,
                option_fallback=self.stats.option_fallback,
                requested_path=self.stats.requested_path,
                canonical_path=self.stats.canonical_path,
                opened_path=self.stats.opened_path,
                path_policy_result=self.stats.path_result,
                block_size=self.stats.block_size,
                final_block=self.stats.final_block,
                blocks_transferred=self.stats.blocks,
                retry_count=self.stats.retries,
                duplicate_count=self.stats.duplicates,
                unknown_tid_count=self.stats.unknown_tids,
                packet_send_count=self.stats.sent,
                packet_receive_count=self.stats.received,
                byte_count=self.stats.byte_count,
                final_sha256=self.stats.final_hash,
                temporary_path=self.stats.temporary_path,
                cleanup_succeeded=self.stats.cleanup,
                result=result,
                duration_ns=duration,
                measured_rate_bytes_per_second=rate,
                benchmark_profile_sha256=(
                    self.config.benchmark_profile.profile_sha256
                    if self.config.benchmark_profile is not None
                    else None
                ),
            )
        )


def _parse_request(packet: bytes, max_options: int) -> tuple[int, str, dict[str, str]]:
    if len(packet) < 4 or not packet.endswith(b"\x00"):
        raise TftpServerError("tftp_request", "Malformed request", protocol_error=4)
    opcode = struct.unpack("!H", packet[:2])[0]
    if opcode not in {_RRQ, _WRQ}:
        raise TftpServerError("tftp_opcode", "Expected RRQ or WRQ", protocol_error=4)
    fields = packet[2:-1].split(b"\x00")
    if len(fields) < 2 or len(fields[2:]) % 2 or len(fields[2:]) // 2 > max_options:
        raise TftpServerError("tftp_request_fields", "Malformed request fields", protocol_error=4)
    try:
        filename = fields[0].decode("utf-8")
        mode = fields[1].decode("ascii").lower()
    except UnicodeDecodeError as exc:
        raise TftpServerError(
            "tftp_request_encoding", "Request encoding is invalid", protocol_error=4
        ) from exc
    if not filename or mode != "octet":
        raise TftpServerError(
            "tftp_mode", "Only non-empty octet requests are supported", protocol_error=4
        )
    options: dict[str, str] = {}
    for index in range(2, len(fields), 2):
        try:
            key = fields[index].decode("ascii").lower()
            value = fields[index + 1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise TftpServerError(
                "tftp_option_encoding", "Options must be ASCII", protocol_error=4
            ) from exc
        if not key or not value or key in options:
            raise TftpServerError(
                "tftp_option_duplicate", "Option is empty or duplicated", protocol_error=4
            )
        options[key] = value
    return opcode, filename, options


def _parse_session_packet(packet: bytes) -> tuple[int, object]:
    if len(packet) < 2:
        raise TftpServerError("tftp_packet_short", "Packet is too short", protocol_error=4)
    opcode = struct.unpack("!H", packet[:2])[0]
    if opcode == _DATA:
        if len(packet) < 4:
            raise TftpServerError("tftp_data_short", "DATA is too short", protocol_error=4)
        return opcode, (struct.unpack("!H", packet[2:4])[0], packet[4:])
    if opcode == _ACK:
        if len(packet) != 4:
            raise TftpServerError("tftp_ack_size", "ACK size is invalid", protocol_error=4)
        return opcode, struct.unpack("!H", packet[2:4])[0]
    if opcode == _ERROR:
        if len(packet) < 5 or not packet.endswith(b"\x00"):
            raise TftpServerError("tftp_error_size", "ERROR packet is malformed", protocol_error=4)
        return opcode, (struct.unpack("!H", packet[2:4])[0], packet[4:-1])
    raise TftpServerError("tftp_opcode", "Unexpected session opcode", protocol_error=4)


def _data_packet(block: int, payload: bytes) -> bytes:
    return struct.pack("!HH", _DATA, block) + payload


def _ack_packet(block: int) -> bytes:
    return struct.pack("!HH", _ACK, block)


def _error_packet(code: int, message: str) -> bytes:
    return (
        struct.pack("!HH", _ERROR, code) + message.encode("ascii", errors="replace")[:256] + b"\x00"
    )


def _oack_packet(options: dict[str, str]) -> bytes:
    fields: list[bytes] = []
    for key, value in options.items():
        fields.extend((key.encode("ascii"), value.encode("ascii")))
    return struct.pack("!H", _OACK) + b"\x00".join(fields) + b"\x00"


def _protocol_error_for(exc: BaseException) -> int:
    if isinstance(exc, FileNotFoundError):
        return 1
    if isinstance(exc, PermissionError | FileTransferPathError):
        return 2
    if isinstance(exc, OSError):
        return 3
    return 0


def _safe_error_text(exc: BaseException) -> str:
    if isinstance(exc, TftpServerError):
        return exc.message
    if isinstance(exc, FileTransferPathError):
        return exc.message
    return "Transfer failed"
