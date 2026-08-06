"""Bounded RFC 1350/2347/2348/2349 TFTP octet client."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import secrets
import socket as socket_module
import struct
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path

from .path_policy import verify_existing_path, verify_open_handle

_OP_RRQ = 1
_OP_WRQ = 2
_OP_DATA = 3
_OP_ACK = 4
_OP_ERROR = 5
_OP_OACK = 6
_DEFAULT_BLOCK_SIZE = 512
_MAX_BLOCK_SIZE = 65464


class TftpClientError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        server_error_code: int | None = None,
        ledger: TftpTransferLedger | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.server_error_code = server_error_code
        self.ledger = ledger


class TftpRemoteHashStatus(str, Enum):
    UNVERIFIED = "unverified"
    REDOWNLOAD_VERIFIED = "redownload_verified"
    MISMATCH = "mismatch"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class TftpClientConfig:
    server_host: str
    server_port: int = 69
    local_host: str = "0.0.0.0"
    timeout_seconds: float = 2.0
    max_retries: int = 5
    requested_block_size: int | None = 1428
    requested_timeout_seconds: int | None = None
    request_transfer_size: bool = True
    max_file_bytes: int = 64 * 1024 * 1024
    max_packets: int = 1_000_000
    inbox_packets: int = 1024
    max_options: int = 8
    allow_overwrite: bool = False

    def __post_init__(self) -> None:
        server = ipaddress.ip_address(self.server_host)
        local = ipaddress.ip_address(self.local_host)
        if server.version != local.version and not local.is_unspecified:
            raise ValueError("TFTP server and local address families must match")
        if not 1 <= self.server_port <= 65535:
            raise ValueError("TFTP server port must be between 1 and 65535")
        if self.timeout_seconds <= 0 or self.max_retries < 0:
            raise ValueError("TFTP timeout must be positive and retries non-negative")
        if (
            self.requested_block_size is not None
            and not 8 <= self.requested_block_size <= _MAX_BLOCK_SIZE
        ):
            raise ValueError("TFTP requested block size is outside RFC limits")
        if (
            self.requested_timeout_seconds is not None
            and not 1 <= self.requested_timeout_seconds <= 255
        ):
            raise ValueError("TFTP timeout option must be between 1 and 255")
        for name in ("max_file_bytes", "max_packets", "inbox_packets", "max_options"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


@dataclass(frozen=True, slots=True)
class TftpBenchmarkProfile:
    block_size: int
    file_size: int
    rate_bytes_per_second: int
    concurrency: int
    duration_seconds: float

    def __post_init__(self) -> None:
        if not 8 <= self.block_size <= _MAX_BLOCK_SIZE:
            raise ValueError("benchmark block size is outside RFC limits")
        if self.file_size < 0:
            raise ValueError("benchmark file size must not be negative")
        if self.rate_bytes_per_second <= 0 or self.concurrency <= 0 or self.duration_seconds <= 0:
            raise ValueError("benchmark rate, concurrency, and duration must be positive")

    @property
    def manifest(self) -> dict[str, object]:
        return {
            "block_size": self.block_size,
            "concurrency": self.concurrency,
            "duration_seconds": self.duration_seconds,
            "file_size": self.file_size,
            "rate_bytes_per_second": self.rate_bytes_per_second,
            "rate_scope": "per_worker",
            "type": "netverify.tftp.client-benchmark.v1",
        }

    @property
    def profile_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TftpTransferLedger:
    operation: str
    request_endpoint: tuple[str, int]
    negotiated_server_tid: tuple[str, int] | None
    local_tid: tuple[str, int]
    requested_options: tuple[tuple[str, str], ...]
    negotiated_options: tuple[tuple[str, str], ...]
    option_fallback: bool
    block_size: int
    final_block: int | None
    blocks_accepted: int
    packet_send_count: int
    packet_receive_count: int
    retry_count: int
    duplicate_count: int
    unknown_tid_count: int
    byte_count: int
    local_stream_sha256: str | None
    remote_stream_sha256: str | None
    remote_hash_status: TftpRemoteHashStatus
    duration_ns: int
    result: str
    temporary_path: str | None
    final_path: str | None
    cleanup_succeeded: bool
    benchmark_profile_sha256: str | None = None

    @property
    def result_key(self) -> str:
        payload = {
            key: value.value if isinstance(value, Enum) else value
            for key, value in asdict(self).items()
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TftpBenchmarkResult:
    profile_manifest: dict[str, object]
    profile_sha256: str
    transfer_count: int
    byte_count: int
    error_count: int
    duration_ns: int
    seed_sha256: str
    ledgers: tuple[TftpTransferLedger, ...]


@dataclass(slots=True)
class _Stats:
    operation: str
    request_endpoint: tuple[str, int]
    local_tid: tuple[str, int]
    requested_options: tuple[tuple[str, str], ...]
    effective_timeout: float
    started_ns: int = field(default_factory=time.monotonic_ns)
    server_tid: tuple[str, int] | None = None
    negotiated_options: tuple[tuple[str, str], ...] = ()
    option_fallback: bool = False
    block_size: int = _DEFAULT_BLOCK_SIZE
    final_block: int | None = None
    blocks_accepted: int = 0
    sent: int = 0
    received: int = 0
    retries: int = 0
    duplicates: int = 0
    unknown_tids: int = 0
    byte_count: int = 0
    local_hash: str | None = None
    remote_hash: str | None = None
    remote_status: TftpRemoteHashStatus = TftpRemoteHashStatus.NOT_APPLICABLE
    temporary_path: str | None = None
    final_path: str | None = None
    cleanup: bool = True
    benchmark_profile_sha256: str | None = None

    def ledger(self, result: str) -> TftpTransferLedger:
        return TftpTransferLedger(
            operation=self.operation,
            request_endpoint=self.request_endpoint,
            negotiated_server_tid=self.server_tid,
            local_tid=self.local_tid,
            requested_options=self.requested_options,
            negotiated_options=self.negotiated_options,
            option_fallback=self.option_fallback,
            block_size=self.block_size,
            final_block=self.final_block,
            blocks_accepted=self.blocks_accepted,
            packet_send_count=self.sent,
            packet_receive_count=self.received,
            retry_count=self.retries,
            duplicate_count=self.duplicates,
            unknown_tid_count=self.unknown_tids,
            byte_count=self.byte_count,
            local_stream_sha256=self.local_hash,
            remote_stream_sha256=self.remote_hash,
            remote_hash_status=self.remote_status,
            duration_ns=time.monotonic_ns() - self.started_ns,
            result=result,
            temporary_path=self.temporary_path,
            final_path=self.final_path,
            cleanup_succeeded=self.cleanup,
            benchmark_profile_sha256=self.benchmark_profile_sha256,
        )


class _Inbox(asyncio.DatagramProtocol):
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


class _TransferSocket:
    def __init__(
        self, config: TftpClientConfig, transport: asyncio.DatagramTransport, inbox: _Inbox
    ) -> None:
        self.config = config
        self.transport = transport
        self.inbox = inbox

    @classmethod
    async def open(cls, config: TftpClientConfig) -> _TransferSocket:
        loop = asyncio.get_running_loop()
        inbox = _Inbox(config.inbox_packets)
        local_host = config.local_host
        if ipaddress.ip_address(local_host).is_unspecified:
            local_host = _route_local_address(config.server_host, config.server_port)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: inbox,
            local_addr=(local_host, 0),
            family=socket_module.AF_INET
            if ipaddress.ip_address(config.server_host).version == 4
            else socket_module.AF_INET6,
        )
        return cls(config, transport, inbox)

    @property
    def local_tid(self) -> tuple[str, int]:
        host, port = self.transport.get_extra_info("sockname")[:2]
        return str(ipaddress.ip_address(host)), int(port)

    def close(self) -> None:
        self.transport.close()

    def send(self, packet: bytes, endpoint: tuple[str, int], stats: _Stats) -> None:
        stats.sent += 1
        if stats.sent > self.config.max_packets:
            raise TftpClientError("tftp_packet_limit", "TFTP packet send limit exceeded")
        self.transport.sendto(packet, endpoint)

    async def receive(self, stats: _Stats, timeout: float) -> tuple[int, object]:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError
            data, raw_addr = await asyncio.wait_for(self.inbox.queue.get(), timeout=remaining)
            stats.received += 1
            if stats.received > self.config.max_packets:
                raise TftpClientError("tftp_packet_limit", "TFTP packet receive limit exceeded")
            address = (str(ipaddress.ip_address(raw_addr[0])), raw_addr[1])
            if stats.server_tid is not None and address != stats.server_tid:
                self.send(_encode_error(5, "Unknown transfer ID"), address, stats)
                stats.unknown_tids += 1
                continue
            if stats.server_tid is None and address[0] != stats.request_endpoint[0]:
                self.send(_encode_error(5, "Unknown transfer ID"), address, stats)
                stats.unknown_tids += 1
                continue
            try:
                parsed = _parse_packet(data, self.config.max_options)
            except TftpClientError:
                self.send(_encode_error(4, "Illegal TFTP operation"), address, stats)
                raise
            if stats.server_tid is None:
                stats.server_tid = address
            return parsed


class TftpClient:
    def __init__(self, config: TftpClientConfig) -> None:
        self.config = config

    async def rrq(
        self,
        remote_filename: str,
        destination: Path,
        *,
        benchmark_profile: TftpBenchmarkProfile | None = None,
    ) -> TftpTransferLedger:
        filename = _validate_filename(remote_filename)
        destination = Path(destination)
        if not destination.parent.is_dir():
            raise TftpClientError("tftp_destination", "destination parent directory does not exist")
        verify_existing_path(destination.parent, destination.parent, directory=True)
        if destination.exists() and not self.config.allow_overwrite:
            raise TftpClientError("tftp_overwrite", "destination already exists")
        temporary = destination.with_name(f".{destination.name}.nvs-{secrets.token_hex(8)}.part")
        options = self._request_options(rrq=True, transfer_size=0)
        socket = await _TransferSocket.open(self.config)
        stats = _Stats(
            operation="rrq",
            request_endpoint=(
                str(ipaddress.ip_address(self.config.server_host)),
                self.config.server_port,
            ),
            local_tid=socket.local_tid,
            requested_options=tuple(options.items()),
            effective_timeout=self.config.timeout_seconds,
            temporary_path=str(temporary),
            final_path=str(destination),
            benchmark_profile_sha256=benchmark_profile.profile_sha256
            if benchmark_profile
            else None,
        )
        request = _encode_request(_OP_RRQ, filename, options)
        hasher = hashlib.sha256()
        output = None
        try:
            output = temporary.open("xb")
            verify_open_handle(output, destination.parent)
            packet = await self._initial_exchange(socket, stats, request)
            opcode, body = packet
            expected_block = 1
            last_ack = request
            last_endpoint = stats.request_endpoint
            negotiated_tsize: int | None = None
            if opcode == _OP_OACK:
                negotiated, negotiated_tsize = self._negotiate_options(options, body, rrq=True)
                stats.negotiated_options = tuple(negotiated.items())
                stats.block_size = int(negotiated.get("blksize", _DEFAULT_BLOCK_SIZE))
                stats.effective_timeout = float(
                    negotiated.get("timeout", self.config.timeout_seconds)
                )
                last_ack = _encode_ack(0)
                last_endpoint = stats.server_tid
                socket.send(last_ack, last_endpoint, stats)
                packet = await self._wait_with_retry(socket, stats, last_ack, last_endpoint)
            elif opcode == _OP_DATA:
                stats.option_fallback = bool(options)
                stats.block_size = _DEFAULT_BLOCK_SIZE
            else:
                _raise_unexpected(packet, "RRQ initial response")
            while True:
                opcode, body = packet
                if opcode == _OP_ERROR:
                    _raise_server_error(body)
                if opcode == _OP_OACK and expected_block == 1:
                    stats.duplicates += 1
                    socket.send(last_ack, last_endpoint, stats)
                    packet = await self._wait_with_retry(socket, stats, last_ack, last_endpoint)
                    continue
                if opcode != _OP_DATA:
                    raise TftpClientError("tftp_packet_sequence", "RRQ expected DATA packet")
                block, payload = body
                previous_block = (expected_block - 1) & 0xFFFF
                if block == previous_block:
                    stats.duplicates += 1
                    socket.send(_encode_ack(block), stats.server_tid, stats)
                    packet = await self._wait_with_retry(
                        socket, stats, _encode_ack(block), stats.server_tid
                    )
                    continue
                if block != expected_block:
                    stats.duplicates += 1
                    socket.send(_encode_ack(previous_block), stats.server_tid, stats)
                    packet = await self._wait_with_retry(
                        socket, stats, _encode_ack(previous_block), stats.server_tid
                    )
                    continue
                if len(payload) > stats.block_size:
                    raise TftpClientError(
                        "tftp_block_size", "DATA payload exceeds negotiated block size"
                    )
                stats.byte_count += len(payload)
                if stats.byte_count > self.config.max_file_bytes:
                    raise TftpClientError("tftp_file_limit", "RRQ exceeds configured file limit")
                output.write(payload)
                hasher.update(payload)
                stats.blocks_accepted += 1
                stats.final_block = block
                last_ack = _encode_ack(block)
                socket.send(last_ack, stats.server_tid, stats)
                if len(payload) < stats.block_size:
                    await self._dally_final_ack(socket, stats, block, last_ack)
                    break
                expected_block = (expected_block + 1) & 0xFFFF
                packet = await self._wait_with_retry(socket, stats, last_ack, stats.server_tid)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            output = None
            stats.local_hash = hasher.hexdigest()
            if temporary.stat().st_size != stats.byte_count:
                raise TftpClientError("tftp_temp_size", "RRQ temporary size verification failed")
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != stats.local_hash:
                raise TftpClientError("tftp_temp_hash", "RRQ temporary hash verification failed")
            if negotiated_tsize is not None and negotiated_tsize != stats.byte_count:
                raise TftpClientError("tftp_tsize", "RRQ tsize does not match received bytes")
            if destination.exists() and not self.config.allow_overwrite:
                raise TftpClientError("tftp_overwrite_race", "destination appeared before publish")
            os.replace(temporary, destination)
            with destination.open("rb") as published:
                verify_open_handle(published, destination.parent)
            stats.cleanup = not temporary.exists()
            return stats.ledger("complete")
        except Exception as exc:
            if output is not None:
                output.close()
            temporary.unlink(missing_ok=True)
            stats.cleanup = not temporary.exists()
            ledger = stats.ledger(getattr(exc, "code", "failed"))
            if isinstance(exc, TftpClientError):
                exc.ledger = ledger
                raise
            raise TftpClientError("tftp_rrq_failed", "RRQ failed", ledger=ledger) from exc
        finally:
            socket.close()

    async def wrq_file(
        self,
        source: Path,
        remote_filename: str,
        *,
        verify_redownload: bool = False,
        benchmark_profile: TftpBenchmarkProfile | None = None,
    ) -> TftpTransferLedger:
        source = Path(source)
        if not source.is_file() or source.stat().st_size > self.config.max_file_bytes:
            raise TftpClientError("tftp_source", "source is unavailable or exceeds file limit")
        with source.open("rb") as opened:
            verify_open_handle(opened, source.parent)
            data = opened.read(self.config.max_file_bytes + 1)
        return await self.wrq_bytes(
            data,
            remote_filename,
            verify_redownload=verify_redownload,
            verification_directory=source.parent,
            benchmark_profile=benchmark_profile,
        )

    async def wrq_bytes(
        self,
        data: bytes,
        remote_filename: str,
        *,
        verify_redownload: bool = False,
        verification_directory: Path | None = None,
        benchmark_profile: TftpBenchmarkProfile | None = None,
    ) -> TftpTransferLedger:
        if len(data) > self.config.max_file_bytes:
            raise TftpClientError("tftp_file_limit", "WRQ payload exceeds configured file limit")
        if benchmark_profile is not None:
            if len(data) != benchmark_profile.file_size:
                raise TftpClientError(
                    "tftp_benchmark_size", "payload differs from fixed benchmark file size"
                )
            if self.config.requested_block_size != benchmark_profile.block_size:
                raise TftpClientError(
                    "tftp_benchmark_block", "configured block size differs from benchmark profile"
                )
        filename = _validate_filename(remote_filename)
        options = self._request_options(rrq=False, transfer_size=len(data))
        socket = await _TransferSocket.open(self.config)
        stats = _Stats(
            operation="wrq",
            request_endpoint=(
                str(ipaddress.ip_address(self.config.server_host)),
                self.config.server_port,
            ),
            local_tid=socket.local_tid,
            requested_options=tuple(options.items()),
            effective_timeout=self.config.timeout_seconds,
            local_hash=hashlib.sha256(data).hexdigest(),
            byte_count=len(data),
            remote_status=TftpRemoteHashStatus.UNVERIFIED,
            benchmark_profile_sha256=benchmark_profile.profile_sha256
            if benchmark_profile
            else None,
        )
        request = _encode_request(_OP_WRQ, filename, options)
        try:
            packet = await self._initial_exchange(socket, stats, request)
            opcode, body = packet
            if opcode == _OP_OACK:
                negotiated, _tsize = self._negotiate_options(options, body, rrq=False)
                stats.negotiated_options = tuple(negotiated.items())
                stats.block_size = int(negotiated.get("blksize", _DEFAULT_BLOCK_SIZE))
                stats.effective_timeout = float(
                    negotiated.get("timeout", self.config.timeout_seconds)
                )
            elif opcode == _OP_ACK and body == 0:
                stats.option_fallback = bool(options)
                stats.block_size = _DEFAULT_BLOCK_SIZE
            elif opcode == _OP_ERROR:
                _raise_server_error(body)
            else:
                _raise_unexpected(packet, "WRQ initial response")
            block_index = 0
            offset = 0
            while True:
                block_index += 1
                block = block_index & 0xFFFF
                payload = data[offset : offset + stats.block_size]
                offset += len(payload)
                final = len(payload) < stats.block_size
                data_packet = _encode_data(block, payload)
                block_retries = 0
                while True:
                    socket.send(data_packet, stats.server_tid, stats)
                    try:
                        response = await socket.receive(stats, stats.effective_timeout)
                    except TimeoutError:
                        stats.retries += 1
                        block_retries += 1
                        if block_retries > self.config.max_retries:
                            raise TftpClientError(
                                "tftp_retry_limit", "WRQ retry limit exceeded"
                            ) from None
                        continue
                    response_opcode, response_body = response
                    if response_opcode == _OP_ERROR:
                        _raise_server_error(response_body)
                    if response_opcode != _OP_ACK:
                        raise TftpClientError("tftp_packet_sequence", "WRQ expected ACK packet")
                    if response_body == block:
                        break
                    if response_body == ((block - 1) & 0xFFFF):
                        stats.duplicates += 1
                        continue
                    stats.duplicates += 1
                stats.blocks_accepted += 1
                stats.final_block = block
                if final:
                    break
            if verify_redownload:
                directory = (
                    Path(verification_directory)
                    if verification_directory is not None
                    else Path.cwd()
                )
                if not directory.is_dir():
                    raise TftpClientError(
                        "tftp_verify_directory", "verification directory does not exist"
                    )
                verification = directory / f".nvs-tftp-verify-{secrets.token_hex(8)}.part"
                try:
                    readback = await self.rrq(filename, verification)
                    stats.remote_hash = readback.local_stream_sha256
                    if readback.byte_count != len(data) or stats.remote_hash != stats.local_hash:
                        stats.remote_status = TftpRemoteHashStatus.MISMATCH
                        raise TftpClientError(
                            "tftp_remote_verify", "WRQ re-download bytes do not match"
                        )
                    stats.remote_status = TftpRemoteHashStatus.REDOWNLOAD_VERIFIED
                finally:
                    verification.unlink(missing_ok=True)
            return stats.ledger("complete")
        except Exception as exc:
            ledger = stats.ledger(getattr(exc, "code", "failed"))
            if isinstance(exc, TftpClientError):
                exc.ledger = ledger
                raise
            raise TftpClientError("tftp_wrq_failed", "WRQ failed", ledger=ledger) from exc
        finally:
            socket.close()

    async def benchmark_wrq(
        self,
        profile: TftpBenchmarkProfile,
        *,
        remote_prefix: str,
        seed: bytes = b"netverify-tftp-benchmark",
    ) -> TftpBenchmarkResult:
        if self.config.requested_block_size != profile.block_size:
            raise TftpClientError(
                "tftp_benchmark_block", "client block size differs from benchmark manifest"
            )
        if profile.file_size > self.config.max_file_bytes:
            raise TftpClientError("tftp_benchmark_size", "benchmark file size exceeds client limit")
        _validate_filename(remote_prefix)
        payload = _deterministic_payload(seed, profile.file_size)
        started = time.monotonic_ns()
        deadline = asyncio.get_running_loop().time() + profile.duration_seconds
        ledgers: list[TftpTransferLedger] = []
        errors = 0
        lock = asyncio.Lock()

        async def worker(index: int) -> None:
            nonlocal errors
            sequence = 0
            while asyncio.get_running_loop().time() < deadline:
                transfer_started = asyncio.get_running_loop().time()
                try:
                    remaining_duration = deadline - asyncio.get_running_loop().time()
                    if remaining_duration <= 0:
                        break
                    ledger = await asyncio.wait_for(
                        self.wrq_bytes(
                            payload,
                            f"{remote_prefix}-{index}-{sequence}.bin",
                            benchmark_profile=profile,
                        ),
                        timeout=remaining_duration,
                    )
                    async with lock:
                        ledgers.append(ledger)
                except Exception:
                    async with lock:
                        errors += 1
                sequence += 1
                minimum = profile.file_size / profile.rate_bytes_per_second
                remaining = minimum - (asyncio.get_running_loop().time() - transfer_started)
                if remaining > 0:
                    await asyncio.sleep(
                        min(remaining, max(0.0, deadline - asyncio.get_running_loop().time()))
                    )

        await asyncio.gather(*(worker(index) for index in range(profile.concurrency)))
        return TftpBenchmarkResult(
            profile_manifest=profile.manifest,
            profile_sha256=profile.profile_sha256,
            transfer_count=len(ledgers),
            byte_count=sum(ledger.byte_count for ledger in ledgers),
            error_count=errors,
            duration_ns=time.monotonic_ns() - started,
            seed_sha256=hashlib.sha256(seed).hexdigest(),
            ledgers=tuple(ledgers),
        )

    async def _dally_final_ack(
        self,
        socket: _TransferSocket,
        stats: _Stats,
        final_block: int,
        final_ack: bytes,
    ) -> None:
        """Re-ACK duplicate final DATA until one negotiated quiet interval."""

        duplicates = 0
        while duplicates <= self.config.max_retries:
            try:
                packet = await socket.receive(stats, stats.effective_timeout)
            except TimeoutError:
                return
            opcode, body = packet
            if opcode == _OP_ERROR:
                _raise_server_error(body)
            if opcode == _OP_DATA and body[0] == final_block:
                stats.duplicates += 1
                duplicates += 1
                socket.send(final_ack, stats.server_tid, stats)
                continue
            stats.duplicates += 1
        raise TftpClientError("tftp_dally_limit", "RRQ final DATA duplicate limit exceeded")

    async def _initial_exchange(
        self,
        socket: _TransferSocket,
        stats: _Stats,
        request: bytes,
    ) -> tuple[int, object]:
        for attempt in range(self.config.max_retries + 1):
            socket.send(request, stats.request_endpoint, stats)
            try:
                response = await socket.receive(stats, self.config.timeout_seconds)
            except TimeoutError:
                if attempt >= self.config.max_retries:
                    raise TftpClientError(
                        "tftp_retry_limit", "initial request retry limit exceeded"
                    ) from None
                stats.retries += 1
                continue
            if response[0] == _OP_ERROR:
                _raise_server_error(response[1])
            return response
        raise AssertionError("unreachable")

    async def _wait_with_retry(
        self,
        socket: _TransferSocket,
        stats: _Stats,
        retransmit: bytes,
        endpoint: tuple[str, int],
    ) -> tuple[int, object]:
        for attempt in range(self.config.max_retries + 1):
            try:
                return await socket.receive(stats, stats.effective_timeout)
            except TimeoutError:
                if attempt >= self.config.max_retries:
                    raise TftpClientError("tftp_retry_limit", "TFTP retry limit exceeded") from None
                stats.retries += 1
                socket.send(retransmit, endpoint, stats)
        raise AssertionError("unreachable")

    def _request_options(self, *, rrq: bool, transfer_size: int) -> dict[str, str]:
        options: dict[str, str] = {}
        if self.config.requested_block_size is not None:
            options["blksize"] = str(self.config.requested_block_size)
        if self.config.requested_timeout_seconds is not None:
            options["timeout"] = str(self.config.requested_timeout_seconds)
        if self.config.request_transfer_size:
            options["tsize"] = "0" if rrq else str(transfer_size)
        return options

    def _negotiate_options(
        self,
        requested: dict[str, str],
        received: dict[str, str],
        *,
        rrq: bool,
    ) -> tuple[dict[str, str], int | None]:
        if not received or any(key not in requested for key in received):
            raise TftpClientError("tftp_oack_option", "OACK contains an unrequested option")
        negotiated: dict[str, str] = {}
        tsize: int | None = None
        for key, value in received.items():
            try:
                number = int(value)
            except ValueError as exc:
                raise TftpClientError(
                    "tftp_oack_value", "OACK option value is not numeric"
                ) from exc
            if key == "blksize":
                requested_size = int(requested[key])
                if not 8 <= number <= min(requested_size, _MAX_BLOCK_SIZE):
                    raise TftpClientError("tftp_oack_blksize", "OACK block size is outside request")
            elif key == "timeout":
                if value != requested[key]:
                    raise TftpClientError("tftp_oack_timeout", "OACK timeout differs from request")
            elif key == "tsize":
                if number < 0 or number > self.config.max_file_bytes:
                    raise TftpClientError(
                        "tftp_oack_tsize", "OACK tsize exceeds configured file limit"
                    )
                if not rrq and number != int(requested[key]):
                    raise TftpClientError("tftp_oack_tsize", "WRQ OACK tsize differs from request")
                tsize = number
            negotiated[key] = str(number)
        return negotiated, tsize


def _encode_request(opcode: int, filename: str, options: dict[str, str]) -> bytes:
    fields = [filename.encode("utf-8"), b"octet"]
    for key, value in options.items():
        fields.extend((key.encode("ascii"), value.encode("ascii")))
    return struct.pack("!H", opcode) + b"\x00".join(fields) + b"\x00"


def _encode_data(block: int, payload: bytes) -> bytes:
    return struct.pack("!HH", _OP_DATA, block) + payload


def _encode_ack(block: int) -> bytes:
    return struct.pack("!HH", _OP_ACK, block)


def _encode_error(code: int, message: str) -> bytes:
    return struct.pack("!HH", _OP_ERROR, code) + message.encode("ascii", errors="replace") + b"\x00"


def _parse_packet(data: bytes, max_options: int) -> tuple[int, object]:
    if len(data) < 2:
        raise TftpClientError("tftp_packet_short", "TFTP packet is shorter than opcode")
    opcode = struct.unpack("!H", data[:2])[0]
    if opcode == _OP_DATA:
        if len(data) < 4:
            raise TftpClientError("tftp_packet_short", "DATA packet is shorter than header")
        return opcode, (struct.unpack("!H", data[2:4])[0], data[4:])
    if opcode == _OP_ACK:
        if len(data) != 4:
            raise TftpClientError("tftp_ack_size", "ACK packet size is invalid")
        return opcode, struct.unpack("!H", data[2:4])[0]
    if opcode == _OP_ERROR:
        if len(data) < 5 or not data.endswith(b"\x00"):
            raise TftpClientError("tftp_error_size", "ERROR packet is malformed")
        code = struct.unpack("!H", data[2:4])[0]
        message = data[4:-1].decode("utf-8", errors="replace")
        return opcode, (code, message)
    if opcode == _OP_OACK:
        if len(data) < 4 or not data.endswith(b"\x00"):
            raise TftpClientError("tftp_oack_size", "OACK packet is malformed")
        raw_fields = data[2:-1].split(b"\x00")
        if len(raw_fields) % 2 or len(raw_fields) // 2 > max_options:
            raise TftpClientError("tftp_oack_fields", "OACK option count is invalid")
        options: dict[str, str] = {}
        for index in range(0, len(raw_fields), 2):
            try:
                key = raw_fields[index].decode("ascii").lower()
                value = raw_fields[index + 1].decode("ascii")
            except UnicodeDecodeError as exc:
                raise TftpClientError("tftp_oack_encoding", "OACK must be ASCII") from exc
            if not key or not value or key in options:
                raise TftpClientError("tftp_oack_duplicate", "OACK option is empty or duplicated")
            options[key] = value
        return opcode, options
    raise TftpClientError("tftp_opcode", f"unsupported TFTP opcode {opcode}")


def _raise_server_error(body: object) -> None:
    code, message = body
    raise TftpClientError(
        "tftp_server_error", f"server error {code}: {message}", server_error_code=code
    )


def _raise_unexpected(packet: tuple[int, object], phase: str) -> None:
    if packet[0] == _OP_ERROR:
        _raise_server_error(packet[1])
    raise TftpClientError("tftp_packet_sequence", f"unexpected opcode during {phase}")


def _validate_filename(filename: str) -> str:
    if (
        not isinstance(filename, str)
        or not filename
        or "\x00" in filename
        or "\r" in filename
        or "\n" in filename
    ):
        raise ValueError("TFTP filename is empty or contains a control character")
    if len(filename.encode("utf-8")) > 1024:
        raise ValueError("TFTP filename exceeds limit")
    return filename


def _deterministic_payload(seed: bytes, size: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < size:
        output.extend(hashlib.sha256(seed + counter.to_bytes(8, "big")).digest())
        counter += 1
    return bytes(output[:size])


def _route_local_address(server_host: str, server_port: int) -> str:
    family = (
        socket_module.AF_INET
        if ipaddress.ip_address(server_host).version == 4
        else socket_module.AF_INET6
    )
    probe = socket_module.socket(family, socket_module.SOCK_DGRAM)
    try:
        probe.connect((server_host, server_port))
        return str(ipaddress.ip_address(probe.getsockname()[0]))
    finally:
        probe.close()
