"""Loopback bounded RFC 6587 Syslog TCP collector."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from .framing import (
    SyslogFramingError,
    SyslogStreamDecoder,
    SyslogTcpProfile,
)
from .ingest import SyslogIngestError, SyslogIngestResult, SyslogIngestService


@dataclass(frozen=True, slots=True)
class SyslogTcpCollectorStats:
    connections_accepted: int
    connections_closed: int
    connections_failed: int
    frames_received: int
    observations_stored: int
    ingest_errors: int
    source_policy_rejections: int
    result_notifications_dropped: int


class SyslogTcpCollector:
    def __init__(
        self,
        service: SyslogIngestService,
        profile: SyslogTcpProfile,
        *,
        result_queue_size: int = 200,
        transport_name: str = "tcp",
        ssl_context: ssl.SSLContext | None = None,
        peer_context_factory: Callable[[asyncio.StreamWriter], dict[str, object]] | None = None,
    ) -> None:
        if not isinstance(service, SyslogIngestService):
            raise TypeError("service must be SyslogIngestService")
        if not isinstance(profile, SyslogTcpProfile):
            raise TypeError("profile must be SyslogTcpProfile")
        if (
            isinstance(result_queue_size, bool)
            or not isinstance(result_queue_size, int)
            or result_queue_size < 1
        ):
            raise ValueError("result_queue_size must be a positive integer")
        if transport_name not in {"tcp", "tls"}:
            raise ValueError("transport_name must be tcp or tls")
        self._service = service
        self._profile = profile
        self._transport_name = transport_name
        self._ssl_context = ssl_context
        self._peer_context_factory = peer_context_factory
        self._results: asyncio.Queue[SyslogIngestResult] = asyncio.Queue(maxsize=result_queue_size)
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._connections_accepted = 0
        self._connections_closed = 0
        self._connections_failed = 0
        self._frames_received = 0
        self._observations_stored = 0
        self._ingest_errors = 0
        self._source_policy_rejections = 0
        self._result_notifications_dropped = 0
        self._last_framing_error: SyslogFramingError | None = None
        self._last_ingest_error: SyslogIngestError | None = None

    @classmethod
    async def start(
        cls,
        service: SyslogIngestService,
        profile: SyslogTcpProfile,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        result_queue_size: int = 200,
        allow_non_loopback: bool = False,
    ) -> SyslogTcpCollector:
        collector = cls(
            service,
            profile,
            result_queue_size=result_queue_size,
        )
        await collector._start(
            host=host,
            port=port,
            allow_non_loopback=allow_non_loopback,
        )
        return collector

    async def _start(self, *, host: str, port: int, allow_non_loopback: bool = False) -> None:
        if not isinstance(allow_non_loopback, bool):
            raise TypeError("allow_non_loopback must be a boolean")
        try:
            address = ipaddress.ip_address(host)
        except ValueError as cause:
            raise ValueError("Syslog TCP/TLS bind host must be a numeric IP address") from cause
        if not isinstance(address, ipaddress.IPv4Address) or address.is_multicast:
            raise ValueError("Syslog TCP/TLS bind host must be a unicast IPv4 address")
        if not address.is_loopback and not allow_non_loopback:
            raise ValueError("non-loopback Syslog TCP/TLS bind requires explicit opt-in")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        if self._server is not None:
            raise RuntimeError("Syslog collector is already running")
        self._server = await asyncio.start_server(
            self._client_connected,
            host,
            port,
            ssl=self._ssl_context,
        )

    @property
    def profile(self) -> SyslogTcpProfile:
        return self._profile

    @property
    def local_address(self) -> tuple[str, int]:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("Syslog TCP/TLS collector is not running")
        host, port = self._server.sockets[0].getsockname()[:2]
        return str(host), int(port)

    @property
    def stats(self) -> SyslogTcpCollectorStats:
        return SyslogTcpCollectorStats(
            connections_accepted=self._connections_accepted,
            connections_closed=self._connections_closed,
            connections_failed=self._connections_failed,
            frames_received=self._frames_received,
            observations_stored=self._observations_stored,
            ingest_errors=self._ingest_errors,
            source_policy_rejections=self._source_policy_rejections,
            result_notifications_dropped=self._result_notifications_dropped,
        )

    @property
    def last_framing_error(self) -> SyslogFramingError | None:
        return self._last_framing_error

    @property
    def last_ingest_error(self) -> SyslogIngestError | None:
        return self._last_ingest_error

    async def receive(self, *, timeout_seconds: float = 1.0) -> SyslogIngestResult:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        return await asyncio.wait_for(self._results.get(), timeout=timeout_seconds)

    async def close(self) -> None:
        server = self._server
        if server is None:
            return
        server.close()
        await server.wait_closed()
        self._server = None
        writers = tuple(self._writers)
        for writer in writers:
            writer.close()
        if writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers),
                return_exceptions=True,
            )
        tasks = tuple(task for task in self._tasks if task is not asyncio.current_task())
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._connections_accepted += 1
        self._writers.add(writer)
        decoder = SyslogStreamDecoder(self._profile)
        failed = False
        try:
            peer = writer.get_extra_info("peername")
            source_host = str(peer[0]) if peer else "unknown"
            source_port = int(peer[1]) if peer else 0
            peer_context = (
                self._peer_context_factory(writer) if self._peer_context_factory is not None else {}
            )
            while data := await reader.read(self._profile.read_chunk_bytes):
                frames = decoder.feed(data)
                for frame in frames:
                    self._frames_received += 1
                    context = {
                        "configured_framing": self._profile.framing.value,
                        "effective_framing": decoder.effective_framing.value,
                        "profile_sha256": self._profile.profile_sha256,
                        **peer_context,
                    }
                    try:
                        result = self._service.ingest_message(
                            frame,
                            source_host=source_host,
                            source_port=source_port,
                            transport=self._transport_name,
                            framing=decoder.effective_framing.value,
                            transport_context=context,
                        )
                    except SyslogIngestError as cause:
                        if cause.code == "SYSLOG_SOURCE_NOT_ALLOWED":
                            self._source_policy_rejections += 1
                        else:
                            self._ingest_errors += 1
                        self._last_ingest_error = cause
                        continue
                    self._observations_stored += 1
                    try:
                        self._results.put_nowait(result)
                    except asyncio.QueueFull:
                        self._result_notifications_dropped += 1
            decoder.end_of_stream()
        except (SyslogFramingError, ValueError) as cause:
            failed = True
            self._connections_failed += 1
            self._last_framing_error = (
                cause
                if isinstance(cause, SyslogFramingError)
                else SyslogFramingError(
                    "SYSLOG_PEER_POLICY_REJECTED",
                    "Syslog peer failed the configured transport policy",
                )
            )
        finally:
            if not failed:
                self._connections_closed += 1
            self._writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError, ssl.SSLError):
                pass
