"""Loopback-only UDP Syslog collector for the local E1 slice."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .ingest import SyslogIngestError, SyslogIngestResult, SyslogIngestService


@dataclass(frozen=True, slots=True)
class SyslogUdpCollectorStats:
    datagrams_received: int
    observations_stored: int
    ingest_errors: int
    result_notifications_dropped: int


class SyslogUdpCollector:
    def __init__(
        self,
        service: SyslogIngestService,
        *,
        result_queue_size: int = 200,
    ) -> None:
        if not isinstance(service, SyslogIngestService):
            raise TypeError("service must be SyslogIngestService")
        if (
            isinstance(result_queue_size, bool)
            or not isinstance(result_queue_size, int)
            or result_queue_size < 1
        ):
            raise ValueError("result_queue_size must be a positive integer")
        self._service = service
        self._results: asyncio.Queue[SyslogIngestResult] = asyncio.Queue(maxsize=result_queue_size)
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._datagrams_received = 0
        self._observations_stored = 0
        self._ingest_errors = 0
        self._result_notifications_dropped = 0
        self._last_error: SyslogIngestError | None = None

    @classmethod
    async def start(
        cls,
        service: SyslogIngestService,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        result_queue_size: int = 200,
    ) -> SyslogUdpCollector:
        if host != "127.0.0.1":
            raise ValueError("E1 Syslog UDP collector is restricted to 127.0.0.1")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        collector = cls(service, result_queue_size=result_queue_size)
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
            raise RuntimeError("Syslog UDP collector is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> SyslogUdpCollectorStats:
        return SyslogUdpCollectorStats(
            datagrams_received=self._datagrams_received,
            observations_stored=self._observations_stored,
            ingest_errors=self._ingest_errors,
            result_notifications_dropped=self._result_notifications_dropped,
        )

    @property
    def last_error(self) -> SyslogIngestError | None:
        return self._last_error

    async def receive(self, *, timeout_seconds: float = 1.0) -> SyslogIngestResult:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        return await asyncio.wait_for(self._results.get(), timeout=timeout_seconds)

    async def close(self) -> None:
        if self._transport is None:
            return
        self._transport.close()
        await self._closed.wait()
        self._transport = None

    def _datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        self._datagrams_received += 1
        try:
            result = self._service.ingest_datagram(
                data,
                source_host=str(address[0]),
                source_port=int(address[1]),
            )
        except SyslogIngestError as cause:
            self._ingest_errors += 1
            self._last_error = cause
            return
        self._observations_stored += 1
        try:
            self._results.put_nowait(result)
        except asyncio.QueueFull:
            self._result_notifications_dropped += 1

    def _connection_lost(self) -> None:
        self._closed.set()


class _CollectorProtocol(asyncio.DatagramProtocol):
    def __init__(self, collector: SyslogUdpCollector) -> None:
        self._collector = collector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._collector._datagram_received(data, addr)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._collector._connection_lost()
