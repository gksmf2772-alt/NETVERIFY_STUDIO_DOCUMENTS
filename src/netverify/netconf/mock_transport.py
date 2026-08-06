"""In-process transport bridge between NetconfSession and the mock server."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .mock_server import NetconfMockServer
from .session import (
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NetconfSshContext,
)


class NetconfMockTransportError(RuntimeError):
    """Stable in-process transport lifecycle failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class NetconfMockTransportLimits:
    """Queue bounds for one local mock transport."""

    max_pending_writes: int = 64
    max_pending_reads: int = 256

    def __post_init__(self) -> None:
        for value in (self.max_pending_writes, self.max_pending_reads):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("NETCONF mock transport limits must be positive integers")


class NetconfMockTransport:
    """Authenticated-looking local fixture channel with no network listener."""

    def __init__(
        self,
        server: NetconfMockServer,
        *,
        endpoint_id: str = "netconf-mock-local",
        limits: NetconfMockTransportLimits | None = None,
    ) -> None:
        if not isinstance(server, NetconfMockServer):
            raise TypeError("NETCONF mock transport requires NetconfMockServer")
        if not isinstance(endpoint_id, str) or not endpoint_id.strip():
            raise ValueError("NETCONF mock transport endpoint-id must be non-empty")
        self._server = server
        self._limits = limits or NetconfMockTransportLimits()
        self._context = NetconfSshContext(
            endpoint_id=endpoint_id,
            remote_host="in-process.netconf.mock",
            remote_port=NETCONF_SSH_PORT,
            subsystem=NETCONF_SSH_SUBSYSTEM,
            host_key_verified=True,
            host_key_fingerprint="fixture:in-process-no-host-key",
            authenticated=True,
            credential_ref="fixture:in-process-no-credential",
        )
        self._writes: asyncio.Queue[bytes | None] = asyncio.Queue(
            maxsize=self._limits.max_pending_writes
        )
        self._reads: asyncio.Queue[bytes | BaseException] = asyncio.Queue(
            maxsize=self._limits.max_pending_reads
        )
        self._read_buffer = bytearray()
        self._worker: asyncio.Task[None] | None = None
        self._opened = False
        self._closed = False

    @property
    def context(self) -> NetconfSshContext:
        return self._context

    @property
    def server(self) -> NetconfMockServer:
        return self._server

    @property
    def closed(self) -> bool:
        return self._closed

    async def open_subsystem(self, subsystem: str) -> None:
        """Start the local fixture and queue its server hello."""

        if subsystem != NETCONF_SSH_SUBSYSTEM:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_SUBSYSTEM_INVALID",
                "The in-process mock transport supports only the netconf subsystem.",
            )
        if self._closed:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_TRANSPORT_CLOSED",
                "The in-process mock transport is closed.",
            )
        if self._opened:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_SUBSYSTEM_ALREADY_OPEN",
                "The in-process mock subsystem is already open.",
            )
        self._opened = True
        await self._put_read(self._server.start())
        self._worker = asyncio.create_task(
            self._run_server(),
            name=f"netconf-mock:{self._context.endpoint_id}",
        )

    async def write(self, data: bytes) -> None:
        """Accept client wire bytes without waiting for the server response."""

        if not self._opened or self._closed:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_TRANSPORT_NOT_OPEN",
                "The in-process mock transport is not open.",
            )
        payload = bytes(data)
        if not payload:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_WRITE_EMPTY",
                "The in-process mock transport cannot write empty data.",
            )
        try:
            self._writes.put_nowait(payload)
        except asyncio.QueueFull as cause:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_WRITE_QUEUE_LIMIT",
                "The in-process mock write queue reached its configured limit.",
            ) from cause

    async def read(self, max_bytes: int) -> bytes:
        """Read bounded server wire bytes or return EOF after close."""

        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("NETCONF mock read size must be a positive integer")
        if self._read_buffer:
            return self._take_buffer(max_bytes)
        if self._closed and self._reads.empty():
            return b""
        value = await self._reads.get()
        if isinstance(value, BaseException):
            raise value
        self._read_buffer.extend(value)
        return self._take_buffer(max_bytes)

    async def emit_notification(self, content_xml: bytes, *, event_time: str) -> None:
        """Inject one server notification into the client read channel."""

        if not self._opened or self._closed:
            raise NetconfMockTransportError(
                "NETCONF_MOCK_TRANSPORT_NOT_OPEN",
                "The in-process mock transport is not open.",
            )
        wire = self._server.emit_notification(content_xml, event_time=event_time)
        await self._put_read(wire)

    async def close(self) -> None:
        """Idempotently stop the local worker and release queued bytes."""

        if self._closed:
            return
        self._closed = True
        worker = self._worker
        self._worker = None
        if worker is not None and not worker.done():
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
        while not self._writes.empty():
            self._writes.get_nowait()
        while not self._reads.empty():
            self._reads.get_nowait()
        self._read_buffer.clear()

    async def _run_server(self) -> None:
        try:
            while True:
                payload = await self._writes.get()
                if payload is None:
                    return
                for response in await self._server.receive(payload):
                    await self._put_read(response)
        except asyncio.CancelledError:
            return
        except Exception as cause:
            await self._put_read(cause)

    async def _put_read(self, value: bytes | BaseException) -> None:
        try:
            self._reads.put_nowait(value)
        except asyncio.QueueFull as cause:
            self._closed = True
            raise NetconfMockTransportError(
                "NETCONF_MOCK_READ_QUEUE_LIMIT",
                "The in-process mock read queue reached its configured limit.",
            ) from cause

    def _take_buffer(self, max_bytes: int) -> bytes:
        result = bytes(self._read_buffer[:max_bytes])
        del self._read_buffer[:max_bytes]
        return result
