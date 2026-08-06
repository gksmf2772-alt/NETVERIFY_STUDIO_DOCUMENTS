from __future__ import annotations

import asyncio
import struct
import tempfile
import unittest
from pathlib import Path

from netverify.file_transfer import (
    TftpBenchmarkProfile,
    TftpClient,
    TftpClientConfig,
    TftpRemoteHashStatus,
)


def _data(block: int, payload: bytes) -> bytes:
    return struct.pack("!HH", 3, block) + payload


def _ack(block: int) -> bytes:
    return struct.pack("!HH", 4, block)


def _oack(options: dict[str, str]) -> bytes:
    fields: list[bytes] = []
    for key, value in options.items():
        fields.extend((key.encode("ascii"), value.encode("ascii")))
    return struct.pack("!H", 6) + b"\x00".join(fields) + b"\x00"


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, callback) -> None:
        self.callback = callback
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.callback(self.transport, bytes(data), (str(addr[0]), int(addr[1])))


class _RrqSession:
    def __init__(
        self,
        fixture: _TftpFixture,
        transport: asyncio.DatagramTransport,
        client: tuple[str, int],
        filename: str,
        content: bytes,
        block_size: int,
        *,
        fallback: bool,
        drop_initial: bool,
    ) -> None:
        self.fixture = fixture
        self.transport = transport
        self.client = client
        self.filename = filename
        self.content = content
        self.block_size = 512 if fallback else block_size
        self.fallback = fallback
        self.drop_initial = drop_initial
        self.initial_requests = 1
        self.current_block = 0
        self.duplicate_one_sent = False

    def begin(self) -> None:
        if self.drop_initial:
            return
        self._send_initial()

    def request_retry(self) -> None:
        self.initial_requests += 1
        self._send_initial()

    def _send_initial(self) -> None:
        if self.fallback:
            self.current_block = 1
            self.transport.sendto(_data(1, self.content[:512]), self.client)
        else:
            self.transport.sendto(
                _oack({"blksize": str(self.block_size), "tsize": str(len(self.content))}),
                self.client,
            )

    def on_packet(self, _transport, packet: bytes, addr: tuple[str, int]) -> None:
        if addr != self.client or len(packet) < 4:
            return
        opcode, block = struct.unpack("!HH", packet[:4])
        if opcode != 4:
            return
        if not self.fallback and block == 0:
            self.current_block = 1
            self.fixture.rogue_transport.sendto(_data(999, b"rogue"), self.client)
            self._send_block(1)
            return
        if block != self.current_block:
            return
        if block == 1 and not self.duplicate_one_sent and len(self.content) > self.block_size:
            self.duplicate_one_sent = True
            self._send_block(1)
            return
        offset = self.current_block * self.block_size
        if offset > len(self.content):
            return
        next_block = (self.current_block + 1) & 0xFFFF
        self.current_block = next_block
        self._send_block(next_block)

    def _send_block(self, block: int) -> None:
        logical_index = block if block != 0 else 65536
        offset = (logical_index - 1) * self.block_size
        payload = self.content[offset : offset + self.block_size]
        self.transport.sendto(_data(block, payload), self.client)


class _WrqSession:
    def __init__(
        self,
        fixture: _TftpFixture,
        transport: asyncio.DatagramTransport,
        client: tuple[str, int],
        filename: str,
        block_size: int,
        transfer_size: int,
    ) -> None:
        self.fixture = fixture
        self.transport = transport
        self.client = client
        self.filename = filename
        self.block_size = block_size
        self.transfer_size = transfer_size
        self.expected_block = 1
        self.buffer = bytearray()
        self.dropped_ack_one = False
        self.final_zero_seen = False

    def begin(self) -> None:
        self.transport.sendto(
            _oack({"blksize": str(self.block_size), "tsize": str(self.transfer_size)}),
            self.client,
        )

    def request_retry(self) -> None:
        self.begin()

    def on_packet(self, _transport, packet: bytes, addr: tuple[str, int]) -> None:
        if addr != self.client or len(packet) < 4:
            return
        opcode, block = struct.unpack("!HH", packet[:4])
        if opcode != 3:
            return
        payload = packet[4:]
        previous = (self.expected_block - 1) & 0xFFFF
        if block == previous:
            self.transport.sendto(_ack(block), self.client)
            return
        if block != self.expected_block:
            self.transport.sendto(_ack(previous), self.client)
            return
        if block == 1 and not self.dropped_ack_one:
            self.buffer.extend(payload)
            self.expected_block = 2
            self.dropped_ack_one = True
            return
        self.buffer.extend(payload)
        self.transport.sendto(_ack(block), self.client)
        self.expected_block = (self.expected_block + 1) & 0xFFFF
        if len(payload) < self.block_size:
            self.final_zero_seen = len(payload) == 0
            self.fixture.files[self.filename] = bytes(self.buffer)


class _TftpFixture:
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.rogue_transport: asyncio.DatagramTransport | None = None
        self.sessions: dict[tuple[tuple[str, int], int, str], object] = {}
        self.session_tasks: set[asyncio.Task[None]] = set()
        self.session_transports: list[asyncio.DatagramTransport] = []
        self.files: dict[str, bytes] = {
            "download.bin": bytes(range(256)) * 2,
            "fallback.bin": b"fallback-response",
        }
        self.unknown_tid_errors = 0

    async def start(self) -> tuple[str, int]:
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: _Protocol(self._on_request), local_addr=("127.0.0.1", 0)
        )
        self.rogue_transport, _ = await loop.create_datagram_endpoint(
            lambda: _Protocol(self._on_rogue), local_addr=("127.0.0.1", 0)
        )
        host, port = self.transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    async def close(self) -> None:
        for transport in self.session_transports:
            transport.close()
        if self.rogue_transport is not None:
            self.rogue_transport.close()
        if self.transport is not None:
            self.transport.close()
        await asyncio.sleep(0)

    def _on_rogue(self, _transport, packet: bytes, _addr: tuple[str, int]) -> None:
        if len(packet) >= 4 and struct.unpack("!HH", packet[:4]) == (5, 5):
            self.unknown_tid_errors += 1

    def _on_request(
        self,
        _transport: asyncio.DatagramTransport,
        packet: bytes,
        client: tuple[str, int],
    ) -> None:
        try:
            opcode, filename, options = _parse_request(packet)
        except ValueError:
            return
        key = (client, opcode, filename)
        existing = self.sessions.get(key)
        if existing is not None:
            existing.request_retry()
            return
        task = asyncio.create_task(self._create_session(key, opcode, filename, options, client))
        self.session_tasks.add(task)
        task.add_done_callback(self.session_tasks.discard)

    async def _create_session(
        self,
        key: tuple[tuple[str, int], int, str],
        opcode: int,
        filename: str,
        options: dict[str, str],
        client: tuple[str, int],
    ) -> None:
        loop = asyncio.get_running_loop()
        holder: dict[str, object] = {}

        def callback(transport, packet, addr) -> None:
            holder["session"].on_packet(transport, packet, addr)

        transport, _ = await loop.create_datagram_endpoint(
            lambda: _Protocol(callback), local_addr=("127.0.0.1", 0)
        )
        self.session_transports.append(transport)
        block_size = int(options.get("blksize", "512"))
        if opcode == 1:
            content = self.files.get(filename, b"")
            session = _RrqSession(
                self,
                transport,
                client,
                filename,
                content,
                block_size,
                fallback=filename == "fallback.bin",
                drop_initial=filename == "download.bin",
            )
        else:
            session = _WrqSession(
                self,
                transport,
                client,
                filename,
                block_size,
                int(options.get("tsize", "0")),
            )
        holder["session"] = session
        self.sessions[key] = session
        session.begin()


def _parse_request(packet: bytes) -> tuple[int, str, dict[str, str]]:
    if len(packet) < 4 or not packet.endswith(b"\x00"):
        raise ValueError
    opcode = struct.unpack("!H", packet[:2])[0]
    if opcode not in {1, 2}:
        raise ValueError
    fields = packet[2:-1].split(b"\x00")
    if len(fields) < 2 or fields[1].lower() != b"octet" or len(fields[2:]) % 2:
        raise ValueError
    filename = fields[0].decode("utf-8")
    options = {
        fields[index].decode("ascii").lower(): fields[index + 1].decode("ascii")
        for index in range(2, len(fields), 2)
    }
    return opcode, filename, options


class TftpClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.fixture = _TftpFixture()
        self.host, self.port = await self.fixture.start()
        self.temp = tempfile.TemporaryDirectory()

    async def asyncTearDown(self) -> None:
        await self.fixture.close()
        self.temp.cleanup()

    async def test_rrq_wrq_oack_fallback_retry_duplicate_tid_atomic_and_hash(self) -> None:
        client = TftpClient(
            TftpClientConfig(
                server_host=self.host,
                server_port=self.port,
                timeout_seconds=0.05,
                max_retries=4,
                requested_block_size=256,
                max_file_bytes=4096,
            )
        )
        root = Path(self.temp.name)
        destination = root / "received.bin"
        download = await client.rrq("download.bin", destination)
        self.assertEqual(destination.read_bytes(), self.fixture.files["download.bin"])
        self.assertEqual(download.block_size, 256)
        self.assertEqual(download.blocks_accepted, 3)
        self.assertEqual(download.final_block, 3)
        self.assertGreaterEqual(download.retry_count, 1)
        self.assertGreaterEqual(download.duplicate_count, 1)
        self.assertGreaterEqual(download.unknown_tid_count, 1)
        self.assertGreaterEqual(self.fixture.unknown_tid_errors, 1)
        self.assertTrue(download.cleanup_succeeded)

        fallback_path = root / "fallback.bin"
        fallback = await client.rrq("fallback.bin", fallback_path)
        self.assertTrue(fallback.option_fallback)
        self.assertEqual(fallback.block_size, 512)
        self.assertEqual(fallback_path.read_bytes(), b"fallback-response")

        payload = b"w" * 512
        profile = TftpBenchmarkProfile(
            block_size=256,
            file_size=512,
            rate_bytes_per_second=100_000,
            concurrency=1,
            duration_seconds=1,
        )
        upload = await client.wrq_bytes(
            payload,
            "uploaded.bin",
            verify_redownload=True,
            verification_directory=root,
            benchmark_profile=profile,
        )
        self.assertEqual(self.fixture.files["uploaded.bin"], payload)
        self.assertEqual(upload.final_block, 3)
        self.assertGreaterEqual(upload.retry_count, 1)
        self.assertEqual(upload.remote_hash_status, TftpRemoteHashStatus.REDOWNLOAD_VERIFIED)
        self.assertEqual(upload.local_stream_sha256, upload.remote_stream_sha256)
        self.assertEqual(upload.benchmark_profile_sha256, profile.profile_sha256)
        self.assertEqual(profile.manifest["rate_scope"], "per_worker")
        self.assertEqual(len(upload.result_key), 64)
        self.assertFalse(any(path.name.endswith(".part") for path in root.iterdir()))
        wrq_session = next(
            session
            for key, session in self.fixture.sessions.items()
            if key[1:] == (2, "uploaded.bin")
        )
        self.assertTrue(wrq_session.final_zero_seen)


if __name__ == "__main__":
    unittest.main()
