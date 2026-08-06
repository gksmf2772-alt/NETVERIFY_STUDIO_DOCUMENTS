from __future__ import annotations

import asyncio
import hashlib
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from netverify.file_transfer import (
    LoopbackTftpFirewallLeaseBackend,
    TftpServer,
    TftpServerBenchmarkProfile,
    TftpServerConfig,
)


def _request(opcode: int, filename: str, options: dict[str, str]) -> bytes:
    fields = [filename.encode("utf-8"), b"octet"]
    for key, value in options.items():
        fields.extend((key.encode("ascii"), value.encode("ascii")))
    return struct.pack("!H", opcode) + b"\x00".join(fields) + b"\x00"


class TftpServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir()
        self.seed = bytes(range(256)) * 2
        (self.root / "seed.bin").write_bytes(self.seed)
        self.firewall = LoopbackTftpFirewallLeaseBackend()
        self.server = TftpServer(
            TftpServerConfig(
                root=self.root,
                host="127.0.0.1",
                port=0,
                allow_overwrite=False,
                quota_bytes=1024,
                max_file_bytes=600,
                max_block_size=256,
                timeout_seconds=0.05,
                max_retries=4,
            ),
            firewall_backend=self.firewall,
        )
        self.host, self.port = await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.close()
        self.temp.cleanup()

    async def test_independent_rrq_wrq_tid_retry_duplicate_path_quota_and_cleanup(self) -> None:
        result = await asyncio.to_thread(self._blocking_flow)
        for _ in range(100):
            if self.server.active_session_count == 0:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(result["rrq"], self.seed)
        self.assertEqual(result["fallback"], self.seed)
        self.assertEqual(result["unknown_tid_error"], 5)
        self.assertEqual(result["path_error"], 2)
        self.assertEqual(result["quota_error"], 8)
        self.assertEqual((self.root / "uploaded.bin").read_bytes(), self.seed)
        self.assertFalse((self.root / "large.bin").exists())
        self.assertFalse((self.root.parent / "escape.bin").exists())
        self.assertFalse(any(path.name.endswith(".part") for path in self.root.iterdir()))
        self.assertEqual(self.server.active_session_count, 0)
        self.assertFalse(self.firewall.active_for_run(self.server.run_id))

        complete_rrq = next(
            ledger
            for ledger in self.server.transfer_ledgers
            if ledger.operation == "rrq"
            and ledger.requested_path == "seed.bin"
            and ledger.result == "complete"
        )
        complete_wrq = next(
            ledger
            for ledger in self.server.transfer_ledgers
            if ledger.operation == "wrq" and ledger.requested_path == "uploaded.bin"
        )
        rejected = next(
            ledger
            for ledger in self.server.transfer_ledgers
            if ledger.requested_path == "../escape.bin"
        )
        self.assertNotEqual(complete_rrq.server_tid[1], self.port)
        self.assertGreaterEqual(complete_rrq.retry_count, 1)
        self.assertGreaterEqual(complete_rrq.duplicate_count, 1)
        self.assertGreaterEqual(complete_rrq.unknown_tid_count, 1)
        self.assertEqual(complete_wrq.final_block, 3)
        self.assertEqual(complete_wrq.final_sha256, hashlib.sha256(self.seed).hexdigest())
        self.assertTrue(complete_wrq.cleanup_succeeded)
        self.assertEqual(rejected.path_policy_result, "ftp_path_escape")
        self.assertEqual(len(complete_wrq.result_key), 64)

        profile = TftpServerBenchmarkProfile(
            block_size=256,
            file_size=512,
            rate_bytes_per_second=100_000,
            concurrency=2,
            duration_seconds=1,
        )
        self.assertEqual(profile.manifest["rate_scope"], "per_transfer")
        self.assertEqual(len(profile.profile_sha256), 64)

    def _blocking_flow(self) -> dict[str, object]:
        endpoint = (self.host, self.port)
        rrq, unknown_error = self._rrq_with_faults(endpoint, {"blksize": "256", "tsize": "0"})
        fallback, _ = self._rrq_with_faults(endpoint, {"windowsize": "4"}, inject_faults=False)
        self._wrq_with_duplicate(endpoint, "uploaded.bin", self.seed)
        path_error = self._request_error(endpoint, 1, "../escape.bin", {})
        quota_error = self._request_error(
            endpoint,
            2,
            "large.bin",
            {"blksize": "256", "tsize": "700"},
        )
        return {
            "rrq": rrq,
            "fallback": fallback,
            "unknown_tid_error": unknown_error,
            "path_error": path_error,
            "quota_error": quota_error,
        }

    def _rrq_with_faults(
        self,
        endpoint: tuple[str, int],
        options: dict[str, str],
        *,
        inject_faults: bool = True,
    ) -> tuple[bytes, int]:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(1)
        rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rogue.bind(("127.0.0.1", 0))
        rogue.settimeout(1)
        try:
            client.sendto(_request(1, "seed.bin", options), endpoint)
            first, server_tid = client.recvfrom(65536)
            opcode = struct.unpack("!H", first[:2])[0]
            self.assertNotEqual(server_tid[1], endpoint[1])
            if opcode == 6:
                rogue.sendto(struct.pack("!HH", 4, 0), server_tid)
                unknown, _ = rogue.recvfrom(1024)
                unknown_code = struct.unpack("!HH", unknown[:4])[1]
                client.sendto(struct.pack("!HH", 4, 0), server_tid)
                pending: bytes | None = None
            else:
                unknown_code = 5
                pending = first
            output = bytearray()
            expected = 1
            block_size = 256 if opcode == 6 else 512
            while True:
                if pending is None:
                    packet, sender = client.recvfrom(65536)
                else:
                    packet, sender = pending, server_tid
                    pending = None
                self.assertEqual(sender, server_tid)
                data_opcode, block = struct.unpack("!HH", packet[:4])
                self.assertEqual(data_opcode, 3)
                payload = packet[4:]
                if inject_faults and block == 1 and expected == 1:
                    retransmitted, retry_sender = client.recvfrom(65536)
                    self.assertEqual(retry_sender, server_tid)
                    self.assertEqual(retransmitted, packet)
                    packet = retransmitted
                    payload = packet[4:]
                output.extend(payload)
                if inject_faults and block == 2:
                    client.sendto(struct.pack("!HH", 4, 1), server_tid)
                    duplicate, duplicate_sender = client.recvfrom(65536)
                    self.assertEqual(duplicate_sender, server_tid)
                    self.assertEqual(duplicate, packet)
                client.sendto(struct.pack("!HH", 4, block), server_tid)
                expected = (block + 1) & 0xFFFF
                if len(payload) < block_size:
                    break
            return bytes(output), unknown_code
        finally:
            rogue.close()
            client.close()

    def _wrq_with_duplicate(
        self,
        endpoint: tuple[str, int],
        filename: str,
        payload: bytes,
    ) -> None:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(1)
        try:
            client.sendto(
                _request(2, filename, {"blksize": "256", "tsize": str(len(payload))}),
                endpoint,
            )
            response, server_tid = client.recvfrom(2048)
            self.assertEqual(struct.unpack("!H", response[:2])[0], 6)
            for block in (1, 2, 3):
                chunk = payload[(block - 1) * 256 : block * 256]
                packet = struct.pack("!HH", 3, block) + chunk
                client.sendto(packet, server_tid)
                ack, sender = client.recvfrom(1024)
                self.assertEqual(sender, server_tid)
                self.assertEqual(struct.unpack("!HH", ack[:4]), (4, block))
                if block == 1:
                    client.sendto(packet, server_tid)
                    duplicate_ack, _ = client.recvfrom(1024)
                    self.assertEqual(struct.unpack("!HH", duplicate_ack[:4]), (4, 1))
        finally:
            client.close()

    def _request_error(
        self,
        endpoint: tuple[str, int],
        opcode: int,
        filename: str,
        options: dict[str, str],
    ) -> int:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(1)
        try:
            client.sendto(_request(opcode, filename, options), endpoint)
            response, _server_tid = client.recvfrom(2048)
            error_opcode, error_code = struct.unpack("!HH", response[:4])
            self.assertEqual(error_opcode, 5)
            return error_code
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
