from __future__ import annotations

import asyncio
import hashlib
import struct
import time
import unittest

from netverify.ntp import (
    NtpClient,
    NtpClientConfig,
    NtpClientError,
    NtpSampleStatus,
    decode_ntp_timestamp,
    encode_ntp_timestamp,
)


class _NtpResponder(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.mode = "valid"

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, request: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None or len(request) != 48:
            return
        server_receive_ns = time.time_ns() + 500_000_000
        server_transmit_ns = time.time_ns() + 500_000_000
        originate = int.from_bytes(request[40:48], "big")
        if self.mode == "originate_mismatch":
            originate ^= 1
        leap = 3 if self.mode == "unsynchronized" else 0
        stratum = 0 if self.mode == "kod" else 16 if self.mode == "unsynchronized" else 2
        reference_id = b"RATE" if self.mode == "kod" else bytes((192, 0, 2, 1))
        response = struct.pack(
            "!BBBbiI4sQQQQ",
            (leap << 6) | (4 << 3) | 4,
            stratum,
            4,
            -20,
            _fixed_16_16(2_000_000),
            _fixed_16_16(1_000_000),
            reference_id,
            encode_ntp_timestamp(server_transmit_ns - 1_000_000_000),
            originate,
            encode_ntp_timestamp(server_receive_ns),
            encode_ntp_timestamp(server_transmit_ns),
        )
        self.transport.sendto(response, addr)


def _fixed_16_16(nanoseconds: int) -> int:
    return (nanoseconds * (1 << 16) + 500_000_000) // 1_000_000_000


class NtpClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        loop = asyncio.get_running_loop()
        self.responder = _NtpResponder()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: self.responder,
            local_addr=("127.0.0.1", 0),
        )
        host, port = self.transport.get_extra_info("sockname")[:2]
        self.client = NtpClient(
            NtpClientConfig(
                server_host=str(host),
                server_port=int(port),
                timeout_seconds=0.2,
                max_retries=0,
                sample_count=3,
                sample_interval_seconds=0,
                calibration_samples=8,
            )
        )

    async def asyncTearDown(self) -> None:
        self.transport.close()
        await asyncio.sleep(0)

    async def test_query_validation_statuses_era_and_evidence(self) -> None:
        fixed_unix_ns = 1_700_000_000_500_000_000
        encoded = encode_ntp_timestamp(fixed_unix_ns)
        decoded = decode_ntp_timestamp(encoded, pivot_unix_ns=fixed_unix_ns)
        self.assertEqual(decoded.unix_ns, fixed_unix_ns)

        rollover_unix_ns = ((1 << 32) - 2_208_988_800) * 1_000_000_000
        before = decode_ntp_timestamp(0, pivot_unix_ns=rollover_unix_ns - 1)
        after = decode_ntp_timestamp(0, pivot_unix_ns=rollover_unix_ns + 1)
        self.assertEqual(before.era, 1)
        self.assertEqual(after.era, 1)
        ambiguous_pivot = ((1 << 31) - 2_208_988_800) * 1_000_000_000
        with self.assertRaisesRegex(NtpClientError, "ntp_era_ambiguous"):
            decode_ntp_timestamp(0, pivot_unix_ns=ambiguous_pivot)

        result = await self.client.query()
        self.assertEqual(result.valid_sample_count, 3)
        self.assertIsNotNone(result.median_offset_ns)
        self.assertLessEqual(
            abs(result.median_offset_ns - 500_000_000),
            result.acceptance_tolerance_ns,
        )
        sample = result.samples[0]
        self.assertEqual(sample.status, NtpSampleStatus.VALID)
        self.assertEqual(
            sample.client_transmit_timestamp.raw_u64,
            int.from_bytes(sample.request_raw[40:48], "big"),
        )
        self.assertEqual(sample.request_sha256, hashlib.sha256(sample.request_raw).hexdigest())
        self.assertEqual(sample.response_sha256, hashlib.sha256(sample.response_raw).hexdigest())
        self.assertEqual(len(sample.request_raw), 48)
        self.assertEqual(len(sample.response_raw), 48)
        self.assertEqual(len(sample.result_key), 64)
        self.assertEqual(self.client.mutation_boundary.host_clock_discipline, "forbidden")
        self.assertEqual(self.client.mutation_boundary.w32time_configuration_change, "forbidden")

        self.responder.mode = "kod"
        kod = await self.client.query()
        self.assertEqual(len(kod.samples), 1)
        self.assertEqual(kod.samples[0].status, NtpSampleStatus.KISS_OF_DEATH)
        self.assertEqual(kod.samples[0].kiss_code, "RATE")
        self.assertIsNone(kod.median_offset_ns)

        self.responder.mode = "unsynchronized"
        unsynchronized = await self.client.query_sample()
        self.assertEqual(unsynchronized.status, NtpSampleStatus.UNSYNCHRONIZED)
        self.assertIsNone(unsynchronized.offset_ns)

        self.responder.mode = "originate_mismatch"
        with self.assertRaisesRegex(NtpClientError, "ntp_originate"):
            await self.client.query_sample()


if __name__ == "__main__":
    unittest.main()
