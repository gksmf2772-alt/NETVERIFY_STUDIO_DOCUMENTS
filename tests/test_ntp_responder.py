from __future__ import annotations

import unittest

from netverify.ntp import (
    NtpClient,
    NtpClientConfig,
    NtpClientError,
    NtpResponder,
    NtpResponderConfig,
    NtpResponderDisposition,
    NtpResponderError,
    NtpSampleStatus,
    NtpVirtualClockProfile,
)


class NtpResponderTest(unittest.IsolatedAsyncioTestCase):
    async def test_virtual_clock_faults_safety_and_evidence(self) -> None:
        responder = NtpResponder(
            NtpResponderConfig(port=0, lease_seconds=30),
            NtpVirtualClockProfile(
                offset_ns=500_000_000,
                drift_ppb=1_000,
                jitter_ns=100_000,
                jitter_seed=7,
                response_delay_seconds=0.001,
            ),
        )
        await responder.start()
        try:
            client = _client(responder.endpoint)
            result = await client.query()
            self.assertEqual(result.valid_sample_count, 3)
            self.assertLessEqual(
                abs(result.median_offset_ns - 500_000_000),
                result.acceptance_tolerance_ns,
            )
            self.assertEqual(responder.stats.sent, 3)
            self.assertTrue(
                all(entry.response_bytes <= entry.request_bytes for entry in responder.ledger)
            )
            self.assertTrue(
                all(entry.disposition is NtpResponderDisposition.SENT for entry in responder.ledger)
            )
            self.assertTrue(
                all(
                    entry.profile_sha256 == responder.profile.profile_sha256
                    for entry in responder.ledger
                )
            )
            self.assertTrue(all(len(entry.result_key) == 64 for entry in responder.ledger))
            self.assertEqual(responder.preflight_receipt.mode, "loopback_dynamic_no_mutation")
            self.assertEqual(responder.preflight_receipt.service_actions, ())
            self.assertEqual(responder.mutation_boundary.host_clock_discipline, "forbidden")
            self.assertEqual(responder.mutation_boundary.w32time_configuration_change, "forbidden")
            self.assertEqual(responder.mutation_boundary.nts, "unsupported(v1)")
        finally:
            await responder.close()

        status_responder = NtpResponder(
            NtpResponderConfig(port=0),
            NtpVirtualClockProfile(offset_ns=86_400_000_000_000, stratum=16, leap_indicator=3),
        )
        await status_responder.start()
        try:
            sample = await _client(status_responder.endpoint).query_sample()
            self.assertEqual(sample.status, NtpSampleStatus.UNSYNCHRONIZED)
            self.assertGreater(
                sample.server_transmit_timestamp.unix_ns - sample.client_receive_timestamp.unix_ns,
                86_399_000_000_000,
            )
        finally:
            await status_responder.close()

        fault_responder = NtpResponder(
            NtpResponderConfig(port=0),
            NtpVirtualClockProfile(kiss_code="RATE", drop_every_n=2, malformed_every_n=3),
        )
        await fault_responder.start()
        try:
            fault_client = _client(fault_responder.endpoint)
            kod = await fault_client.query_sample()
            self.assertEqual(kod.status, NtpSampleStatus.KISS_OF_DEATH)
            with self.assertRaisesRegex(NtpClientError, "ntp_timeout"):
                await fault_client.query_sample()
            with self.assertRaisesRegex(NtpClientError, "ntp_packet_size"):
                await fault_client.query_sample()
            self.assertEqual(fault_responder.stats.dropped_profile, 1)
            self.assertEqual(fault_responder.stats.malformed_sent, 1)
        finally:
            await fault_responder.close()

        port_123 = NtpResponder(
            NtpResponderConfig(port=123),
            NtpVirtualClockProfile(),
        )
        with self.assertRaisesRegex(NtpResponderError, "ntp_preflight_required"):
            await port_123.start()


def _client(endpoint: tuple[str, int]) -> NtpClient:
    return NtpClient(
        NtpClientConfig(
            server_host=endpoint[0],
            server_port=endpoint[1],
            timeout_seconds=0.05,
            max_retries=0,
            sample_count=3,
            sample_interval_seconds=0,
            calibration_samples=8,
        )
    )


if __name__ == "__main__":
    unittest.main()
