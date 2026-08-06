from __future__ import annotations

import ipaddress
import struct
import unittest
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.flow import (
    Nokia7750CflowdProfile,
    NokiaCflowdV8Error,
    NokiaCflowdV8Parser,
    VendorFlowAggregationEngine,
    approve_vendor_flow_pack,
    nokia_cflowd_v8_pack,
    sign_vendor_flow_pack,
    vendor_record_from_nokia_cflowd_v8,
)
from netverify.flow import (
    NokiaCflowdV8AggregationScheme as Scheme,
)

HEADER = struct.Struct("!HHIIIIBBBBI")
COMMON = (3, 30, 3_000, 95_000, 99_000)
RECORDS = {
    Scheme.AS_MATRIX: struct.Struct("!IIIIIHHHH"),
    Scheme.PROTOCOL_PORT: struct.Struct("!IIIIIBBHHH"),
    Scheme.SOURCE_PREFIX: struct.Struct("!IIIIIIBBHHH"),
    Scheme.DESTINATION_PREFIX: struct.Struct("!IIIIIIBBHHH"),
    Scheme.SOURCE_DESTINATION_PREFIX: struct.Struct("!IIIIIIIBBHHHHH"),
}


def make_packet(scheme: Scheme, values: tuple[int, ...]) -> bytes:
    header = HEADER.pack(8, 1, 100_000, 1_700_000_000, 123_456_789, 400, 1, 7, int(scheme), 2, 0)
    return header + RECORDS[scheme].pack(*values)


class NokiaCflowdV8Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = NokiaCflowdV8Parser(Nokia7750CflowdProfile("7750 SR-7s", "25.7.R1"))

    def test_decodes_all_five_schemes(self) -> None:
        source = int(ipaddress.IPv4Address("10.20.0.0"))
        destination = int(ipaddress.IPv4Address("192.0.2.0"))
        fixtures = {
            Scheme.AS_MATRIX: (*COMMON, 64_500, 64_501, 10, 20),
            Scheme.PROTOCOL_PORT: (*COMMON, 6, 0, 0, 12_345, 443),
            Scheme.SOURCE_PREFIX: (*COMMON, source, 16, 0, 64_500, 10, 0),
            Scheme.DESTINATION_PREFIX: (*COMMON, destination, 24, 0, 64_501, 20, 0),
            Scheme.SOURCE_DESTINATION_PREFIX: (
                *COMMON,
                source,
                destination,
                24,
                16,
                0,
                64_500,
                64_501,
                10,
                20,
            ),
        }
        decoded = {
            key: self.parser.parse(make_packet(key, value)) for key, value in fixtures.items()
        }
        self.assertEqual(decoded[Scheme.AS_MATRIX].records[0].source_as, 64_500)
        protocol = decoded[Scheme.PROTOCOL_PORT].records[0]
        self.assertEqual(
            (protocol.protocol, protocol.source_port, protocol.destination_port), (6, 12_345, 443)
        )
        self.assertEqual(decoded[Scheme.SOURCE_PREFIX].records[0].source_prefix_length, 16)
        self.assertEqual(
            decoded[Scheme.DESTINATION_PREFIX].records[0].destination_prefix_length, 24
        )
        prefix = decoded[Scheme.SOURCE_DESTINATION_PREFIX].records[0]
        self.assertEqual((prefix.source_prefix_length, prefix.destination_prefix_length), (16, 24))
        self.assertEqual(prefix.end_time_ns - prefix.start_time_ns, 4_000_000_000)

    def test_fail_closed_wire_validation(self) -> None:
        unsupported = bytearray(make_packet(Scheme.AS_MATRIX, (*COMMON, 1, 2, 3, 4)))
        unsupported[22] = 9
        with self.assertRaises(NokiaCflowdV8Error) as caught:
            self.parser.parse(unsupported)
        self.assertEqual(caught.exception.code, "NOKIA_CFLOWD_V8_SCHEME_UNSUPPORTED")
        reserved = make_packet(Scheme.PROTOCOL_PORT, (*COMMON, 17, 1, 0, 53, 53))
        with self.assertRaises(NokiaCflowdV8Error) as caught:
            self.parser.parse(reserved)
        self.assertEqual(caught.exception.code, "NOKIA_CFLOWD_V8_RECORD_RESERVED_NONZERO")
        valid = make_packet(Scheme.AS_MATRIX, (*COMMON, 1, 2, 3, 4))
        with self.assertRaises(NokiaCflowdV8Error) as caught:
            self.parser.parse(valid[:-1])
        self.assertEqual(caught.exception.code, "NOKIA_CFLOWD_V8_SIZE_MISMATCH")

    def test_profile_refuses_sr1_and_non_7750(self) -> None:
        cases = (
            ("7750 SR-1", "NOKIA_CFLOWD_CHASSIS_UNSUPPORTED"),
            ("Nokia 7750 SR-1", "NOKIA_CFLOWD_CHASSIS_UNSUPPORTED"),
            ("Nokia 7750 SR 1 Lab", "NOKIA_CFLOWD_CHASSIS_UNSUPPORTED"),
            ("Nokia 7750 SR1", "NOKIA_CFLOWD_CHASSIS_UNSUPPORTED"),
            ("7950 XRS", "NOKIA_CFLOWD_PLATFORM_UNVERIFIED"),
            ("X7750 SROUTER", "NOKIA_CFLOWD_PLATFORM_UNVERIFIED"),
        )
        for model, code in cases:
            with self.subTest(model=model), self.assertRaises(NokiaCflowdV8Error) as caught:
                Nokia7750CflowdProfile(model, "25.7.R1")
            self.assertEqual(caught.exception.code, code)

    def test_signed_pack_aggregates_decoded_nokia_record(self) -> None:
        source = int(ipaddress.IPv4Address("10.20.0.0"))
        destination = int(ipaddress.IPv4Address("192.0.2.0"))
        raw = make_packet(
            Scheme.SOURCE_DESTINATION_PREFIX,
            (*COMMON, source, destination, 24, 16, 0, 64_500, 64_501, 10, 20),
        )
        decoded = self.parser.parse(raw)
        vendor_record = vendor_record_from_nokia_cflowd_v8(decoded, 0, exporter_key="7750-lab-1")
        now = datetime(2026, 8, 5, tzinfo=UTC)
        key = Ed25519PrivateKey.generate()
        pack = nokia_cflowd_v8_pack(
            Scheme.SOURCE_DESTINATION_PREFIX,
            format_spec_hash="1" * 64,
            decoder_fixture_hash="2" * 64,
            independent_interop_receipt_hash="3" * 64,
            owner="local-test-owner",
            signing_key_id="local-test-key",
            approved_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
        )
        approved = approve_vendor_flow_pack(
            sign_vendor_flow_pack(pack, key),
            trusted_signing_keys={"local-test-key": key.public_key()},
            now=now,
        )

        result = VendorFlowAggregationEngine().aggregate(
            approved,
            (vendor_record,),
            aggregation_id="nokia_source_destination_prefix",
        )

        self.assertEqual(result.included_record_count, 1)
        self.assertEqual(dict(result.groups[0].metrics)["octet_sum"], 3_000)


if __name__ == "__main__":
    unittest.main()
