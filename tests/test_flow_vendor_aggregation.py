from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.flow import (
    VendorAggregationDefinition,
    VendorAggregationMetric,
    VendorAggregationOperation,
    VendorFieldDefinition,
    VendorFieldType,
    VendorFlowAggregationEngine,
    VendorFlowPack,
    VendorFlowPackError,
    VendorFlowProtocol,
    VendorPackStatus,
    VendorRawField,
    VendorRawRecord,
    approve_vendor_flow_pack,
    preserve_unsupported_vendor_record,
    sign_vendor_flow_pack,
)

_NOW = datetime(2026, 8, 5, 8, 0, tzinfo=timezone.utc)  # noqa: UP017
_PEN = 32_473


def _unsigned_pack() -> VendorFlowPack:
    return VendorFlowPack(
        schema_version="netverify-vendor-flow-pack/v1",
        vendor_id="synthetic-test-vendor",
        format_id="synthetic-private-counter",
        format_version="1.0",
        protocol=VendorFlowProtocol.IPFIX,
        enterprise_number=_PEN,
        format_requirement_id="FR-FLO-VENDOR-SYNTHETIC-001",
        format_acceptance_id="AC-FLOW-VENDOR-SYNTHETIC-001",
        format_spec_hash="1" * 64,
        decoder_fixture_hash="2" * 64,
        independent_interop_receipt_hash="3" * 64,
        fields=(
            VendorFieldDefinition(100, "tenant_id", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(101, "private_octets", VendorFieldType.UNSIGNED, (4,)),
        ),
        aggregations=(
            VendorAggregationDefinition(
                "tenant_totals",
                ("tenant_id",),
                (
                    VendorAggregationMetric("flow_count", VendorAggregationOperation.COUNT),
                    VendorAggregationMetric(
                        "octet_sum",
                        VendorAggregationOperation.SUM,
                        "private_octets",
                    ),
                    VendorAggregationMetric(
                        "octet_max",
                        VendorAggregationOperation.MAX,
                        "private_octets",
                    ),
                ),
            ),
        ),
        owner="synthetic-test-owner",
        signing_key_id="synthetic-key-1",
        approved_at=_NOW - timedelta(minutes=1),
        expires_at=_NOW + timedelta(hours=1),
    )


def _record(index: int, tenant: int, octets: int | None) -> VendorRawRecord:
    fields = [VendorRawField(100, tenant.to_bytes(2, "big"))]
    if octets is not None:
        fields.append(VendorRawField(101, octets.to_bytes(4, "big")))
    raw = b"".join(field.raw for field in fields)
    return VendorRawRecord(
        VendorFlowProtocol.IPFIX,
        _PEN,
        "exporter-001",
        "4" * 64,
        "5" * 64,
        index,
        tuple(fields),
        hashlib.sha256(raw + index.to_bytes(2, "big")).hexdigest(),
    )


class VendorFlowAggregationTests(unittest.TestCase):
    def test_signed_pack_decodes_and_aggregates_deterministically(self) -> None:
        key = Ed25519PrivateKey.generate()
        signed = sign_vendor_flow_pack(_unsigned_pack(), key)
        approved = approve_vendor_flow_pack(
            signed,
            trusted_signing_keys={"synthetic-key-1": key.public_key()},
            now=_NOW,
        )
        records = (
            _record(1, 10, 100),
            _record(2, 10, 250),
            _record(3, 20, 40),
            _record(4, 30, None),
        )
        engine = VendorFlowAggregationEngine()

        result = engine.aggregate(approved, records, aggregation_id="tenant_totals")
        reversed_result = engine.aggregate(
            approved,
            tuple(reversed(records)),
            aggregation_id="tenant_totals",
        )

        self.assertEqual(approved.status, VendorPackStatus.APPROVED_LOCAL)
        self.assertEqual(result.included_record_count, 3)
        self.assertEqual(result.excluded_record_count, 1)
        self.assertEqual(result.exclusion_reasons, (("REQUIRED_FIELD_INVALID_OR_MISSING", 1),))
        self.assertEqual(result.result_hash, reversed_result.result_hash)
        tenant_10 = result.groups[0]
        self.assertEqual(tenant_10.group_values, (("tenant_id", 10),))
        self.assertEqual(
            dict(tenant_10.metrics), {"flow_count": 2, "octet_max": 250, "octet_sum": 350}
        )
        self.assertNotIn(b"\x00\x00\x00\xfa", repr(result).encode())

    def test_unapproved_record_is_only_numeric_and_raw_preserved(self) -> None:
        record = _record(1, 10, 100)

        preserved = preserve_unsupported_vendor_record(record)

        self.assertEqual(preserved.status, VendorPackStatus.UNSUPPORTED)
        self.assertEqual(preserved.numeric_element_ids, (100, 101))
        self.assertEqual(preserved.raw_fields, tuple(field.raw for field in record.fields))

    def test_pack_tampering_and_base_fr_reuse_are_rejected(self) -> None:
        key = Ed25519PrivateKey.generate()
        signed = sign_vendor_flow_pack(_unsigned_pack(), key)
        tampered = replace(signed, decoder_fixture_hash="f" * 64)

        with self.assertRaises(VendorFlowPackError) as caught:
            approve_vendor_flow_pack(
                tampered,
                trusted_signing_keys={"synthetic-key-1": key.public_key()},
                now=_NOW,
            )
        self.assertEqual(caught.exception.code, "VENDOR_FLOW_SIGNATURE_INVALID")

        with self.assertRaises(ValueError):
            replace(_unsigned_pack(), format_requirement_id="FR-FLO-016")


if __name__ == "__main__":
    unittest.main()
