from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from netverify.storage import BulkObservation, new_uuid7
from netverify.storage.segmented_ingest import (
    BoundedIngestQueue,
    CanonicalObservationRow,
    IngestProtocol,
    IngestQueueLimits,
    QueueOverflowPolicy,
    SegmentedIngestError,
    canonical_row_bytes,
    canonical_row_from_bytes,
    summarize_canonical_rows,
)


def _id(sequence: int) -> str:
    return new_uuid7(unix_ms=1_730_000_000_000 + sequence, random_bits=sequence)


def _row(sequence: int, *, schema_version: int = 1) -> CanonicalObservationRow:
    return CanonicalObservationRow(
        row_id=_id(100 + sequence),
        project_id=_id(1),
        run_id=_id(2),
        device_id=_id(3),
        listener_id=_id(4),
        worker_instance_id=_id(5),
        protocol=IngestProtocol.SYSLOG,
        schema_version=schema_version,
        worker_generation=3,
        received_at_ns=1_730_000_000_000_000_000 + sequence,
        source_at_ns=1_729_999_999_000_000_000 + sequence,
        monotonic_ns=500_000 + sequence,
        source_sequence=sequence,
        segment_sequence=sequence,
        payload={
            "message": f"event-{sequence}",
            "nested": {"flags": [True, False], "value": sequence},
        },
    )


class CanonicalObservationTests(unittest.TestCase):
    def test_canonical_bytes_round_trip_and_detach_nested_caller_values(self) -> None:
        payload = {"nested": {"items": [1, 2]}, "text": "한글"}
        row = CanonicalObservationRow(
            row_id=_id(100),
            project_id=_id(1),
            run_id=_id(2),
            device_id=_id(3),
            listener_id=_id(4),
            worker_instance_id=_id(5),
            protocol=IngestProtocol.METRIC,
            schema_version=4,
            worker_generation=7,
            received_at_ns=123,
            source_at_ns=None,
            monotonic_ns=456,
            source_sequence=9,
            segment_sequence=10,
            payload=payload,
        )
        before = canonical_row_bytes(row)
        payload["nested"]["items"].append(3)

        self.assertEqual(canonical_row_bytes(row), before)
        restored = canonical_row_from_bytes(before)
        self.assertEqual(canonical_row_bytes(restored), before)
        nested = restored.payload["nested"]
        self.assertIsInstance(nested, Mapping)
        with self.assertRaises(TypeError):
            nested["extra"] = "mutation"

    def test_bulk_observation_maps_to_the_same_versioned_canonical_schema(self) -> None:
        bulk = BulkObservation(
            id=_id(101),
            project_id=_id(1),
            protocol="syslog",
            schema_version=2,
            received_at_ns=555,
            payload_json='{"message":"ready","severity":5}',
        )

        row = CanonicalObservationRow.from_bulk_observation(
            bulk,
            run_id=_id(2),
            device_id=_id(3),
            listener_id=_id(4),
            worker_instance_id=_id(5),
            worker_generation=8,
            source_at_ns=None,
            monotonic_ns=777,
            source_sequence=11,
            segment_sequence=12,
        )

        self.assertEqual(row.protocol, IngestProtocol.SYSLOG)
        self.assertEqual(row.schema_version, bulk.schema_version)
        self.assertEqual(row.row_id, bulk.id)
        self.assertEqual(row.payload["severity"], 5)
        self.assertEqual(canonical_row_from_bytes(canonical_row_bytes(row)), row)

    def test_row_set_digest_and_primary_keys_are_order_independent_and_exact(self) -> None:
        first = _row(1)
        second = _row(2)

        forward = summarize_canonical_rows((first, second))
        reverse = summarize_canonical_rows((second, first))

        self.assertEqual(forward, reverse)
        self.assertEqual(forward.row_count, 2)
        self.assertEqual(forward.primary_keys, tuple(sorted((first.row_id, second.row_id))))
        self.assertEqual(forward.min_received_at_ns, first.received_at_ns)
        self.assertEqual(forward.max_received_at_ns, second.received_at_ns)

        with self.assertRaises(SegmentedIngestError) as duplicate:
            summarize_canonical_rows((first, first))
        self.assertEqual(duplicate.exception.code, "INGEST_PRIMARY_KEY_DUPLICATE")
        with self.assertRaises(SegmentedIngestError) as mixed:
            summarize_canonical_rows((first, _row(3, schema_version=2)))
        self.assertEqual(mixed.exception.code, "INGEST_SCHEMA_MIXED")

    def test_noncanonical_or_extra_field_rows_are_rejected(self) -> None:
        content = canonical_row_bytes(_row(1))
        value = json.loads(content)
        value["external"] = "untrusted"
        with self.assertRaises(SegmentedIngestError) as extra:
            canonical_row_from_bytes(
                json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
        self.assertEqual(extra.exception.code, "INGEST_ROW_INVALID")

        noncanonical = json.dumps(json.loads(content), indent=2).encode("utf-8")
        with self.assertRaises(SegmentedIngestError) as normalized:
            canonical_row_from_bytes(noncanonical)
        self.assertEqual(normalized.exception.code, "INGEST_ROW_NOT_CANONICAL")


class BoundedIngestQueueTests(unittest.TestCase):
    def test_drop_policy_is_bounded_and_records_high_water_and_drop_counts(self) -> None:
        queue = BoundedIngestQueue(
            "syslog-run-1",
            limits=IngestQueueLimits(
                max_memory_items=1,
                max_memory_bytes=4096,
                max_spill_items=0,
                max_spill_bytes=0,
            ),
            policy=QueueOverflowPolicy.DROP_NEWEST,
        )

        self.assertTrue(queue.enqueue(_row(1)))
        self.assertFalse(queue.enqueue(_row(2)))
        evidence = queue.evidence
        self.assertEqual(evidence.current_memory_items, 1)
        self.assertEqual(evidence.high_water_memory_items, 1)
        self.assertEqual(evidence.high_water_total_items, 1)
        self.assertEqual(evidence.accepted_items, 1)
        self.assertEqual(evidence.dropped_items, 1)
        self.assertGreater(evidence.dropped_bytes, 0)
        self.assertEqual(queue.drain(max_items=1), (_row(1),))
        self.assertEqual(queue.evidence.current_memory_items, 0)

    def test_spill_policy_preserves_fifo_and_restores_bounded_durable_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            limits = IngestQueueLimits(
                max_memory_items=1,
                max_memory_bytes=4096,
                max_spill_items=2,
                max_spill_bytes=16 * 1024,
            )
            original = BoundedIngestQueue(
                "flow-run-1",
                limits=limits,
                policy=QueueOverflowPolicy.SPILL_TO_DISK,
                spill_directory=root,
            )
            self.assertTrue(original.enqueue(_row(1)))
            self.assertTrue(original.enqueue(_row(2)))
            self.assertTrue(original.enqueue(_row(3)))
            self.assertFalse(original.enqueue(_row(4)))
            self.assertEqual(original.evidence.spilled_items, 2)
            self.assertEqual(original.evidence.dropped_items, 1)

            restored = BoundedIngestQueue(
                "flow-run-1",
                limits=limits,
                policy=QueueOverflowPolicy.SPILL_TO_DISK,
                spill_directory=root,
            )
            self.assertEqual(restored.evidence.recovered_spill_items, 2)
            self.assertEqual(restored.drain(max_items=2), (_row(2), _row(3)))
            self.assertEqual(tuple(root.glob("*.spill")), ())

    def test_spill_hash_or_context_mutation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            limits = IngestQueueLimits(1, 4096, 1, 8192)
            queue = BoundedIngestQueue(
                "metric-run-1",
                limits=limits,
                policy=QueueOverflowPolicy.SPILL_TO_DISK,
                spill_directory=root,
            )
            self.assertTrue(queue.enqueue(_row(1)))
            self.assertTrue(queue.enqueue(_row(2)))
            spill = next(root.glob("*.spill"))
            value = json.loads(spill.read_bytes())
            value["row"]["payload"]["message"] = "changed"
            spill.write_bytes(
                json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )

            with self.assertRaises(SegmentedIngestError) as tampered:
                BoundedIngestQueue(
                    "metric-run-1",
                    limits=limits,
                    policy=QueueOverflowPolicy.SPILL_TO_DISK,
                    spill_directory=root,
                )
            self.assertEqual(tampered.exception.code, "INGEST_SPILL_HASH_INVALID")


if __name__ == "__main__":
    unittest.main()
