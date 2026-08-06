from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path, PurePosixPath

from netverify.storage.repository import new_uuid7
from netverify.storage.segment_writer import (
    SegmentCatalog,
    SegmentCompleteness,
    SegmentedIngestWriter,
    SegmentState,
    evaluate_migration_parity,
)
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    SegmentedIngestError,
)
from tests.fixtures.segment_codec_fixture import FixtureSegmentCodec


def _id(sequence: int) -> str:
    return new_uuid7(unix_ms=1_731_000_000_000 + sequence, random_bits=sequence)


def _rows(*, changed: bool = False) -> tuple[CanonicalObservationRow, ...]:
    return tuple(
        CanonicalObservationRow(
            row_id=_id(100 + sequence),
            project_id=_id(1),
            run_id=_id(2),
            device_id=_id(3),
            listener_id=_id(4),
            worker_instance_id=_id(5),
            protocol=IngestProtocol.FLOW,
            schema_version=3,
            worker_generation=4,
            received_at_ns=1_731_000_000_000_000_000 + sequence,
            source_at_ns=1_730_999_999_000_000_000 + sequence,
            monotonic_ns=600_000 + sequence,
            source_sequence=sequence,
            segment_sequence=sequence,
            payload={
                "bytes": sequence * 10,
                "source": "changed" if changed and sequence == 2 else "fixture",
            },
        )
        for sequence in (1, 2, 3)
    )


class _InjectedCrash(RuntimeError):
    pass


def _fail_at(target: str):
    def fault(phase: str) -> None:
        if phase == target:
            raise _InjectedCrash(target)

    return fault


def _workspace_path(root: Path, relative_path: str) -> Path:
    return root / Path(*PurePosixPath(relative_path).parts)


class SegmentWriterCoreTests(unittest.TestCase):
    def test_publish_orders_footer_hash_rename_and_atomic_catalog_artifact_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                self.assertEqual(catalog.diagnostics, ("wal", True, 1))
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                ) as writer:
                    result = writer.publish(_id(500), _rows(), now_ns=1000)
                    repeated = writer.publish(_id(500), reversed(_rows()), now_ns=2000)

                    self.assertEqual(result.segment.state, SegmentState.COMMITTED)
                    self.assertFalse(result.resumed)
                    self.assertTrue(repeated.resumed)
                    self.assertEqual(repeated.segment, result.segment)
                    self.assertGreater(result.segment.byte_count, 0)
                    self.assertRegex(result.segment.content_sha256, r"^[0-9a-f]{64}$")
                    self.assertTrue(catalog.artifact_exists(_id(500)))
                    self.assertTrue(catalog.has_segment(_id(500)))
                    self.assertTrue(catalog.has_row(_id(500), _rows()[1].row_id))
                    final = _workspace_path(root, result.segment.preparation.relative_path)
                    temporary_path = _workspace_path(
                        root,
                        result.segment.preparation.temp_relative_path,
                    )
                    self.assertTrue(final.is_file())
                    self.assertFalse(temporary_path.exists())

    def test_single_writer_lease_rejects_a_second_owner(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                first = SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                )
                try:
                    with self.assertRaises(SegmentedIngestError) as duplicate:
                        SegmentedIngestWriter(
                            root,
                            catalog=catalog,
                            codec=FixtureSegmentCodec(),
                        )
                    self.assertEqual(
                        duplicate.exception.code,
                        "SEGMENT_WRITER_ALREADY_ACTIVE",
                    )
                finally:
                    first.close()

    def test_recovery_resumes_valid_temp_and_post_rename_precommit_boundaries(self) -> None:
        for phase in ("after_temp_write", "after_atomic_rename"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                catalog = SegmentCatalog(root / "segments.sqlite3")
                writer = SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                )
                segment_id = _id(510 if phase == "after_temp_write" else 511)
                try:
                    with self.assertRaises(_InjectedCrash):
                        writer.publish(
                            segment_id,
                            _rows(),
                            fault_hook=_fail_at(phase),
                            now_ns=2000,
                        )
                finally:
                    writer.close()

                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                ) as recovered:
                    report = recovered.recover(now_ns=3000)

                record = catalog.get_segment(segment_id)
                self.assertEqual(record.state, SegmentState.COMMITTED)
                self.assertEqual(report.completeness, SegmentCompleteness.COMPLETE)
                self.assertEqual(report.resumed_segments, (segment_id,))
                self.assertTrue(catalog.artifact_exists(segment_id))
                self.assertEqual(
                    [event.kind for event in catalog.list_recovery_events()],
                    ["RESUMED_COMMIT"],
                )
                catalog.close()

    def test_invalid_partial_or_orphan_is_quarantined_and_inconclusive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                ) as writer:
                    segment_id = _id(520)
                    with self.assertRaises(_InjectedCrash):
                        writer.publish(
                            segment_id,
                            _rows(),
                            fault_hook=_fail_at("after_temp_write"),
                            now_ns=4000,
                        )
                    record = catalog.get_segment(segment_id)
                    partial = _workspace_path(root, record.preparation.temp_relative_path)
                    partial.write_bytes(b"truncated")
                    orphan = root / "bulk" / "orphan.fixture"
                    orphan.parent.mkdir(parents=True, exist_ok=True)
                    orphan.write_bytes(b"orphan")

                    report = writer.recover(now_ns=5000)

                self.assertEqual(report.completeness, SegmentCompleteness.INCONCLUSIVE)
                self.assertEqual(len(report.quarantined_paths), 2)
                self.assertEqual(
                    catalog.get_segment(segment_id).state,
                    SegmentState.QUARANTINED,
                )
                self.assertFalse(partial.exists())
                self.assertFalse(orphan.exists())
                self.assertEqual(
                    {event.kind for event in catalog.list_recovery_events()},
                    {"QUARANTINED_PARTIAL", "QUARANTINED_ORPHAN"},
                )

    def test_missing_committed_file_or_artifact_is_not_reported_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            catalog_path = root / "segments.sqlite3"
            catalog = SegmentCatalog(catalog_path)
            writer = SegmentedIngestWriter(
                root,
                catalog=catalog,
                codec=FixtureSegmentCodec(),
            )
            missing_id = _id(530)
            artifact_id = _id(531)
            missing = writer.publish(missing_id, _rows(), now_ns=6000).segment
            writer.publish(artifact_id, _rows(), now_ns=6001)
            _workspace_path(root, missing.preparation.relative_path).unlink()
            writer.close()
            catalog.close()
            connection = sqlite3.connect(catalog_path)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("DELETE FROM segment_artifact WHERE segment_id = ?", (artifact_id,))
            connection.commit()
            connection.close()

            with SegmentCatalog(catalog_path) as reopened:
                with SegmentedIngestWriter(
                    root,
                    catalog=reopened,
                    codec=FixtureSegmentCodec(),
                ) as recovered:
                    report = recovered.recover(now_ns=7000)

                self.assertEqual(report.completeness, SegmentCompleteness.INCONCLUSIVE)
                self.assertEqual(report.missing_segments, (missing_id,))
                self.assertEqual(report.artifact_missing_segments, (artifact_id,))
                self.assertEqual(reopened.get_segment(missing_id).state, SegmentState.MISSING)
                self.assertEqual(reopened.get_segment(artifact_id).state, SegmentState.INCOMPLETE)

    def test_migration_gate_requires_schema_count_primary_keys_and_semantic_digest(self) -> None:
        exact = evaluate_migration_parity(_rows(), reversed(_rows()), _rows())
        changed = evaluate_migration_parity(_rows(), _rows(changed=True), _rows())

        self.assertTrue(exact.m3_open)
        self.assertEqual(exact.mismatch_reasons, ())
        self.assertFalse(changed.m3_open)
        self.assertEqual(
            changed.mismatch_reasons,
            ("SEGMENT_SEMANTIC_DIGEST_MISMATCH",),
        )


if __name__ == "__main__":
    unittest.main()
