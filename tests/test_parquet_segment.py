from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path, PurePosixPath

import pyarrow.parquet as pq

from netverify.storage.parquet_codec import (
    ParquetCodecLimits,
    ParquetSegmentCodec,
    read_committed_parquet_rows_duckdb,
)
from netverify.storage.repository import BulkObservation, ProjectRecord, SqliteRepository
from netverify.storage.segment_writer import (
    SegmentCatalog,
    SegmentedIngestWriter,
    SegmentState,
    evaluate_migration_parity,
)
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    SegmentedIngestError,
    canonical_row_bytes,
)
from tests.fixtures.segment_writer_worker import fixture_id, fixture_rows


def _workspace_path(root: Path, relative_path: str) -> Path:
    return root / Path(*PurePosixPath(relative_path).parts)


def _bulk_observation(row: CanonicalObservationRow) -> BulkObservation:
    canonical = json.loads(canonical_row_bytes(row))
    return BulkObservation(
        id=row.row_id,
        project_id=row.project_id,
        protocol=row.protocol.value,
        schema_version=row.schema_version,
        received_at_ns=row.received_at_ns,
        payload_json=json.dumps(
            canonical["payload"],
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
    )


class _InjectedBoundary(RuntimeError):
    pass


def _fail_at(target: str):
    def fault(phase: str) -> None:
        if phase == target:
            raise _InjectedBoundary(target)

    return fault


class ParquetSegmentTests(unittest.TestCase):
    def test_pyarrow_zstd_footer_schema_statistics_and_canonical_round_trip(self) -> None:
        rows = fixture_rows()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "segment.parquet"
            codec = ParquetSegmentCodec()
            codec.write_rows(path, rows)
            codec.validate_footer(path)

            content = path.read_bytes()
            self.assertEqual(content[:4], b"PAR1")
            self.assertEqual(content[-4:], b"PAR1")
            parquet = pq.ParquetFile(path)
            self.assertEqual(parquet.metadata.num_rows, 3)
            self.assertEqual(parquet.metadata.num_row_groups, 1)
            self.assertEqual(
                {
                    parquet.metadata.row_group(0).column(index).compression
                    for index in range(parquet.metadata.num_columns)
                },
                {"ZSTD"},
            )
            del parquet
            self.assertEqual(codec.read_rows(path), rows)

    def test_footer_truncation_and_row_hard_limit_fail_closed(self) -> None:
        rows = fixture_rows()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "segment.parquet"
            codec = ParquetSegmentCodec()
            codec.write_rows(path, rows)
            path.write_bytes(path.read_bytes()[:-4])
            with self.assertRaises(SegmentedIngestError) as invalid:
                codec.validate_footer(path)
            self.assertEqual(invalid.exception.code, "PARQUET_FOOTER_INVALID")

            bounded = ParquetSegmentCodec(
                limits=ParquetCodecLimits(max_rows_per_segment=2),
            )
            with self.assertRaises(SegmentedIngestError) as too_many:
                bounded.write_rows(Path(temporary) / "bounded.parquet", rows)
            self.assertEqual(too_many.exception.code, "PARQUET_ROW_LIMIT")

    def test_sqlite_parquet_catalog_and_duckdb_have_exact_migration_parity(self) -> None:
        source_rows = fixture_rows()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            repository = SqliteRepository(root / "project.sqlite3")
            try:
                repository.add_project(
                    ProjectRecord(
                        id=source_rows[0].project_id,
                        name="parquet-migration",
                        owner="operator",
                        timezone="UTC",
                    )
                )
                repository.append_observations(_bulk_observation(row) for row in source_rows)
                sqlite_bulk = repository.list_observations(source_rows[0].project_id)
                sqlite_rows = tuple(
                    CanonicalObservationRow.from_bulk_observation(
                        observation,
                        run_id=source_rows[0].run_id,
                        device_id=source_rows[0].device_id,
                        listener_id=source_rows[0].listener_id,
                        worker_instance_id=source_rows[0].worker_instance_id,
                        worker_generation=source_rows[0].worker_generation,
                        source_at_ns=source_rows[index - 1].source_at_ns,
                        monotonic_ns=source_rows[index - 1].monotonic_ns,
                        source_sequence=index,
                        segment_sequence=index,
                    )
                    for index, observation in enumerate(sqlite_bulk, start=1)
                )
            finally:
                repository.close()

            codec = ParquetSegmentCodec()
            with SegmentCatalog(root / "segment-catalog.sqlite3") as catalog:
                with SegmentedIngestWriter(root, catalog=catalog, codec=codec) as writer:
                    result = writer.publish(
                        fixture_id(900),
                        sqlite_rows,
                        now_ns=1_731_000_000_300_000_000,
                    )

                record = result.segment
                self.assertEqual(record.state, SegmentState.COMMITTED)
                self.assertEqual(record.preparation.protocol.value, "FLOW")
                self.assertRegex(record.preparation.partition, r"^\d{4}-\d{2}-\d{2}/hour=\d{2}$")
                self.assertEqual(record.preparation.schema_version, 3)
                self.assertEqual(record.preparation.row_count, 3)
                self.assertEqual(record.preparation.worker_generation, 4)
                self.assertEqual(record.preparation.run_id, source_rows[0].run_id)
                self.assertTrue(catalog.artifact_exists(record.preparation.segment_id))
                path = _workspace_path(root, record.preparation.relative_path)
                self.assertRegex(
                    record.preparation.relative_path,
                    r"^bulk/protocol=flow/date=\d{4}-\d{2}-\d{2}/hour=\d{2}/"
                    r"run_id=[0-9a-f-]+/schema=3/segment-[0-9a-f-]+\.parquet$",
                )
                parquet_rows = codec.read_rows(path)
                duckdb_rows = read_committed_parquet_rows_duckdb(
                    root,
                    catalog,
                    (record.preparation.segment_id,),
                )
                parity = evaluate_migration_parity(sqlite_rows, parquet_rows, duckdb_rows)

                self.assertTrue(parity.m3_open)
                self.assertEqual(parity.mismatch_reasons, ())
                self.assertEqual(parity.sqlite, parity.segment)
                self.assertEqual(parity.sqlite, parity.query)
                self.assertEqual(record.preparation.semantic_sha256, parity.sqlite.semantic_sha256)
                self.assertEqual(
                    record.preparation.primary_key_sha256,
                    parity.sqlite.primary_key_sha256,
                )
                self.assertEqual(record.byte_count, path.stat().st_size)

    def test_duckdb_rejects_uncommitted_or_hash_changed_catalog_segments(self) -> None:
        rows = fixture_rows()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with SegmentCatalog(root / "segment-catalog.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    preparing_id = fixture_id(910)
                    with self.assertRaises(_InjectedBoundary):
                        writer.publish(
                            preparing_id,
                            rows,
                            fault_hook=_fail_at("after_prepare"),
                            now_ns=1_731_000_000_400_000_000,
                        )
                    with self.assertRaises(SegmentedIngestError) as preparing:
                        read_committed_parquet_rows_duckdb(root, catalog, (preparing_id,))
                    self.assertEqual(preparing.exception.code, "DUCKDB_SEGMENT_NOT_COMMITTED")

                    committed = writer.publish(
                        fixture_id(911),
                        rows,
                        now_ns=1_731_000_000_400_000_001,
                    ).segment
                    path = _workspace_path(root, committed.preparation.relative_path)
                    with path.open("ab") as stream:
                        stream.write(b"mutated")
                    with self.assertRaises(SegmentedIngestError) as changed:
                        read_committed_parquet_rows_duckdb(
                            root,
                            catalog,
                            (committed.preparation.segment_id,),
                        )
                    self.assertEqual(changed.exception.code, "DUCKDB_SEGMENT_CONTENT_CHANGED")

    def test_invalid_real_parquet_partial_is_quarantined_and_inconclusive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with SegmentCatalog(root / "segment-catalog.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    segment_id = fixture_id(920)
                    with self.assertRaises(_InjectedBoundary):
                        writer.publish(
                            segment_id,
                            fixture_rows(),
                            fault_hook=_fail_at("after_temp_write"),
                            now_ns=1_731_000_000_500_000_000,
                        )
                    prepared = catalog.get_segment(segment_id)
                    self.assertIsNotNone(prepared)
                    assert prepared is not None
                    partial = _workspace_path(
                        root,
                        prepared.preparation.temp_relative_path,
                    )
                    partial.write_bytes(partial.read_bytes()[:-4])

                    report = writer.recover(now_ns=1_731_000_000_500_000_001)

                self.assertEqual(report.completeness.value, "INCONCLUSIVE")
                self.assertEqual(len(report.quarantined_paths), 1)
                self.assertEqual(
                    catalog.get_segment(segment_id).state,
                    SegmentState.QUARANTINED,
                )
                self.assertFalse(partial.exists())


if __name__ == "__main__":
    unittest.main()
