from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from netverify.storage.duckdb_query import (
    DuckDbObservationQueryService,
    DuckDbQueryLimits,
    ObservationAnalyticsQuery,
    ObservationQueryCursor,
)
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    SegmentedIngestError,
)
from tests.fixtures.segment_codec_fixture import FixtureSegmentCodec
from tests.fixtures.segment_writer_worker import fixture_id

_BASE_TIME = 1_731_000_000_000_000_000


def _rows(
    start: int,
    *,
    count: int,
    project_id: str,
    run_id: str,
    device_id: str,
    protocol: IngestProtocol,
) -> tuple[CanonicalObservationRow, ...]:
    return tuple(
        CanonicalObservationRow(
            row_id=fixture_id(2_000 + sequence),
            project_id=project_id,
            run_id=run_id,
            device_id=device_id,
            listener_id=fixture_id(30),
            worker_instance_id=fixture_id(31),
            protocol=protocol,
            schema_version=3,
            worker_generation=4,
            received_at_ns=_BASE_TIME + sequence,
            source_at_ns=_BASE_TIME - 1_000 + sequence,
            monotonic_ns=50_000 + sequence,
            source_sequence=sequence,
            segment_sequence=sequence,
            payload={"bytes": sequence * 10, "source": "duckdb-query-fixture"},
        )
        for sequence in range(start, start + count)
    )


def _workspace_path(root: Path, relative_path: str) -> Path:
    return root / Path(*PurePosixPath(relative_path).parts)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _InjectedBoundary(RuntimeError):
    pass


def _fail_after_prepare(phase: str) -> None:
    if phase == "after_prepare":
        raise _InjectedBoundary(phase)


class DuckDbObservationQueryTests(unittest.TestCase):
    def test_multiple_committed_segments_join_snapshot_and_keyset_paginate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project_id = fixture_id(1)
            run_id = fixture_id(2)
            device_id = fixture_id(3)
            first_rows = _rows(
                1,
                count=2,
                project_id=project_id,
                run_id=run_id,
                device_id=device_id,
                protocol=IngestProtocol.FLOW,
            )
            second_rows = _rows(
                3,
                count=2,
                project_id=project_id,
                run_id=run_id,
                device_id=device_id,
                protocol=IngestProtocol.FLOW,
            )
            other_rows = _rows(
                20,
                count=1,
                project_id=project_id,
                run_id=fixture_id(20),
                device_id=fixture_id(21),
                protocol=IngestProtocol.METRIC,
            )
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    first = writer.publish(fixture_id(1000), first_rows).segment
                    second = writer.publish(fixture_id(1001), second_rows).segment
                    writer.publish(fixture_id(1002), other_rows)
                parquet_paths = tuple(
                    _workspace_path(root, record.preparation.relative_path)
                    for record in (first, second)
                )
                hashes_before = tuple(_sha256(path) for path in parquet_paths)
                mtimes_before = tuple(path.stat().st_mtime_ns for path in parquet_paths)
                service = DuckDbObservationQueryService(root, catalog=catalog)
                request = ObservationAnalyticsQuery(
                    project_id=project_id,
                    run_ids=(run_id,),
                    protocols=(IngestProtocol.FLOW,),
                    limit=2,
                )

                with patch(
                    "netverify.storage.duckdb_query.duckdb.connect",
                    wraps=__import__("duckdb").connect,
                ) as connect:
                    first_page = service.query(request)

                self.assertGreaterEqual(connect.call_count, 2)
                self.assertTrue(connect.call_args_list[-1].kwargs["read_only"])
                self.assertEqual(first_page.evidence.duckdb_access_mode, "READ_ONLY")
                self.assertEqual(
                    [observation.row.row_id for observation in first_page.observations],
                    [row.row_id for row in first_rows],
                )
                self.assertTrue(first_page.evidence.truncated)
                self.assertEqual(first_page.evidence.returned_row_count, 2)
                self.assertEqual(first_page.evidence.scanned_segment_count, 2)
                self.assertEqual(first_page.evidence.scanned_row_count, 4)
                self.assertEqual(
                    first_page.evidence.segment_ids,
                    (first.preparation.segment_id, second.preparation.segment_id),
                )
                self.assertRegex(first_page.evidence.query_sha256, r"^[0-9a-f]{64}$")
                self.assertRegex(
                    first_page.evidence.sqlite_snapshot_sha256,
                    r"^[0-9a-f]{64}$",
                )
                self.assertEqual(
                    {item.segment_id for item in first_page.observations},
                    {first.preparation.segment_id},
                )
                cursor = first_page.evidence.next_cursor
                self.assertIsNotNone(cursor)
                assert cursor is not None

                second_page = service.query(
                    ObservationAnalyticsQuery(
                        project_id=project_id,
                        run_ids=(run_id,),
                        protocols=(IngestProtocol.FLOW,),
                        after=cursor,
                        limit=2,
                    )
                )
                repeated = service.query(request)

                self.assertEqual(
                    [observation.row.row_id for observation in second_page.observations],
                    [row.row_id for row in second_rows],
                )
                self.assertFalse(second_page.evidence.truncated)
                self.assertIsNone(second_page.evidence.next_cursor)
                self.assertEqual(
                    first_page.evidence.query_sha256,
                    repeated.evidence.query_sha256,
                )
                self.assertEqual(
                    first_page.evidence.sqlite_snapshot_sha256,
                    repeated.evidence.sqlite_snapshot_sha256,
                )
                self.assertEqual(tuple(_sha256(path) for path in parquet_paths), hashes_before)
                self.assertEqual(
                    tuple(path.stat().st_mtime_ns for path in parquet_paths),
                    mtimes_before,
                )
                self.assertEqual(tuple(root.rglob("*.duckdb")), ())

    def test_typed_filters_are_exact_and_empty_project_is_a_valid_empty_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project_id = fixture_id(1)
            run_id = fixture_id(2)
            device_id = fixture_id(3)
            rows = _rows(
                10,
                count=3,
                project_id=project_id,
                run_id=run_id,
                device_id=device_id,
                protocol=IngestProtocol.METRIC,
            )
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    writer.publish(fixture_id(1010), rows)
                service = DuckDbObservationQueryService(root, catalog=catalog)

                filtered = service.query(
                    ObservationAnalyticsQuery(
                        project_id=project_id,
                        run_ids=(run_id,),
                        protocols=(IngestProtocol.METRIC,),
                        device_ids=(device_id,),
                        schema_versions=(3,),
                        received_at_start_ns=rows[1].received_at_ns,
                        received_at_end_ns=rows[2].received_at_ns,
                    )
                )
                empty = service.query(ObservationAnalyticsQuery(project_id=fixture_id(99)))

                self.assertEqual(
                    tuple(item.row for item in filtered.observations),
                    (rows[1],),
                )
                self.assertEqual(empty.observations, ())
                self.assertEqual(empty.evidence.scanned_segment_count, 1)
                self.assertEqual(empty.evidence.returned_row_count, 0)
                self.assertEqual(empty.evidence.duckdb_access_mode, "READ_ONLY")

    def test_selection_and_result_limits_fail_before_query_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project_id = fixture_id(1)
            run_id = fixture_id(2)
            rows = _rows(
                1,
                count=2,
                project_id=project_id,
                run_id=run_id,
                device_id=fixture_id(3),
                protocol=IngestProtocol.FLOW,
            )
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    writer.publish(fixture_id(1020), rows)
                    writer.publish(
                        fixture_id(1021),
                        _rows(
                            3,
                            count=1,
                            project_id=project_id,
                            run_id=run_id,
                            device_id=fixture_id(3),
                            protocol=IngestProtocol.FLOW,
                        ),
                    )

                cases = (
                    (
                        DuckDbQueryLimits(max_segments=1),
                        ObservationAnalyticsQuery(project_id=project_id),
                        "DUCKDB_QUERY_SEGMENT_LIMIT",
                    ),
                    (
                        DuckDbQueryLimits(max_scan_rows=2),
                        ObservationAnalyticsQuery(project_id=project_id),
                        "DUCKDB_QUERY_SCAN_ROW_LIMIT",
                    ),
                    (
                        DuckDbQueryLimits(max_scan_bytes=1024),
                        ObservationAnalyticsQuery(project_id=project_id),
                        "DUCKDB_QUERY_SCAN_BYTE_LIMIT",
                    ),
                    (
                        DuckDbQueryLimits(max_result_rows=2),
                        ObservationAnalyticsQuery(project_id=project_id, limit=3),
                        "DUCKDB_QUERY_RESULT_LIMIT",
                    ),
                    (
                        DuckDbQueryLimits(max_filter_values=1),
                        ObservationAnalyticsQuery(
                            project_id=project_id,
                            run_ids=(run_id, fixture_id(99)),
                        ),
                        "DUCKDB_QUERY_FILTER_LIMIT",
                    ),
                )
                for limits, request, code in cases:
                    with self.subTest(code=code):
                        service = DuckDbObservationQueryService(
                            root,
                            catalog=catalog,
                            limits=limits,
                        )
                        with patch("netverify.storage.duckdb_query.duckdb.connect") as connect:
                            with self.assertRaises(SegmentedIngestError) as rejected:
                                service.query(request)
                        self.assertEqual(rejected.exception.code, code)
                        connect.assert_not_called()

    def test_uncommitted_is_excluded_and_changed_or_non_parquet_segment_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project_id = fixture_id(1)
            rows = _rows(
                1,
                count=1,
                project_id=project_id,
                run_id=fixture_id(2),
                device_id=fixture_id(3),
                protocol=IngestProtocol.FLOW,
            )
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    committed = writer.publish(fixture_id(1030), rows).segment
                    with self.assertRaises(_InjectedBoundary):
                        writer.publish(
                            fixture_id(1031),
                            _rows(
                                2,
                                count=1,
                                project_id=project_id,
                                run_id=fixture_id(2),
                                device_id=fixture_id(3),
                                protocol=IngestProtocol.FLOW,
                            ),
                            fault_hook=_fail_after_prepare,
                        )
                service = DuckDbObservationQueryService(root, catalog=catalog)
                result = service.query(ObservationAnalyticsQuery(project_id=project_id))
                self.assertEqual(len(result.observations), 1)
                self.assertEqual(result.evidence.scanned_segment_count, 1)

                path = _workspace_path(root, committed.preparation.relative_path)
                with path.open("ab") as stream:
                    stream.write(b"changed")
                with self.assertRaises(SegmentedIngestError) as changed:
                    service.query(ObservationAnalyticsQuery(project_id=project_id))
                self.assertEqual(changed.exception.code, "DUCKDB_QUERY_SEGMENT_CHANGED")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project_id = fixture_id(1)
            with SegmentCatalog(root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=FixtureSegmentCodec(),
                ) as writer:
                    writer.publish(
                        fixture_id(1040),
                        _rows(
                            1,
                            count=1,
                            project_id=project_id,
                            run_id=fixture_id(2),
                            device_id=fixture_id(3),
                            protocol=IngestProtocol.FLOW,
                        ),
                    )
                with self.assertRaises(SegmentedIngestError) as wrong_format:
                    DuckDbObservationQueryService(root, catalog=catalog).query(
                        ObservationAnalyticsQuery(project_id=project_id)
                    )
                self.assertEqual(
                    wrong_format.exception.code,
                    "DUCKDB_QUERY_SEGMENT_FORMAT",
                )

    def test_missing_artifact_index_and_raw_sql_input_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            project_id = fixture_id(1)
            segment_id = fixture_id(1050)
            catalog = SegmentCatalog(catalog_path)
            with SegmentedIngestWriter(
                root,
                catalog=catalog,
                codec=ParquetSegmentCodec(),
            ) as writer:
                writer.publish(
                    segment_id,
                    _rows(
                        1,
                        count=1,
                        project_id=project_id,
                        run_id=fixture_id(2),
                        device_id=fixture_id(3),
                        protocol=IngestProtocol.FLOW,
                    ),
                )
            catalog.close()
            connection = sqlite3.connect(catalog_path)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("DELETE FROM segment_artifact WHERE segment_id = ?", (segment_id,))
            connection.commit()
            connection.close()

            with SegmentCatalog(catalog_path) as reopened:
                service = DuckDbObservationQueryService(root, catalog=reopened)
                with self.assertRaises(SegmentedIngestError) as artifact:
                    service.query(ObservationAnalyticsQuery(project_id=project_id))
                self.assertEqual(artifact.exception.code, "DUCKDB_QUERY_ARTIFACT_MISSING")
                with self.assertRaises(TypeError):
                    service.query("SELECT * FROM read_parquet('untrusted')")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            project_id = fixture_id(1)
            segment_id = fixture_id(1051)
            catalog = SegmentCatalog(catalog_path)
            with SegmentedIngestWriter(
                root,
                catalog=catalog,
                codec=ParquetSegmentCodec(),
            ) as writer:
                writer.publish(
                    segment_id,
                    _rows(
                        1,
                        count=1,
                        project_id=project_id,
                        run_id=fixture_id(2),
                        device_id=fixture_id(3),
                        protocol=IngestProtocol.FLOW,
                    ),
                )
            catalog.close()
            connection = sqlite3.connect(catalog_path)
            connection.execute(
                "UPDATE segment_index SET run_id = ? WHERE id = ?",
                (fixture_id(99), segment_id),
            )
            connection.commit()
            connection.close()

            with SegmentCatalog(catalog_path) as reopened:
                with self.assertRaises(SegmentedIngestError) as catalog_mismatch:
                    DuckDbObservationQueryService(root, catalog=reopened).query(
                        ObservationAnalyticsQuery(project_id=project_id)
                    )
                self.assertEqual(
                    catalog_mismatch.exception.code,
                    "DUCKDB_QUERY_CATALOG_MISMATCH",
                )

    def test_query_and_cursor_validation_rejects_ambiguous_or_unbounded_input(self) -> None:
        project_id = fixture_id(1)
        with self.assertRaises(ValueError):
            ObservationAnalyticsQuery(project_id=project_id, run_ids=(fixture_id(2),) * 2)
        with self.assertRaises(ValueError):
            ObservationAnalyticsQuery(
                project_id=project_id,
                received_at_start_ns=20,
                received_at_end_ns=20,
            )
        with self.assertRaises(ValueError):
            ObservationAnalyticsQuery(project_id=project_id, limit=0)
        with self.assertRaises(ValueError):
            ObservationQueryCursor(-1, fixture_id(2))
        with self.assertRaises(ValueError):
            ObservationQueryCursor(1, "not-a-uuid")


if __name__ == "__main__":
    unittest.main()
