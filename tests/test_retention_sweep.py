from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from netverify.storage.duckdb_query import (
    DuckDbObservationQueryService,
    ObservationAnalyticsQuery,
)
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.retention import (
    QueryLeaseRegistry,
    RetentionGuardKind,
    RetentionManager,
    RetentionPolicy,
    RetentionReferenceKind,
    RetentionStore,
)
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    SegmentedIngestError,
)
from tests.fixtures.segment_writer_worker import fixture_id

_DAY_NS = 86_400_000_000_000
_NOW = 1_740_000_000_000_000_000


def _rows(sequence: int, run_id: str) -> tuple[CanonicalObservationRow, ...]:
    return (
        CanonicalObservationRow(
            row_id=fixture_id(10_000 + sequence),
            project_id=fixture_id(9_000),
            run_id=run_id,
            device_id=fixture_id(9_001),
            listener_id=fixture_id(9_002),
            worker_instance_id=fixture_id(9_003),
            protocol=IngestProtocol.FLOW,
            schema_version=3,
            worker_generation=1,
            received_at_ns=_NOW - 40 * _DAY_NS + sequence,
            source_at_ns=_NOW - 40 * _DAY_NS + sequence - 1,
            monotonic_ns=sequence,
            source_sequence=sequence,
            segment_sequence=sequence,
            payload={"sequence": sequence, "source": "retention-fixture"},
        ),
    )


def _path(root: Path, relative_path: str) -> Path:
    return root / Path(*PurePosixPath(relative_path).parts)


def _publish(
    root: Path,
    catalog: SegmentCatalog,
    sequence: int,
    *,
    run_id: str,
    committed_at_ns: int,
):
    with SegmentedIngestWriter(
        root,
        catalog=catalog,
        codec=ParquetSegmentCodec(),
    ) as writer:
        return writer.publish(
            fixture_id(20_000 + sequence),
            _rows(sequence, run_id),
            now_ns=committed_at_ns,
        ).segment


class _Boundary(RuntimeError):
    pass


class RetentionSweepTests(unittest.TestCase):
    def test_age_policy_preserves_locked_open_legal_hold_and_both_reference_kinds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            runs = tuple(fixture_id(30_000 + number) for number in range(6))
            with SegmentCatalog(catalog_path) as catalog:
                segments = tuple(
                    _publish(
                        root,
                        catalog,
                        number,
                        run_id=runs[number],
                        committed_at_ns=_NOW - (20 + number) * _DAY_NS,
                    )
                    for number in range(6)
                )
                manager = RetentionManager(root, catalog_path=catalog_path)
                manager.store.set_run_guard(runs[1], RetentionGuardKind.LOCKED, enabled=True)
                manager.store.set_run_guard(runs[2], RetentionGuardKind.OPEN, enabled=True)
                manager.store.set_run_guard(
                    runs[3],
                    RetentionGuardKind.LEGAL_HOLD,
                    enabled=True,
                )
                manager.store.add_reference(
                    "segment-reference",
                    segments[4].preparation.segment_id,
                    RetentionReferenceKind.SEGMENT,
                    owner_id="evidence-bundle",
                )
                manager.store.add_reference(
                    "artifact-reference",
                    segments[5].preparation.segment_id,
                    RetentionReferenceKind.ARTIFACT,
                    owner_id="export-index",
                )

                report = manager.sweep(
                    RetentionPolicy(days=7, byte_quota=10**9),
                    now_ns=_NOW,
                )

                self.assertEqual(
                    report.selected_segment_ids,
                    (segments[0].preparation.segment_id,),
                )
                self.assertEqual(
                    set(report.protected_segment_ids),
                    {segment.preparation.segment_id for segment in segments[1:]},
                )
                self.assertIsNone(catalog.get_segment(segments[0].preparation.segment_id))
                self.assertFalse(_path(root, segments[0].preparation.relative_path).exists())
                for segment in segments[1:]:
                    self.assertTrue(catalog.has_segment(segment.preparation.segment_id))
                    self.assertTrue(_path(root, segment.preparation.relative_path).is_file())
                audit = manager.store.verify_audit_chain()
                self.assertEqual(len(audit), 1)
                self.assertEqual(audit[0].segment_id, segments[0].preparation.segment_id)
                self.assertEqual(audit[0].reason, "AGE")

    def test_byte_quota_removes_oldest_eligible_and_reports_protected_quota_shortfall(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            with SegmentCatalog(catalog_path) as catalog:
                segments = tuple(
                    _publish(
                        root,
                        catalog,
                        100 + number,
                        run_id=fixture_id(31_000 + number),
                        committed_at_ns=_NOW - (5 - number) * _DAY_NS,
                    )
                    for number in range(3)
                )
                quota = int(segments[-1].byte_count or 0)
                manager = RetentionManager(root, catalog_path=catalog_path)

                report = manager.sweep(
                    RetentionPolicy(days=30, byte_quota=quota),
                    now_ns=_NOW,
                )

                self.assertEqual(
                    report.selected_segment_ids,
                    tuple(segment.preparation.segment_id for segment in segments[:2]),
                )
                self.assertTrue(report.quota_satisfied)
                self.assertLessEqual(report.retained_bytes, quota)

            with tempfile.TemporaryDirectory() as second_temporary:
                second_root = Path(second_temporary).resolve()
                second_catalog_path = second_root / "segments.sqlite3"
                with SegmentCatalog(second_catalog_path) as catalog:
                    protected = _publish(
                        second_root,
                        catalog,
                        200,
                        run_id=fixture_id(32_000),
                        committed_at_ns=_NOW - _DAY_NS,
                    )
                    manager = RetentionManager(
                        second_root,
                        catalog_path=second_catalog_path,
                    )
                    manager.store.set_run_guard(
                        protected.preparation.run_id,
                        RetentionGuardKind.LOCKED,
                        enabled=True,
                    )
                    report = manager.sweep(
                        RetentionPolicy(days=30, byte_quota=1),
                        now_ns=_NOW,
                    )
                    self.assertFalse(report.quota_satisfied)
                    self.assertEqual(
                        report.protected_segment_ids,
                        (protected.preparation.segment_id,),
                    )
                    self.assertTrue(catalog.has_segment(protected.preparation.segment_id))

    def test_query_lease_drains_and_actual_duckdb_query_holds_then_releases_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            with SegmentCatalog(catalog_path) as catalog:
                segment = _publish(
                    root,
                    catalog,
                    300,
                    run_id=fixture_id(33_000),
                    committed_at_ns=_NOW - 20 * _DAY_NS,
                )
                manager = RetentionManager(root, catalog_path=catalog_path)
                registry = QueryLeaseRegistry(catalog_path)
                failures: list[BaseException] = []

                with registry.acquire((segment.preparation.segment_id,)):
                    thread = threading.Thread(
                        target=lambda: self._sweep_in_thread(manager, failures),
                    )
                    thread.start()
                    self._wait_for_retention_state(catalog_path, "MARKED")
                    self.assertTrue(thread.is_alive())
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(failures, [])
                self.assertIsNone(catalog.get_segment(segment.preparation.segment_id))

            with tempfile.TemporaryDirectory() as query_temporary:
                query_root = Path(query_temporary).resolve()
                query_catalog_path = query_root / "segments.sqlite3"
                with SegmentCatalog(query_catalog_path) as catalog:
                    segment = _publish(
                        query_root,
                        catalog,
                        301,
                        run_id=fixture_id(33_001),
                        committed_at_ns=_NOW,
                    )
                    service = DuckDbObservationQueryService(query_root, catalog=catalog)
                    original = service._execute_read_only

                    def inspect_lease(*args, **kwargs):
                        with closing(sqlite3.connect(query_catalog_path)) as connection:
                            active = connection.execute(
                                "SELECT COUNT(*) FROM retention_query_lease"
                            ).fetchone()[0]
                        self.assertEqual(active, 1)
                        return original(*args, **kwargs)

                    with patch.object(
                        service,
                        "_execute_read_only",
                        side_effect=inspect_lease,
                    ):
                        result = service.query(
                            ObservationAnalyticsQuery(
                                project_id=_rows(301, segment.preparation.run_id)[0].project_id
                            )
                        )
                    self.assertIsNotNone(result.evidence.query_lease_id)
                    with closing(sqlite3.connect(query_catalog_path)) as connection:
                        active = connection.execute(
                            "SELECT COUNT(*) FROM retention_query_lease"
                        ).fetchone()[0]
                    self.assertEqual(active, 0)

    @staticmethod
    def _sweep_in_thread(manager: RetentionManager, failures: list[BaseException]) -> None:
        try:
            manager.sweep(
                RetentionPolicy(days=7, byte_quota=10**9),
                now_ns=_NOW,
                lease_drain_timeout_ms=2_000,
            )
        except BaseException as cause:
            failures.append(cause)

    def _wait_for_retention_state(self, catalog_path: Path, state: str) -> None:
        for _ in range(200):
            with closing(sqlite3.connect(catalog_path)) as connection:
                row = connection.execute("SELECT state FROM retention_item LIMIT 1").fetchone()
            if row is not None and row[0] == state:
                return
            time.sleep(0.01)
        self.fail(f"retention state did not reach {state}")

    def test_mark_blocks_new_reference_guard_and_query_then_recovery_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            with SegmentCatalog(catalog_path) as catalog:
                segment = _publish(
                    root,
                    catalog,
                    400,
                    run_id=fixture_id(34_000),
                    committed_at_ns=_NOW - 20 * _DAY_NS,
                )
                manager = RetentionManager(root, catalog_path=catalog_path)

                def fail_after_mark(phase: str) -> None:
                    if phase == "after_mark":
                        raise _Boundary(phase)

                with self.assertRaises(_Boundary):
                    manager.sweep(
                        RetentionPolicy(days=7, byte_quota=10**9),
                        now_ns=_NOW,
                        fault_hook=fail_after_mark,
                    )

                with self.assertRaises(SegmentedIngestError) as reference_failure:
                    manager.store.add_reference(
                        "late-reference",
                        segment.preparation.segment_id,
                        RetentionReferenceKind.SEGMENT,
                        owner_id="late-owner",
                    )
                self.assertEqual(
                    reference_failure.exception.code,
                    "RETENTION_REFERENCE_TARGET_UNAVAILABLE",
                )
                with self.assertRaises(SegmentedIngestError) as guard_failure:
                    manager.store.set_run_guard(
                        segment.preparation.run_id,
                        RetentionGuardKind.LOCKED,
                        enabled=True,
                    )
                self.assertEqual(guard_failure.exception.code, "RETENTION_GUARD_TOO_LATE")
                with self.assertRaises(SegmentedIngestError) as query_failure:
                    with QueryLeaseRegistry(catalog_path).acquire(
                        (segment.preparation.segment_id,)
                    ):
                        pass
                self.assertEqual(
                    query_failure.exception.code,
                    "QUERY_LEASE_SEGMENT_UNAVAILABLE",
                )
                with self.assertRaises(SegmentedIngestError) as benchmark_failure:
                    manager.store.set_benchmark_active(True)
                self.assertEqual(
                    benchmark_failure.exception.code,
                    "RETENTION_BENCHMARK_TOO_LATE",
                )

                report = manager.sweep(
                    RetentionPolicy(days=7, byte_quota=10**9),
                    now_ns=_NOW + 1,
                )
                self.assertEqual(len(report.resumed_sweep_ids), 1)
                self.assertIsNone(catalog.get_segment(segment.preparation.segment_id))
                audit = manager.store.verify_audit_chain()
                self.assertEqual(len(audit), 1)

                repeated = manager.sweep(
                    RetentionPolicy(days=7, byte_quota=10**9),
                    now_ns=_NOW + 2,
                )
                self.assertEqual(repeated.selected_segment_ids, ())
                self.assertEqual(len(manager.store.verify_audit_chain()), 1)

    def test_benchmark_pause_disk_preflight_writer_lock_and_content_mutation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            with SegmentCatalog(catalog_path) as catalog:
                segment = _publish(
                    root,
                    catalog,
                    500,
                    run_id=fixture_id(35_000),
                    committed_at_ns=_NOW - 20 * _DAY_NS,
                )
                manager = RetentionManager(root, catalog_path=catalog_path)
                manager.store.set_benchmark_active(True)
                with self.assertRaises(SegmentedIngestError) as paused:
                    manager.sweep(
                        RetentionPolicy(days=7, byte_quota=10**9),
                        now_ns=_NOW,
                    )
                self.assertEqual(paused.exception.code, "RETENTION_BENCHMARK_ACTIVE")
                manager.store.set_benchmark_active(False)

                with patch(
                    "netverify.storage.retention.shutil.disk_usage",
                    return_value=shutil._ntuple_diskusage(1_000, 500, 500),
                ):
                    preflight = manager.preflight_expected_output(300)
                self.assertEqual(preflight.required_free_bytes, 600)
                self.assertFalse(preflight.sufficient)

                writer = SegmentedIngestWriter(
                    root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                )
                try:
                    with self.assertRaises(SegmentedIngestError) as locked:
                        manager.sweep(
                            RetentionPolicy(days=7, byte_quota=10**9),
                            now_ns=_NOW,
                        )
                    self.assertEqual(locked.exception.code, "SEGMENT_WRITER_ALREADY_ACTIVE")
                finally:
                    writer.close()

                path = _path(root, segment.preparation.relative_path)
                original_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                with path.open("ab") as stream:
                    stream.write(b"mutation")
                with self.assertRaises(SegmentedIngestError) as changed:
                    manager.sweep(
                        RetentionPolicy(days=7, byte_quota=10**9),
                        now_ns=_NOW,
                    )
                self.assertEqual(changed.exception.code, "RETENTION_CANDIDATE_CHANGED")
                self.assertTrue(catalog.has_segment(segment.preparation.segment_id))
                self.assertTrue(path.is_file())
                self.assertNotEqual(hashlib.sha256(path.read_bytes()).hexdigest(), original_hash)

    def test_audit_chain_tamper_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            catalog_path = root / "segments.sqlite3"
            with SegmentCatalog(catalog_path) as catalog:
                _publish(
                    root,
                    catalog,
                    600,
                    run_id=fixture_id(36_000),
                    committed_at_ns=_NOW - 20 * _DAY_NS,
                )
                manager = RetentionManager(root, catalog_path=catalog_path)
                manager.sweep(
                    RetentionPolicy(days=7, byte_quota=10**9),
                    now_ns=_NOW,
                )
                manager.store.verify_audit_chain()
                with closing(sqlite3.connect(catalog_path)) as connection:
                    connection.execute("UPDATE retention_audit SET reason = 'MUTATED'")
                    connection.commit()
                with self.assertRaises(SegmentedIngestError) as failure:
                    RetentionStore(catalog_path).verify_audit_chain()
                self.assertEqual(failure.exception.code, "RETENTION_AUDIT_CHAIN_BROKEN")


if __name__ == "__main__":
    unittest.main()
