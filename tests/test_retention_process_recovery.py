from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from netverify.engine import WindowsJobProcess
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.retention import RetentionManager, RetentionPolicy
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from tests.fixtures.segment_writer_worker import fixture_id, fixture_rows

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "retention_worker.py"
_QUERY_LEASE_WORKER = _ROOT / "tests" / "fixtures" / "query_lease_worker.py"
_NOW = 1_740_000_000_000_000_000
_DAY_NS = 86_400_000_000_000
_PHASES = (
    "after_mark",
    "after_lease_drain",
    "after_tombstone",
    "after_file_delete",
    "after_audit",
)


@unittest.skipUnless(os.name == "nt", "Windows Job Object acceptance requires Windows")
class RetentionProcessRecoveryTests(unittest.TestCase):
    def _wait_ready(
        self,
        path: Path,
        process: WindowsJobProcess,
    ) -> dict[str, object]:
        for _ in range(1_000):
            if path.exists():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    return payload
            if process.poll() is not None:
                self.fail(f"retention worker exited before readiness: {process.returncode}")
            time.sleep(0.01)
        self.fail(f"retention worker readiness timed out: {path}")

    def test_actual_process_kill_at_every_retention_boundary_recovers_once(self) -> None:
        for sequence, phase in enumerate(_PHASES, start=900):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                workspace = Path(temporary).resolve()
                catalog_path = workspace / "segments.sqlite3"
                ready_path = workspace / "ready.json"
                segment_id = fixture_id(40_000 + sequence)
                with SegmentCatalog(catalog_path) as catalog:
                    with SegmentedIngestWriter(
                        workspace,
                        catalog=catalog,
                        codec=ParquetSegmentCodec(),
                    ) as writer:
                        writer.publish(
                            segment_id,
                            fixture_rows(),
                            now_ns=_NOW - 20 * _DAY_NS,
                        )

                command = [
                    sys.executable,
                    str(_WORKER),
                    "--workspace",
                    str(workspace),
                    "--catalog",
                    str(catalog_path),
                    "--phase",
                    phase,
                    "--ready",
                    str(ready_path),
                    "--days",
                    "7",
                    "--byte-quota",
                    str(10**9),
                    "--now-ns",
                    str(_NOW),
                ]
                process = WindowsJobProcess.launch(command, cwd=_ROOT)
                try:
                    payload = self._wait_ready(ready_path, process)
                    self.assertEqual(payload["phase"], phase)
                    descendant_pid = int(payload["descendant_pid"])
                    process.record_descendant(descendant_pid)
                    termination = process.terminate(timeout=10)
                except BaseException:
                    process.close()
                    raise

                self.assertTrue(termination.clean)
                self.assertEqual(termination.active_processes, 0)
                self.assertEqual(termination.live_descendant_pids, ())
                self.assertEqual(termination.descendant_pids, (descendant_pid,))

                manager = RetentionManager(workspace, catalog_path=catalog_path)
                manager.sweep(
                    RetentionPolicy(days=7, byte_quota=10**9),
                    now_ns=_NOW + 1,
                )
                audit = manager.store.verify_audit_chain()
                self.assertEqual(len(audit), 1)
                self.assertEqual(audit[0].segment_id, segment_id)
                self.assertEqual(tuple(workspace.rglob("*.parquet")), ())
                with SegmentCatalog(catalog_path) as catalog:
                    self.assertIsNone(catalog.get_segment(segment_id))
                    self.assertEqual(catalog.list_segments(), ())
                with closing(sqlite3.connect(catalog_path)) as connection:
                    item = connection.execute(
                        "SELECT state FROM retention_item WHERE segment_id = ?",
                        (segment_id,),
                    ).fetchone()
                    sweep = connection.execute("SELECT state FROM retention_sweep").fetchone()
                    leases = connection.execute(
                        "SELECT COUNT(*) FROM retention_query_lease"
                    ).fetchone()[0]
                self.assertEqual(item, ("AUDITED",))
                self.assertEqual(sweep, ("COMPLETE",))
                self.assertEqual(leases, 0)

    def test_killed_query_process_lease_is_reaped_before_retention(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary).resolve()
            catalog_path = workspace / "segments.sqlite3"
            ready_path = workspace / "query-ready.json"
            segment_id = fixture_id(50_000)
            with SegmentCatalog(catalog_path) as catalog:
                with SegmentedIngestWriter(
                    workspace,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    writer.publish(
                        segment_id,
                        fixture_rows(),
                        now_ns=_NOW - 20 * _DAY_NS,
                    )

            process = WindowsJobProcess.launch(
                [
                    sys.executable,
                    str(_QUERY_LEASE_WORKER),
                    "--catalog",
                    str(catalog_path),
                    "--segment-id",
                    segment_id,
                    "--ready",
                    str(ready_path),
                ],
                cwd=_ROOT,
            )
            try:
                payload = self._wait_ready(ready_path, process)
                self.assertEqual(payload["segment_id"], segment_id)
                query_pid = int(payload["process_id"])
                process.record_descendant(query_pid)
                termination = process.terminate(timeout=10)
            except BaseException:
                process.close()
                raise
            self.assertTrue(termination.clean)
            self.assertEqual(termination.active_processes, 0)
            self.assertEqual(termination.live_descendant_pids, ())
            self.assertEqual(termination.descendant_pids, (query_pid,))

            manager = RetentionManager(workspace, catalog_path=catalog_path)
            report = manager.sweep(
                RetentionPolicy(days=7, byte_quota=10**9),
                now_ns=_NOW,
            )
            self.assertEqual(report.deleted_segment_ids, (segment_id,))
            self.assertEqual(len(manager.store.verify_audit_chain()), 1)
            with closing(sqlite3.connect(catalog_path)) as connection:
                leases = connection.execute(
                    "SELECT COUNT(*) FROM retention_query_lease"
                ).fetchone()[0]
            self.assertEqual(leases, 0)


if __name__ == "__main__":
    unittest.main()
