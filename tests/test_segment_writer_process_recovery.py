from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path, PurePosixPath

from netverify.engine import WindowsJobProcess
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.segment_writer import (
    SegmentCatalog,
    SegmentCompleteness,
    SegmentedIngestWriter,
    SegmentState,
)
from netverify.storage.segmented_ingest import summarize_canonical_rows
from tests.fixtures.segment_writer_worker import fixture_id, fixture_rows

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "segment_writer_worker.py"
_PHASES = (
    "after_prepare",
    "after_temp_write",
    "after_footer_validation",
    "after_atomic_rename",
    "after_catalog_commit",
)


def _workspace_path(root: Path, relative_path: str) -> Path:
    return root / Path(*PurePosixPath(relative_path).parts)


@unittest.skipUnless(os.name == "nt", "Windows Job Object acceptance requires Windows")
class SegmentWriterProcessRecoveryTests(unittest.TestCase):
    def _wait_ready(
        self,
        path: Path,
        process: WindowsJobProcess,
    ) -> dict[str, object]:
        for _ in range(1000):
            if path.exists():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    return payload
            if process.poll() is not None:
                self.fail(f"segment worker exited before readiness: {process.returncode}")
            time.sleep(0.01)
        self.fail(f"segment worker readiness timed out: {path}")

    def test_actual_process_kill_at_each_parquet_commit_phase_has_no_row_loss(self) -> None:
        expected_rows = fixture_rows()
        expected = summarize_canonical_rows(expected_rows)
        for sequence, phase in enumerate(_PHASES, start=700):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                workspace = Path(temporary).resolve()
                catalog_path = workspace / "segments.sqlite3"
                ready_path = workspace / "ready.json"
                segment_id = fixture_id(sequence)
                command = [
                    sys.executable,
                    str(_WORKER),
                    "--workspace",
                    str(workspace),
                    "--catalog",
                    str(catalog_path),
                    "--segment-id",
                    segment_id,
                    "--phase",
                    phase,
                    "--ready",
                    str(ready_path),
                    "--codec",
                    "parquet",
                ]
                process = WindowsJobProcess.launch(command, cwd=_ROOT)
                try:
                    payload = self._wait_ready(ready_path, process)
                    self.assertEqual(payload["phase"], phase)
                    self.assertEqual(payload["segment_id"], segment_id)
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

                with SegmentCatalog(catalog_path) as catalog:
                    with SegmentedIngestWriter(
                        workspace,
                        catalog=catalog,
                        codec=ParquetSegmentCodec(),
                    ) as writer:
                        report = writer.recover(now_ns=1_731_000_000_200_000_000)

                    record = catalog.get_segment(segment_id)
                    self.assertIsNotNone(record)
                    assert record is not None
                    if phase == "after_prepare":
                        self.assertEqual(record.state, SegmentState.INCOMPLETE)
                        self.assertEqual(report.completeness, SegmentCompleteness.INCONCLUSIVE)
                        self.assertEqual(report.missing_segments, (segment_id,))
                        self.assertEqual(report.resumed_segments, ())
                        continue

                    self.assertEqual(record.state, SegmentState.COMMITTED)
                    self.assertEqual(report.completeness, SegmentCompleteness.COMPLETE)
                    self.assertTrue(catalog.artifact_exists(segment_id))
                    self.assertEqual(
                        report.resumed_segments,
                        () if phase == "after_catalog_commit" else (segment_id,),
                    )
                    final_path = _workspace_path(
                        workspace,
                        record.preparation.relative_path,
                    )
                    recovered = summarize_canonical_rows(
                        ParquetSegmentCodec().read_rows(final_path)
                    )
                    self.assertEqual(recovered.row_count, expected.row_count)
                    self.assertEqual(recovered.primary_keys, expected.primary_keys)
                    self.assertEqual(recovered.primary_key_sha256, expected.primary_key_sha256)
                    self.assertEqual(recovered.semantic_sha256, expected.semantic_sha256)
                    for row in expected_rows:
                        self.assertTrue(catalog.has_row(segment_id, row.row_id))


if __name__ == "__main__":
    unittest.main()
