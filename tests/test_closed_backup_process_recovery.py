from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from netverify.engine import WindowsJobProcess
from netverify.storage.backup import (
    ClosedBackupManager,
    NetworkShareInspection,
)
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.workspace_policy import DRIVE_REMOTE
from tests.fixtures.segment_writer_worker import fixture_id, fixture_rows

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "closed_backup_worker.py"
_NOW = 1_751_000_000_000_000_000
_PHASES = (
    "after_checkpoint",
    "after_local_finalize",
    "after_copy_partial",
    "after_destination_commit",
    "after_audit",
)


class _LocalRemoteProbe:
    def inspect(self, path: Path) -> NetworkShareInspection:
        resolved = path.resolve()
        return NetworkShareInspection(
            path=resolved,
            remote=True,
            exists=resolved.exists(),
            is_directory=resolved.is_dir(),
            drive_type=DRIVE_REMOTE,
        )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(os.name == "nt", "Windows Job Object acceptance requires Windows")
class ClosedBackupProcessRecoveryTests(unittest.TestCase):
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
                self.fail(f"backup worker exited before readiness: {process.returncode}")
            time.sleep(0.01)
        self.fail(f"backup worker readiness timed out: {path}")

    def test_actual_process_kill_at_every_copy_boundary_resumes_once(self) -> None:
        for sequence, phase in enumerate(_PHASES, start=1):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary).resolve()
                workspace = base / "workspace"
                target = base / "network-share"
                workspace.mkdir()
                target.mkdir()
                catalog_path = workspace / "segments.sqlite3"
                ready_path = base / "ready.json"
                with SegmentCatalog(catalog_path) as catalog:
                    with SegmentedIngestWriter(
                        workspace,
                        catalog=catalog,
                        codec=ParquetSegmentCodec(),
                    ) as writer:
                        writer.publish(
                            fixture_id(70_000 + sequence),
                            fixture_rows(),
                            now_ns=_NOW + sequence,
                        )

                process = WindowsJobProcess.launch(
                    [
                        sys.executable,
                        str(_WORKER),
                        "--workspace",
                        str(workspace),
                        "--catalog",
                        str(catalog_path),
                        "--target",
                        str(target),
                        "--phase",
                        phase,
                        "--ready",
                        str(ready_path),
                        "--now-ns",
                        str(_NOW),
                    ],
                    cwd=_ROOT,
                )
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

                manager = ClosedBackupManager(
                    workspace,
                    catalog_path=catalog_path,
                    target_probe=_LocalRemoteProbe(),
                )
                report = manager.backup(
                    target,
                    engine_shutdown_confirmed=True,
                    now_ns=_NOW + 1,
                )
                audit = manager.store.verify_audit_chain()
                local_archives = tuple((workspace / "backups").glob("closed-backup-*.zip"))
                remote_archives = tuple(target.glob("closed-backup-*.zip"))
                stale_snapshots = tuple((workspace / "backups").glob(".snapshot-*"))
                stale_local_partials = tuple((workspace / "backups").glob("*.partial"))
                stale_remote_partials = tuple(target.glob("*.partial"))

                self.assertEqual(len(audit), 1)
                self.assertEqual(len(local_archives), 1)
                self.assertEqual(len(remote_archives), 1)
                self.assertEqual(report.snapshot_id, audit[0].snapshot_id)
                self.assertEqual(_sha256(local_archives[0]), audit[0].archive_sha256)
                self.assertEqual(_sha256(remote_archives[0]), audit[0].archive_sha256)
                self.assertEqual(stale_snapshots, ())
                self.assertEqual(stale_local_partials, ())
                self.assertEqual(stale_remote_partials, ())


if __name__ == "__main__":
    unittest.main()
