from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

from netverify.storage.backup import (
    ClosedBackupError,
    ClosedBackupManager,
    NetworkShareInspection,
)
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.segment_writer import (
    SegmentCatalog,
    SegmentedIngestError,
    SegmentedIngestWriter,
)
from netverify.storage.workspace_policy import DRIVE_REMOTE
from tests.fixtures.segment_writer_worker import fixture_id, fixture_rows

_NOW = 1_750_000_000_000_000_000


class _RemoteProbe:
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


class ClosedBackupTests(unittest.TestCase):
    def _prepare_workspace(self, base: Path, *, sequence: int = 1) -> tuple[Path, Path, str]:
        workspace = base / "workspace"
        workspace.mkdir()
        catalog_path = workspace / "segments.sqlite3"
        segment_id = fixture_id(60_000 + sequence)
        with SegmentCatalog(catalog_path) as catalog:
            with SegmentedIngestWriter(
                workspace,
                catalog=catalog,
                codec=ParquetSegmentCodec(),
            ) as writer:
                writer.publish(segment_id, fixture_rows(), now_ns=_NOW + sequence)
        with closing(sqlite3.connect(workspace / "project.sqlite3")) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("CREATE TABLE project_state(key TEXT PRIMARY KEY, value TEXT)")
            connection.execute("INSERT INTO project_state VALUES ('closed', 'true')")
            connection.commit()
        (workspace / "operator-note.txt").write_text("closed workspace\n", encoding="utf-8")
        return workspace, catalog_path, segment_id

    def _manager(self, workspace: Path, catalog_path: Path) -> ClosedBackupManager:
        return ClosedBackupManager(
            workspace,
            catalog_path=catalog_path,
            target_probe=_RemoteProbe(),
        )

    def test_closed_workspace_creates_verified_manifest_zip_and_only_zip_is_copied(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = self._manager(workspace, catalog_path)

            report = manager.backup(
                target,
                engine_shutdown_confirmed=True,
                now_ns=_NOW,
            )

            self.assertTrue(report.copied)
            self.assertFalse(report.recovered)
            self.assertEqual(report.destination_path.parent, target)
            self.assertEqual(_sha256(report.archive_path), report.archive_sha256)
            self.assertEqual(_sha256(report.destination_path), report.archive_sha256)
            self.assertEqual(tuple(target.iterdir()), (report.destination_path,))
            with zipfile.ZipFile(report.destination_path, "r") as archive:
                manifest = json.loads(archive.read("_backup/manifest.json"))
                names = archive.namelist()
            self.assertEqual(manifest["schema_version"], "closed-backup/v1")
            self.assertEqual(manifest["snapshot_id"], report.snapshot_id)
            self.assertEqual(names[0], "_backup/manifest.json")
            self.assertIn("segments.sqlite3", names)
            self.assertIn("project.sqlite3", names)
            self.assertTrue(any(name.endswith(".parquet") for name in names))
            self.assertNotIn(".storage-writer.lock", names)
            self.assertFalse(any(name.startswith("backups/") for name in names))
            self.assertEqual(len(manager.store.verify_audit_chain()), 1)

    def test_engine_writer_and_open_catalog_must_all_be_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = self._manager(workspace, catalog_path)

            with self.assertRaises(ClosedBackupError) as engine_failure:
                manager.backup(target, engine_shutdown_confirmed=False)
            self.assertEqual(engine_failure.exception.code, "BACKUP_ENGINE_NOT_SHUT_DOWN")
            self.assertFalse((workspace / "backups").exists())

            with SegmentCatalog(catalog_path) as catalog:
                with SegmentedIngestWriter(
                    workspace,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ):
                    with self.assertRaises(SegmentedIngestError) as writer_failure:
                        manager.backup(target, engine_shutdown_confirmed=True)
                    self.assertEqual(
                        writer_failure.exception.code,
                        "SEGMENT_WRITER_ALREADY_ACTIVE",
                    )

            with SegmentCatalog(catalog_path):
                with self.assertRaises(ClosedBackupError) as catalog_failure:
                    manager.backup(target, engine_shutdown_confirmed=True)
                self.assertEqual(catalog_failure.exception.code, "BACKUP_SQLITE_STILL_OPEN")

    @unittest.skipUnless(os.name == "nt", "Win32 target classification")
    def test_actual_local_directory_is_rejected_before_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "local-target"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = ClosedBackupManager(workspace, catalog_path=catalog_path)

            with self.assertRaises(ClosedBackupError) as failure:
                manager.backup(target, engine_shutdown_confirmed=True)

            self.assertEqual(failure.exception.code, "BACKUP_TARGET_NOT_NETWORK_SHARE")
            self.assertFalse((workspace / "backups").exists())
            self.assertEqual(tuple(target.iterdir()), ())

    def test_idempotent_repeat_and_incremental_new_snapshot_copy_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = self._manager(workspace, catalog_path)

            first = manager.backup(target, engine_shutdown_confirmed=True, now_ns=_NOW)
            repeated = manager.backup(
                target,
                engine_shutdown_confirmed=True,
                now_ns=_NOW + 1,
            )
            self.assertEqual(repeated.job_id, first.job_id)
            self.assertEqual(repeated.snapshot_id, first.snapshot_id)
            self.assertFalse(repeated.copied)
            self.assertEqual(len(manager.store.verify_audit_chain()), 1)

            with SegmentCatalog(catalog_path) as catalog:
                with SegmentedIngestWriter(
                    workspace,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    writer.publish(
                        fixture_id(61_000),
                        fixture_rows(),
                        now_ns=_NOW + 2,
                    )
            changed = manager.backup(
                target,
                engine_shutdown_confirmed=True,
                now_ns=_NOW + 3,
            )
            self.assertNotEqual(changed.snapshot_id, first.snapshot_id)
            self.assertTrue(changed.copied)
            self.assertEqual(len(tuple(target.glob("closed-backup-*.zip"))), 2)
            self.assertEqual(len(manager.store.verify_audit_chain()), 2)

    def test_segment_hash_preparing_partial_and_reserved_paths_fail_closed(self) -> None:
        mutations = ("segment", "partial", "reserved")
        for sequence, mutation in enumerate(mutations, start=1):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary).resolve()
                target = base / "network-share"
                target.mkdir()
                workspace, catalog_path, segment_id = self._prepare_workspace(
                    base,
                    sequence=sequence,
                )
                if mutation == "segment":
                    with SegmentCatalog(catalog_path) as catalog:
                        segment = catalog.get_segment(segment_id)
                        assert segment is not None
                        path = workspace / segment.preparation.relative_path
                    path.write_bytes(path.read_bytes() + b"mutation")
                    expected = "BACKUP_COMMITTED_SEGMENT_CHANGED"
                elif mutation == "partial":
                    (workspace / "orphan.partial").write_bytes(b"partial")
                    expected = "BACKUP_PARTIAL_SOURCE_PRESENT"
                else:
                    reserved = workspace / "_backup"
                    reserved.mkdir()
                    (reserved / "manifest.json").write_text("collision", encoding="utf-8")
                    expected = "BACKUP_RESERVED_PATH_CONFLICT"

                with self.assertRaises(ClosedBackupError) as failure:
                    self._manager(workspace, catalog_path).backup(
                        target,
                        engine_shutdown_confirmed=True,
                    )
                self.assertEqual(failure.exception.code, expected)
                self.assertEqual(tuple(target.iterdir()), ())

    def test_source_change_after_checkpoint_and_destination_tamper_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, segment_id = self._prepare_workspace(base)
            with SegmentCatalog(catalog_path) as catalog:
                segment = catalog.get_segment(segment_id)
                assert segment is not None
                segment_path = workspace / segment.preparation.relative_path
            manager = self._manager(workspace, catalog_path)

            def mutate(phase: str) -> None:
                if phase == "after_checkpoint":
                    segment_path.write_bytes(segment_path.read_bytes() + b"late")

            with self.assertRaises(ClosedBackupError) as source_failure:
                manager.backup(
                    target,
                    engine_shutdown_confirmed=True,
                    fault_hook=mutate,
                )
            self.assertEqual(
                source_failure.exception.code,
                "BACKUP_SOURCE_CHANGED_DURING_ARCHIVE",
            )
            self.assertEqual(tuple(target.iterdir()), ())

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = self._manager(workspace, catalog_path)
            report = manager.backup(target, engine_shutdown_confirmed=True, now_ns=_NOW)
            report.destination_path.write_bytes(b"tampered")

            with self.assertRaises(ClosedBackupError) as target_failure:
                manager.backup(
                    target,
                    engine_shutdown_confirmed=True,
                    now_ns=_NOW + 1,
                )
            self.assertEqual(target_failure.exception.code, "BACKUP_DESTINATION_CHANGED")
            self.assertEqual(len(manager.store.verify_audit_chain()), 1)

    def test_audit_chain_tamper_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            target = base / "network-share"
            target.mkdir()
            workspace, catalog_path, _ = self._prepare_workspace(base)
            manager = self._manager(workspace, catalog_path)
            manager.backup(target, engine_shutdown_confirmed=True, now_ns=_NOW)
            with closing(sqlite3.connect(manager.store.path)) as connection:
                connection.execute(
                    "UPDATE closed_backup_audit SET archive_sha256 = ? WHERE sequence = 1",
                    ("f" * 64,),
                )
                connection.commit()

            with self.assertRaises(ClosedBackupError) as failure:
                manager.store.verify_audit_chain()
            self.assertEqual(failure.exception.code, "BACKUP_AUDIT_ENTRY_HASH_INVALID")


if __name__ == "__main__":
    unittest.main()
