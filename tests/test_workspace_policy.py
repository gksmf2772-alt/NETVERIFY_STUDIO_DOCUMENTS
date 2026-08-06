from __future__ import annotations

import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.workspace_policy import (
    DRIVE_FIXED,
    DRIVE_REMOTE,
    FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_PINNED,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_UNPINNED,
    FILE_READ_ONLY_VOLUME,
    WorkspaceInspection,
    WorkspaceLocalityError,
    WorkspacePathAttributes,
    default_workspace_root,
    ensure_local_workspace,
    validate_local_workspace,
)
from tests.fixtures.segment_codec_fixture import FixtureSegmentCodec


class _StaticProbe:
    def __init__(self, inspection: WorkspaceInspection) -> None:
        self.inspection = inspection
        self.paths: list[Path] = []

    def inspect(self, path: Path) -> WorkspaceInspection:
        self.paths.append(path)
        return replace(self.inspection, path=path)


class _CreatingProbe(_StaticProbe):
    def inspect(self, path: Path) -> WorkspaceInspection:
        current = super().inspect(path)
        if len(self.paths) == 1:
            return replace(current, exists=False, is_directory=False)
        return replace(
            current,
            exists=True,
            is_directory=True,
            path_attributes=(WorkspacePathAttributes(path, FILE_ATTRIBUTE_DIRECTORY),),
        )


def _inspection(**changes: object) -> WorkspaceInspection:
    path = Path(r"C:\NetVerify\workspace")
    baseline = WorkspaceInspection(
        path=path,
        exists=True,
        is_directory=True,
        volume_root="C:\\",
        drive_type=DRIVE_FIXED,
        filesystem_name="NTFS",
        filesystem_flags=0,
        volume_serial=1234,
        path_attributes=(WorkspacePathAttributes(path, FILE_ATTRIBUTE_DIRECTORY),),
        documents_path=Path(r"C:\Users\operator\Documents"),
        documents_redirected=False,
        sync_roots=(),
    )
    return replace(baseline, **changes)


class WorkspacePolicyTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows policy integration")
    def test_actual_temporary_directory_is_supported_local_fixed_storage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = validate_local_workspace(Path(temporary))
            created = ensure_local_workspace(Path(temporary) / "created", create=True)

        self.assertEqual(result.drive_type, DRIVE_FIXED)
        self.assertIn(result.filesystem_name, {"NTFS", "REFS"})
        self.assertTrue(result.exists)
        self.assertTrue(result.is_directory)
        self.assertTrue(created.exists)
        self.assertTrue(created.is_directory)

    def test_fixed_ntfs_and_refs_are_allowed(self) -> None:
        for filesystem in ("NTFS", "ReFS"):
            with self.subTest(filesystem=filesystem):
                result = validate_local_workspace(
                    r"C:\NetVerify\workspace",
                    probe=_StaticProbe(_inspection(filesystem_name=filesystem)),
                )
                self.assertEqual(result.filesystem_name, filesystem)

    def test_unc_and_device_namespaces_fail_before_probe(self) -> None:
        probe = _StaticProbe(_inspection())
        for path in (
            r"\\server\share\workspace",
            r"\\?\UNC\server\share\workspace",
            r"\\?\C:\NetVerify\workspace",
            r"\\.\C:\NetVerify\workspace",
        ):
            with self.subTest(path=path):
                with self.assertRaises(WorkspaceLocalityError) as failure:
                    validate_local_workspace(path, probe=probe)
                self.assertEqual(failure.exception.code, "WORKSPACE_UNC_OR_DEVICE_PATH_FORBIDDEN")
        self.assertEqual(probe.paths, [])

    def test_mapped_remote_nonfixed_unsupported_and_readonly_volumes_fail_closed(self) -> None:
        mutations = (
            ("mapped", {"drive_type": DRIVE_REMOTE}, "WORKSPACE_REMOTE_DRIVE_FORBIDDEN"),
            ("removable", {"drive_type": 2}, "WORKSPACE_DRIVE_NOT_FIXED"),
            ("fat32", {"filesystem_name": "FAT32"}, "WORKSPACE_FILESYSTEM_UNSUPPORTED"),
            (
                "readonly",
                {"filesystem_flags": FILE_READ_ONLY_VOLUME},
                "WORKSPACE_VOLUME_READ_ONLY",
            ),
        )
        for label, changes, expected in mutations:
            with self.subTest(label=label):
                with self.assertRaises(WorkspaceLocalityError) as failure:
                    validate_local_workspace(
                        r"C:\NetVerify\workspace",
                        probe=_StaticProbe(_inspection(**changes)),
                    )
                self.assertEqual(failure.exception.code, expected)

    def test_every_reparse_or_sync_attribute_mutation_fails_closed(self) -> None:
        for attribute in (
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_PINNED,
            FILE_ATTRIBUTE_UNPINNED,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        ):
            with self.subTest(attribute=hex(attribute)):
                path = Path(r"C:\NetVerify\workspace")
                inspection = _inspection(
                    path_attributes=(
                        WorkspacePathAttributes(path.parent, FILE_ATTRIBUTE_DIRECTORY),
                        WorkspacePathAttributes(path, FILE_ATTRIBUTE_DIRECTORY | attribute),
                    )
                )
                with self.assertRaises(WorkspaceLocalityError) as failure:
                    validate_local_workspace(path, probe=_StaticProbe(inspection))
                self.assertEqual(
                    failure.exception.code,
                    "WORKSPACE_REPARSE_OR_SYNC_FORBIDDEN",
                )

    def test_registered_sync_root_and_redirected_documents_are_rejected(self) -> None:
        sync_path = Path(r"C:\Users\operator\OneDrive\NetVerify")
        with self.assertRaises(WorkspaceLocalityError) as sync_failure:
            validate_local_workspace(
                sync_path,
                probe=_StaticProbe(
                    _inspection(
                        sync_roots=(Path(r"C:\Users\operator\OneDrive"),),
                    )
                ),
            )
        self.assertEqual(sync_failure.exception.code, "WORKSPACE_SYNC_ROOT_FORBIDDEN")

        documents_path = Path(r"D:\Redirected\Documents")
        with self.assertRaises(WorkspaceLocalityError) as documents_failure:
            validate_local_workspace(
                documents_path / "NetVerify",
                probe=_StaticProbe(
                    _inspection(
                        documents_path=documents_path,
                        documents_redirected=True,
                    )
                ),
            )
        self.assertEqual(
            documents_failure.exception.code,
            "WORKSPACE_REDIRECTED_DOCUMENTS_FORBIDDEN",
        )

    def test_unknown_documents_status_is_rejected_only_inside_documents(self) -> None:
        documents = Path(r"C:\Users\operator\Documents")
        with self.assertRaises(WorkspaceLocalityError) as failure:
            validate_local_workspace(
                documents / "NetVerify",
                probe=_StaticProbe(
                    _inspection(documents_path=documents, documents_redirected=None)
                ),
            )
        self.assertEqual(failure.exception.code, "WORKSPACE_DOCUMENTS_STATUS_UNKNOWN")

        validate_local_workspace(
            r"C:\NetVerify\workspace",
            probe=_StaticProbe(_inspection(documents_path=documents, documents_redirected=None)),
        )

    def test_missing_workspace_creation_is_prechecked_and_revalidated(self) -> None:
        probe = _CreatingProbe(_inspection())
        created: list[Path] = []

        result = ensure_local_workspace(
            r"C:\NetVerify\new-workspace",
            create=True,
            probe=probe,
            directory_creator=created.append,
        )

        self.assertEqual(created, [Path(r"C:\NetVerify\new-workspace")])
        self.assertEqual(len(probe.paths), 2)
        self.assertTrue(result.exists)

    def test_rejected_creation_and_catalog_open_have_zero_file_mutation(self) -> None:
        created: list[Path] = []
        with self.assertRaises(WorkspaceLocalityError):
            ensure_local_workspace(
                r"Z:\mapped\new-workspace",
                create=True,
                probe=_StaticProbe(_inspection(drive_type=DRIVE_REMOTE, exists=False)),
                directory_creator=created.append,
            )
        self.assertEqual(created, [])

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "segments.sqlite3"
            blocked = WorkspaceLocalityError(
                "WORKSPACE_REMOTE_DRIVE_FORBIDDEN",
                "blocked",
            )
            with patch(
                "netverify.storage.segment_writer.validate_local_workspace",
                side_effect=blocked,
            ):
                with self.assertRaises(WorkspaceLocalityError):
                    SegmentCatalog(database)
            self.assertFalse(database.exists())

            with SegmentCatalog(database) as catalog:
                requested = root / "unresolved-reparse-alias"
                with patch(
                    "netverify.storage.segment_writer.validate_local_workspace",
                    side_effect=blocked,
                ) as validator:
                    with self.assertRaises(WorkspaceLocalityError):
                        SegmentedIngestWriter(
                            requested,
                            catalog=catalog,
                            codec=FixtureSegmentCodec(),
                        )
                validator.assert_called_once_with(requested)
            self.assertFalse((root / ".storage-writer.lock").exists())

    def test_default_root_uses_local_app_data_without_creating(self) -> None:
        with patch.dict("os.environ", {"LOCALAPPDATA": r"C:\Users\operator\AppData\Local"}):
            root = default_workspace_root(company="ExampleCo")
        self.assertEqual(
            root,
            Path(r"C:\Users\operator\AppData\Local\ExampleCo\NetVerifyStudio\Workspaces"),
        )


if __name__ == "__main__":
    unittest.main()
