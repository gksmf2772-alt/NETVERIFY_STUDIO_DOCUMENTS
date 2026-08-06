from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from netverify.storage import (
    ArtifactLinkRecord,
    ArtifactRecord,
    ProjectRecord,
    RunRecord,
    SqliteRepository,
    WorkspacePortabilityError,
    WorkspacePortabilityService,
    canonical_json,
    new_uuid7,
)


def _id(sequence: int) -> str:
    return new_uuid7(unix_ms=1_721_100_000_000, random_bits=sequence)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class WorkspacePortabilityTests(unittest.TestCase):
    def test_export_dry_run_import_and_preflight_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / "source"
            source.mkdir()
            database = source / "workspace.sqlite3"
            project_id = _id(1)
            run_id = _id(2)
            artifact_id = _id(3)
            artifact_content = b"portable-artifact-content"
            artifact_path = source / "artifacts" / "evidence.bin"
            artifact_path.parent.mkdir()
            artifact_path.write_bytes(artifact_content)
            with SqliteRepository(database) as repository:
                repository.add_project(
                    ProjectRecord(
                        id=project_id,
                        name="portable-project",
                        owner="operator",
                        timezone="UTC",
                    )
                )
                repository.add_run(
                    RunRecord(
                        id=run_id,
                        project_id=project_id,
                        scenario_version_id=_id(4),
                        state="QUEUED",
                        state_version=0,
                        seed=17,
                    )
                )
                artifact = ArtifactRecord(
                    id=artifact_id,
                    kind="evidence",
                    path="artifacts/evidence.bin",
                    media_type="application/octet-stream",
                    schema_version="evidence/v1",
                    size_bytes=len(artifact_content),
                    hash_kind="PLAINTEXT",
                    content_sha256=hashlib.sha256(artifact_content).hexdigest(),
                    classification="INTERNAL",
                    encryption_json=None,
                    redaction_state="NONE",
                    provenance_json=canonical_json({"source": "portability-test"}),
                    state="COMMITTED",
                    created_at_ns=1_721_100_000_000_000_000,
                )
                repository.add_artifact_index(
                    artifact,
                    (ArtifactLinkRecord(artifact_id, "RUN", run_id, "OWNER"),),
                )
            (source / "notes.txt").write_text("portable workspace", encoding="utf-8")

            service = WorkspacePortabilityService()
            package = root / "workspace.nvspkg"
            exported = service.export_workspace(source, package)
            destination = root / "imported"

            dry_run = service.dry_run_import(package, destination)

            self.assertFalse(destination.exists())
            self.assertEqual(dry_run.package_sha256, exported.package_sha256)
            self.assertGreaterEqual(dry_run.identity_count, 3)
            imported = service.import_workspace(package, destination)
            self.assertEqual(imported.package_sha256, exported.package_sha256)
            self.assertEqual(
                (destination / "artifacts" / "evidence.bin").read_bytes(),
                artifact_content,
            )
            with SqliteRepository(destination / "workspace.sqlite3") as reopened:
                self.assertEqual(reopened.get_project(project_id).name, "portable-project")
                self.assertEqual(reopened.get_run(run_id).id, run_id)
                self.assertEqual(reopened.get_artifact(artifact_id), artifact)

            incompatible_package = root / "incompatible.nvspkg"
            with zipfile.ZipFile(package, "r") as source_archive:
                package_content = {
                    name: source_archive.read(name) for name in source_archive.namelist()
                }
            manifest = json.loads(package_content["workspace-package-manifest.json"])
            manifest["repository_schema_version"] = 8
            for entry in manifest["entries"]:
                if entry["path"] == "workspace.sqlite3":
                    entry["sqlite_schema_version"] = 8
            manifest_body = {
                key: value for key, value in manifest.items() if key != "manifest_sha256"
            }
            manifest["manifest_sha256"] = hashlib.sha256(
                json.dumps(
                    manifest_body,
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            package_content["workspace-package-manifest.json"] = json.dumps(
                manifest,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            with zipfile.ZipFile(
                incompatible_package,
                "w",
                compression=zipfile.ZIP_DEFLATED,
            ) as archive:
                for name, content in package_content.items():
                    archive.writestr(name, content)
            incompatible = root / "incompatible"
            with self.assertRaises(WorkspacePortabilityError) as schema_error:
                service.dry_run_import(incompatible_package, incompatible)
            self.assertEqual(schema_error.exception.code, "PORTABILITY_SCHEMA_INCOMPATIBLE")
            self.assertFalse(incompatible.exists())

            tampered = root / "tampered.nvspkg"
            with (
                zipfile.ZipFile(package, "r") as source_archive,
                zipfile.ZipFile(
                    tampered,
                    "w",
                    compression=zipfile.ZIP_DEFLATED,
                ) as target_archive,
            ):
                for name in source_archive.namelist():
                    content = source_archive.read(name)
                    if name == "artifacts/evidence.bin":
                        content += b"tampered"
                    target_archive.writestr(name, content)
            untouched = root / "untouched"
            with self.assertRaises(WorkspacePortabilityError) as hash_error:
                service.dry_run_import(tampered, untouched)
            self.assertEqual(hash_error.exception.code, "PORTABILITY_ARTIFACT_HASH_MISMATCH")
            self.assertFalse(untouched.exists())

            duplicate = root / "duplicate"
            duplicate.mkdir()
            duplicate_db = duplicate / "workspace.sqlite3"
            with SqliteRepository(duplicate_db) as repository:
                repository.add_project(
                    ProjectRecord(
                        id=project_id,
                        name="existing-project",
                        owner="operator",
                        timezone="UTC",
                    )
                )
            duplicate_before = _sha256(duplicate_db)
            with self.assertRaises(WorkspacePortabilityError) as duplicate_error:
                service.dry_run_import(package, duplicate)
            self.assertEqual(duplicate_error.exception.code, "PORTABILITY_DUPLICATE_ID")
            self.assertEqual(_sha256(duplicate_db), duplicate_before)


if __name__ == "__main__":
    unittest.main()
