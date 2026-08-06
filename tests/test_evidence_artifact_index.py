from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.evidence import (
    ArtifactHashKind,
    ArtifactIndexError,
    ArtifactLinkageCatalog,
    ArtifactLinkTarget,
    ArtifactRedactionState,
    FilesystemArtifactContentSource,
    RegisterArtifact,
    RepositoryArtifactIndexService,
)
from netverify.security import (
    ArtifactAad,
    ArtifactClassification,
    NonceReservation,
    encrypt_secret_artifact,
)
from netverify.storage import (
    ArtifactIndexStore,
    ProjectRecord,
    RunRecord,
    SqliteRepository,
    new_uuid7,
)


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_700_000_000 + sequence,
            random_bits=sequence,
        )


class _LinkageCatalog(ArtifactLinkageCatalog):
    def __init__(self) -> None:
        self.rows: dict[str, set[str]] = {
            "segment-events-001": {"row-001", "row-002"},
            "segment-secret-001": {"row-secret-001"},
        }

    def has_segment(self, segment_id: str) -> bool:
        return segment_id in self.rows

    def has_row(self, segment_id: str, row_id: str) -> bool:
        return row_id in self.rows.get(segment_id, set())


class ArtifactIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.root = Path(self._temporary_directory.name).resolve()
        self.artifact_root = self.root / "artifacts"
        self.artifact_root.mkdir()
        self.database_path = self.root / "evidence.sqlite3"
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.run_id = self.ids()
        self.repository = SqliteRepository(self.database_path)
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="artifact-index",
                owner="operator",
                timezone="UTC",
            )
        )
        self.repository.add_run(
            RunRecord(
                id=self.run_id,
                project_id=self.project_id,
                scenario_version_id=self.ids(),
                state="QUEUED",
                state_version=0,
                seed=17,
            )
        )
        self.catalog = _LinkageCatalog()
        self.source = FilesystemArtifactContentSource(self.artifact_root)
        self.service = RepositoryArtifactIndexService(
            self.repository,
            self.source,
            self.catalog,
            id_factory=self.ids,
            clock_ns=lambda: 1_720_700_000_000_000_000,
        )
        self.assertIsInstance(self.repository, ArtifactIndexStore)

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def _write(self, relative_path: str, content: bytes) -> None:
        path = self.artifact_root.joinpath(*relative_path.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def _plaintext_command(
        self,
        *,
        path: str = "events/redacted.jsonl",
        run_id: str | None = None,
        linkage: tuple[ArtifactLinkTarget, ...] | None = None,
    ) -> RegisterArtifact:
        content = b'{"credential":{"state":"redacted"}}\n'
        if not (self.artifact_root / Path(*path.split("/"))).exists():
            self._write(path, content)
        return RegisterArtifact(
            run_id=self.run_id if run_id is None else run_id,
            kind="event",
            path=path,
            media_type="application/x-ndjson",
            schema_version="event/v1",
            expected_size_bytes=len(content),
            expected_sha256=hashlib.sha256(content).hexdigest(),
            hash_kind=ArtifactHashKind.PLAINTEXT,
            classification=ArtifactClassification.SENSITIVE,
            redaction_state=ArtifactRedactionState.REDACTED,
            provenance={"collector": "fixture", "worker_generation": 3},
            linkage=(
                (ArtifactLinkTarget("segment-events-001", "row-001"),)
                if linkage is None
                else linkage
            ),
        )

    def _ciphertext_command(self) -> RegisterArtifact:
        aad = ArtifactAad(
            project_id=self.project_id,
            artifact_id="secret-source-fixture",
            schema_version="raw/v1",
            classification=ArtifactClassification.SECRET_BEARING,
            provenance_hash=hashlib.sha256(b"secret-fixture-provenance").hexdigest(),
            key_reference="vault://fixture/project-key-001",
        )
        envelope = encrypt_secret_artifact(
            b"credential-canary",
            data_key=b"k" * 32,
            aad=aad,
            nonce_reservation=NonceReservation(
                reservation_id="nonce-reservation-001",
                nonce=b"n" * 12,
                durable=True,
            ),
        )
        ciphertext = base64.b64decode(envelope.ciphertext_b64)
        self._write("secret/source.bin", ciphertext)
        return RegisterArtifact(
            run_id=self.run_id,
            kind="raw",
            path="secret/source.bin",
            media_type="application/octet-stream",
            schema_version="raw/v1",
            expected_size_bytes=len(ciphertext),
            expected_sha256=envelope.ciphertext_sha256,
            hash_kind=ArtifactHashKind.CIPHERTEXT,
            classification=ArtifactClassification.SECRET_BEARING,
            redaction_state=ArtifactRedactionState.ENCRYPTED,
            provenance={"source": "fixture-vault", "wire_kind": "raw"},
            linkage=(ArtifactLinkTarget("segment-secret-001", "row-secret-001"),),
            encryption={
                "aad_sha256": envelope.aad_sha256,
                "algorithm": envelope.algorithm,
                "key_reference": envelope.key_reference,
                "nonce_reservation_id": envelope.nonce_reservation_id,
            },
        )

    def test_plaintext_and_ciphertext_index_round_trip_and_reopen(self) -> None:
        plaintext = self.service.register_artifact(self._plaintext_command())
        ciphertext = self.service.register_artifact(self._ciphertext_command())

        self.assertTrue(self.service.verify_artifact(plaintext.artifact.id).valid)
        self.assertTrue(self.service.verify_artifact(ciphertext.artifact.id).valid)
        self.assertEqual(plaintext.artifact.media_type, "application/x-ndjson")
        self.assertEqual(plaintext.artifact.schema_version, "event/v1")
        self.assertEqual(plaintext.artifact.hash_kind, "PLAINTEXT")
        self.assertEqual(plaintext.artifact.redaction_state, "REDACTED")
        self.assertEqual(ciphertext.artifact.hash_kind, "CIPHERTEXT")
        self.assertEqual(ciphertext.artifact.classification, "SECRET_BEARING")
        self.assertEqual(ciphertext.artifact.redaction_state, "ENCRYPTED")
        self.assertNotIn("credential-canary", ciphertext.artifact.encryption_json or "")
        self.assertEqual(
            json.loads(plaintext.artifact.provenance_json),
            {"collector": "fixture", "worker_generation": 3},
        )
        self.assertEqual(
            self.service.list_artifacts(self.run_id),
            (plaintext.artifact, ciphertext.artifact),
        )

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        reopened_service = RepositoryArtifactIndexService(reopened, self.source, self.catalog)
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertEqual(reopened_service.get_artifact(plaintext.artifact.id), plaintext.artifact)
        self.assertTrue(reopened_service.verify_artifact(plaintext.artifact.id).valid)
        self.assertEqual(
            reopened.list_artifact_links(plaintext.artifact.id),
            tuple(
                sorted(
                    plaintext.links,
                    key=lambda link: (
                        link.owner_kind,
                        link.owner_id,
                        link.relation,
                        link.segment_id or "",
                        link.row_id or "",
                    ),
                )
            ),
        )
        reopened.close()

    def test_exact_size_and_hash_are_checked_before_and_after_commit(self) -> None:
        command = self._plaintext_command()
        with self.assertRaises(ArtifactIndexError) as wrong_size:
            self.service.register_artifact(
                replace(command, expected_size_bytes=command.expected_size_bytes + 1)
            )
        self.assertEqual(wrong_size.exception.code, "ARTIFACT_SIZE_MISMATCH")
        self.assertEqual(self.service.list_artifacts(self.run_id), ())

        with self.assertRaises(ArtifactIndexError) as wrong_hash:
            self.service.register_artifact(replace(command, expected_sha256="0" * 64))
        self.assertEqual(wrong_hash.exception.code, "ARTIFACT_HASH_MISMATCH")
        self.assertEqual(self.service.list_artifacts(self.run_id), ())

        registered = self.service.register_artifact(command)
        self._write(command.path, b"tampered-artifact-content")
        verification = self.service.verify_artifact(registered.artifact.id)
        self.assertFalse(verification.valid)
        self.assertEqual(
            set(verification.issues),
            {"ARTIFACT_HASH_MISMATCH", "ARTIFACT_SIZE_MISMATCH"},
        )

        (self.artifact_root / Path(*command.path.split("/"))).unlink()
        missing = self.service.verify_artifact(registered.artifact.id)
        self.assertFalse(missing.valid)
        self.assertEqual(missing.issues, ("ARTIFACT_CONTENT_UNAVAILABLE",))

    def test_orphan_and_dangling_linkage_are_rejected_without_persistence(self) -> None:
        with self.assertRaises(ArtifactIndexError) as orphan:
            self.service.register_artifact(
                self._plaintext_command(linkage=(ArtifactLinkTarget("missing-segment", "row-001"),))
            )
        self.assertEqual(orphan.exception.code, "ARTIFACT_SEGMENT_ORPHAN")

        with self.assertRaises(ArtifactIndexError) as dangling:
            self.service.register_artifact(
                self._plaintext_command(
                    linkage=(ArtifactLinkTarget("segment-events-001", "missing-row"),)
                )
            )
        self.assertEqual(dangling.exception.code, "ARTIFACT_ROW_DANGLING")
        self.assertEqual(self.service.list_artifacts(self.run_id), ())

    def test_linkage_is_reverified_against_current_catalog(self) -> None:
        registered = self.service.register_artifact(self._plaintext_command())
        self.catalog.rows["segment-events-001"].remove("row-001")

        dangling = self.service.verify_artifact(registered.artifact.id)
        self.assertFalse(dangling.valid)
        self.assertEqual(dangling.issues, ("ARTIFACT_ROW_DANGLING",))

        del self.catalog.rows["segment-events-001"]
        orphan = self.service.verify_artifact(registered.artifact.id)
        self.assertFalse(orphan.valid)
        self.assertEqual(orphan.issues, ("ARTIFACT_SEGMENT_ORPHAN",))

    def test_owner_path_and_classification_fail_closed(self) -> None:
        with self.assertRaises(ArtifactIndexError) as owner:
            self.service.register_artifact(
                self._plaintext_command(run_id=self.ids(), path="events/orphan.jsonl")
            )
        self.assertEqual(owner.exception.code, "ARTIFACT_OWNER_ORPHAN")
        self.assertEqual(self.service.list_artifacts(self.run_id), ())

        with self.assertRaises(ValueError):
            self._plaintext_command(path="../outside.bin")

        plaintext = self._plaintext_command(path="events/classification.jsonl")
        with self.assertRaises(ValueError):
            replace(plaintext, classification=ArtifactClassification.SECRET_BEARING)

    def test_schema_v7_workspace_migrates_through_artifact_index_to_current(self) -> None:
        self.repository.close()
        connection = sqlite3.connect(self.database_path)
        connection.executescript(
            """
            DROP TABLE artifact_link;
            DROP TABLE artifact;
            UPDATE repository_schema SET version = 7 WHERE singleton = 1;
            """
        )
        connection.close()

        reopened = SqliteRepository(self.database_path)
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertEqual(reopened.list_artifacts(self.run_id), ())
        reopened.close()


if __name__ == "__main__":
    unittest.main()
