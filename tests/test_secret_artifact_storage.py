from __future__ import annotations

import base64
import hashlib
import itertools
import json
import tempfile
import unittest
from pathlib import Path

from netverify.evidence import (
    SecretArtifactStorageService,
    StoreSecretArtifact,
)
from netverify.security import (
    EvidenceProtectionError,
    EvidenceProtectionService,
    FilesystemEvidenceProtectionStore,
    ProjectDataKey,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
    WrappedDataKey,
)
from netverify.storage import ProjectRecord, RunRecord, SqliteRepository, new_uuid7

_CANARY = b"secret-artifact-storage-canary-password"
_NOW_NS = 1_721_000_000_000_000_000


class _UuidSequence:
    def __init__(self) -> None:
        self._counter = itertools.count(1)

    def __call__(self) -> str:
        return new_uuid7(unix_ms=1_721_000_000_000, random_bits=next(self._counter))


class _StaticVault:
    def __init__(self) -> None:
        self._key = b"k" * 32
        self._wrapped = WrappedDataKey(
            scope="CurrentUser",
            protected_key_b64=base64.b64encode(b"wrapped-test-key").decode("ascii"),
            context_sha256=hashlib.sha256(b"test-context").hexdigest(),
            description="test",
        )

    def load_or_create(self, project_id: str) -> ProjectDataKey:
        return self._project_key(project_id)

    def load(self, project_id: str, key_reference: str) -> ProjectDataKey:
        expected = f"vault://test/{project_id}/evidence/v1"
        if key_reference != expected:
            raise EvidenceProtectionError("KEY_REFERENCE_MISMATCH", "key mismatch")
        return self._project_key(project_id)

    def _project_key(self, project_id: str) -> ProjectDataKey:
        return ProjectDataKey(
            project_id=project_id,
            key_reference=f"vault://test/{project_id}/evidence/v1",
            secret=SecretValue(self._key),
            wrapped=self._wrapped,
        )


class SecretArtifactStorageTests(unittest.TestCase):
    def test_ciphertext_redacted_query_and_authorized_decrypt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            ids = _UuidSequence()
            project_id = ids()
            run_id = ids()
            repository = SqliteRepository(root / "workspace.sqlite3")
            repository.add_project(
                ProjectRecord(
                    id=project_id,
                    name="secret-artifact-test",
                    owner="operator",
                    timezone="UTC",
                )
            )
            repository.add_run(
                RunRecord(
                    id=run_id,
                    project_id=project_id,
                    scenario_version_id=ids(),
                    state="QUEUED",
                    state_version=0,
                    seed=17,
                )
            )
            protection_store = FilesystemEvidenceProtectionStore(
                root / "security",
                nonce_factory=lambda size: b"n" * size,
                id_factory=lambda: "reservation-0001",
                clock_ns=lambda: _NOW_NS,
            )
            audit_ids = itertools.count(1)
            protection_service = EvidenceProtectionService(
                protection_store,
                _StaticVault(),
                protection_store,
                id_factory=lambda: f"audit-{next(audit_ids):04d}",
                clock_ns=lambda: _NOW_NS,
            )
            service = SecretArtifactStorageService(
                repository,
                protection_store,
                protection_service,
                root / "artifacts",
                id_factory=ids,
                clock_ns=lambda: _NOW_NS,
            )
            command = StoreSecretArtifact(
                project_id=project_id,
                run_id=run_id,
                kind="netconf-transcript",
                media_type="application/xml",
                schema_version="netconf-transcript/v1",
                provenance_hash=hashlib.sha256(b"test-provenance").hexdigest(),
                secret=SecretValue(_CANARY),
            )

            registered = service.store_secret(command)
            projection = service.list_redacted(run_id)

            self.assertEqual(projection, (registered.projection,))
            self.assertEqual(projection[0].content, "<redacted>")
            self.assertEqual(registered.artifact.hash_kind, "CIPHERTEXT")
            self.assertEqual(registered.artifact.redaction_state, "ENCRYPTED")
            self.assertNotIn(
                _CANARY.decode("ascii"),
                registered.artifact.provenance_json,
            )
            self.assertEqual(
                json.loads(registered.artifact.provenance_json)["query_projection"]["content"],
                "<redacted>",
            )
            self.assertTrue(
                all(_CANARY not in path.read_bytes() for path in root.rglob("*") if path.is_file())
            )

            view_grant = SecretAccessGrant(
                grant_id="grant-view",
                artifact_id=registered.artifact.id,
                actor="operator",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=_NOW_NS - 1,
                expires_at_ns=_NOW_NS + 1,
            )
            self.assertEqual(
                service.decrypt_for_access(
                    registered.artifact.id,
                    view_grant,
                    purpose=SecretAccessPurpose.VIEW,
                ),
                _CANARY,
            )

            wrong_purpose = SecretAccessGrant(
                grant_id="grant-decrypt",
                artifact_id=registered.artifact.id,
                actor="operator",
                purpose=SecretAccessPurpose.DECRYPT,
                issued_at_ns=_NOW_NS - 1,
                expires_at_ns=_NOW_NS + 1,
            )
            with self.assertRaises(EvidenceProtectionError) as denied:
                service.decrypt_for_access(
                    registered.artifact.id,
                    wrong_purpose,
                    purpose=SecretAccessPurpose.VIEW,
                )
            self.assertEqual(denied.exception.code, "GRANT_PURPOSE_MISMATCH")
            repository.close()


if __name__ == "__main__":
    unittest.main()
