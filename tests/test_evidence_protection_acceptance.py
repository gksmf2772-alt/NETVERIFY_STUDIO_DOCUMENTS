from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from netverify.security import (
    CurrentUserProjectDataKeyVault,
    EvidenceProtectionService,
    FilesystemEvidenceProtectionStore,
    SecretAccessGrant,
    SecretAccessPurpose,
)

_CANARY = b"dpapi-evidence-canary-password"
_NOW_NS = 1_720_600_000_000_000_000


@unittest.skipUnless(os.name == "nt", "Windows DPAPI acceptance test")
class EvidenceProtectionAcceptanceTests(unittest.TestCase):
    def test_current_user_wrapped_key_and_ciphertext_survive_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            store_root = root / "evidence"
            vault_root = root / "vault"
            store = FilesystemEvidenceProtectionStore(store_root)
            vault = CurrentUserProjectDataKeyVault(vault_root)
            service = EvidenceProtectionService(
                store,
                vault,
                store,
                clock_ns=lambda: _NOW_NS,
            )
            artifact = service.protect(
                _CANARY,
                project_id="project-dpapi-001",
                artifact_id="artifact-dpapi-001",
                schema_version="secret-evidence/v1",
                provenance_hash=hashlib.sha256(b"acceptance-provenance").hexdigest(),
            )

            reopened_store = FilesystemEvidenceProtectionStore(store_root)
            reopened_service = EvidenceProtectionService(
                reopened_store,
                CurrentUserProjectDataKeyVault(vault_root),
                reopened_store,
                clock_ns=lambda: _NOW_NS,
            )
            view_grant = SecretAccessGrant(
                grant_id="grant-view-dpapi-001",
                artifact_id=artifact.artifact_id,
                actor="local-operator",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=_NOW_NS - 1,
                expires_at_ns=_NOW_NS + 1,
            )
            export_grant = SecretAccessGrant(
                grant_id="grant-export-dpapi-001",
                artifact_id=artifact.artifact_id,
                actor="local-operator",
                purpose=SecretAccessPurpose.EXPORT,
                issued_at_ns=_NOW_NS - 1,
                expires_at_ns=_NOW_NS + 1,
            )

            self.assertEqual(
                reopened_service.decrypt_for_access(
                    artifact.artifact_id,
                    view_grant,
                    purpose=SecretAccessPurpose.VIEW,
                ),
                _CANARY,
            )
            exported = reopened_service.export_ciphertext(artifact.artifact_id, export_grant)
            self.assertNotIn(_CANARY, exported)
            self.assertEqual(len(reopened_store.list_access_audits()), 2)
            self.assertTrue(
                all(_CANARY not in path.read_bytes() for path in root.rglob("*") if path.is_file())
            )


if __name__ == "__main__":
    unittest.main()
