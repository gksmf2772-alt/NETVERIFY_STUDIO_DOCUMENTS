from __future__ import annotations

import base64
import hashlib
import itertools
import json
import tempfile
import unittest
from pathlib import Path

from netverify.security import (
    AccessAuditRecord,
    EvidenceProtectionError,
    EvidenceProtectionService,
    FilesystemEvidenceProtectionStore,
    ProjectDataKey,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
    WrappedDataKey,
)

_CANARY = b"evidence-protection-canary-credential"
_NOW_NS = 1_720_600_000_000_000_000
_PROJECT_ID = "project-security-001"
_ARTIFACT_ID = "artifact-secret-001"
_PROVENANCE_HASH = hashlib.sha256(b"fixture-provenance").hexdigest()
_KEY_REFERENCE = "vault://fixture/project-security-001/evidence-key/v1"


def _ids(prefix: str):
    counter = itertools.count(1)
    return lambda: f"{prefix}-{next(counter):04d}"


class _StaticVault:
    def __init__(self, key: bytes = b"k" * 32) -> None:
        self._key = key
        self._wrapped = WrappedDataKey(
            scope="CurrentUser",
            protected_key_b64=base64.b64encode(b"wrapped-fixture-key").decode("ascii"),
            context_sha256=hashlib.sha256(b"fixture-context").hexdigest(),
            description="fixture",
        )

    def load_or_create(self, project_id: str) -> ProjectDataKey:
        return self._key_for(project_id, _KEY_REFERENCE)

    def load(self, project_id: str, key_reference: str) -> ProjectDataKey:
        if key_reference != _KEY_REFERENCE:
            raise EvidenceProtectionError("KEY_REFERENCE_MISMATCH", "key mismatch")
        return self._key_for(project_id, key_reference)

    def _key_for(self, project_id: str, key_reference: str) -> ProjectDataKey:
        return ProjectDataKey(
            project_id=project_id,
            key_reference=key_reference,
            secret=SecretValue(self._key),
            wrapped=self._wrapped,
        )


class _FailingAuditSink:
    def append_access_audit(self, record: AccessAuditRecord) -> None:
        raise OSError("fixture audit sink unavailable")


def _grant(
    purpose: SecretAccessPurpose,
    *,
    artifact_id: str = _ARTIFACT_ID,
    issued_at_ns: int = _NOW_NS - 1,
    expires_at_ns: int = _NOW_NS + 1,
) -> SecretAccessGrant:
    return SecretAccessGrant(
        grant_id=f"grant-{purpose.value.lower()}",
        artifact_id=artifact_id,
        actor="security-operator",
        purpose=purpose,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
    )


class EvidenceProtectionTests(unittest.TestCase):
    def _service(
        self,
        root: Path,
        *,
        nonce: bytes = b"n" * 12,
    ) -> tuple[FilesystemEvidenceProtectionStore, EvidenceProtectionService]:
        store = FilesystemEvidenceProtectionStore(
            root,
            nonce_factory=lambda size: nonce,
            id_factory=_ids("reservation"),
            clock_ns=lambda: _NOW_NS,
        )
        service = EvidenceProtectionService(
            store,
            _StaticVault(),
            store,
            id_factory=_ids("audit"),
            clock_ns=lambda: _NOW_NS,
        )
        return store, service

    def test_committed_ciphertext_survives_restart_and_access_is_audited(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            _, service = self._service(root)
            protected = service.protect(
                _CANARY,
                project_id=_PROJECT_ID,
                artifact_id=_ARTIFACT_ID,
                schema_version="secret-evidence/v1",
                provenance_hash=_PROVENANCE_HASH,
            )

            reopened_store = FilesystemEvidenceProtectionStore(
                root,
                id_factory=_ids("reopened-reservation"),
                clock_ns=lambda: _NOW_NS,
            )
            reopened_service = EvidenceProtectionService(
                reopened_store,
                _StaticVault(),
                reopened_store,
                id_factory=_ids("reopened-audit"),
                clock_ns=lambda: _NOW_NS,
            )

            self.assertEqual(
                reopened_service.decrypt_for_access(
                    _ARTIFACT_ID,
                    _grant(SecretAccessPurpose.VIEW),
                    purpose=SecretAccessPurpose.VIEW,
                ),
                _CANARY,
            )
            exported = reopened_service.export_ciphertext(
                _ARTIFACT_ID,
                _grant(SecretAccessPurpose.EXPORT),
            )
            self.assertEqual(exported, protected.envelope.to_json_bytes())
            self.assertNotIn(_CANARY, exported)
            self.assertEqual(
                [record.outcome for record in reopened_store.list_access_audits()],
                ["ALLOWED", "ALLOWED"],
            )
            self.assertTrue(
                all(_CANARY not in path.read_bytes() for path in root.rglob("*") if path.is_file())
            )

    def test_reserved_nonce_remains_consumed_after_restart_without_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            first = FilesystemEvidenceProtectionStore(
                root,
                nonce_factory=lambda size: b"r" * size,
                id_factory=_ids("first"),
                clock_ns=lambda: _NOW_NS,
            )
            first.reserve_nonce(_KEY_REFERENCE)

            reopened = FilesystemEvidenceProtectionStore(
                root,
                nonce_factory=lambda size: b"r" * size,
                id_factory=_ids("retry"),
                clock_ns=lambda: _NOW_NS,
            )
            with self.assertRaisesRegex(
                EvidenceProtectionError,
                "unique durable nonce",
            ) as captured:
                reopened.reserve_nonce(_KEY_REFERENCE)
            self.assertEqual(captured.exception.code, "NONCE_RESERVATION_EXHAUSTED")
            self.assertEqual(len(tuple((root / "nonces").glob("*.json"))), 1)
            self.assertFalse(any((root / "commits").iterdir()))

    def test_scope_purpose_and_time_fail_closed_with_denied_audits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store, service = self._service(Path(temporary).resolve())
            service.protect(
                _CANARY,
                project_id=_PROJECT_ID,
                artifact_id=_ARTIFACT_ID,
                schema_version="secret-evidence/v1",
                provenance_hash=_PROVENANCE_HASH,
            )
            invalid_grants = (
                _grant(SecretAccessPurpose.VIEW, artifact_id="another-artifact"),
                _grant(SecretAccessPurpose.DECRYPT),
                _grant(
                    SecretAccessPurpose.VIEW,
                    issued_at_ns=_NOW_NS - 2,
                    expires_at_ns=_NOW_NS,
                ),
                _grant(
                    SecretAccessPurpose.VIEW,
                    issued_at_ns=_NOW_NS + 1,
                    expires_at_ns=_NOW_NS + 2,
                ),
            )

            for grant in invalid_grants:
                with self.subTest(grant=grant):
                    with self.assertRaises(EvidenceProtectionError):
                        service.decrypt_for_access(
                            _ARTIFACT_ID,
                            grant,
                            purpose=SecretAccessPurpose.VIEW,
                        )

            audits = store.list_access_audits()
            self.assertEqual(len(audits), 4)
            self.assertTrue(all(record.outcome == "DENIED" for record in audits))
            self.assertEqual(
                {record.reason_code for record in audits},
                {"GRANT_SCOPE_MISMATCH", "GRANT_PURPOSE_MISMATCH", "GRANT_EXPIRED"},
            )

    def test_tampered_committed_ciphertext_is_rejected_for_export(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            store, service = self._service(root)
            service.protect(
                _CANARY,
                project_id=_PROJECT_ID,
                artifact_id=_ARTIFACT_ID,
                schema_version="secret-evidence/v1",
                provenance_hash=_PROVENANCE_HASH,
            )
            artifact_path = next((root / "artifacts").glob("*.json"))
            artifact_record = json.loads(artifact_path.read_bytes())
            ciphertext = bytearray(base64.b64decode(artifact_record["envelope"]["ciphertext_b64"]))
            ciphertext[0] ^= 1
            artifact_record["envelope"]["ciphertext_b64"] = base64.b64encode(ciphertext).decode(
                "ascii"
            )
            tampered = json.dumps(
                artifact_record,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            artifact_path.write_bytes(tampered)
            receipt_path = next((root / "commits").glob("*.json"))
            receipt = json.loads(receipt_path.read_bytes())
            receipt["artifact_sha256"] = hashlib.sha256(tampered).hexdigest()
            receipt_path.write_bytes(
                json.dumps(
                    receipt,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            )

            with self.assertRaises(EvidenceProtectionError) as captured:
                service.export_ciphertext(
                    _ARTIFACT_ID,
                    _grant(SecretAccessPurpose.EXPORT),
                )
            self.assertEqual(captured.exception.code, "SECRET_EXPORT_DENIED")
            self.assertNotIn(_CANARY.decode(), str(captured.exception))
            self.assertEqual(store.list_access_audits()[-1].outcome, "DENIED")

    def test_audit_commit_failure_prevents_plaintext_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            store, service = self._service(root)
            service.protect(
                _CANARY,
                project_id=_PROJECT_ID,
                artifact_id=_ARTIFACT_ID,
                schema_version="secret-evidence/v1",
                provenance_hash=_PROVENANCE_HASH,
            )
            failing_service = EvidenceProtectionService(
                store,
                _StaticVault(),
                _FailingAuditSink(),
                clock_ns=lambda: _NOW_NS,
            )

            with self.assertRaises(EvidenceProtectionError) as captured:
                failing_service.decrypt_for_access(
                    _ARTIFACT_ID,
                    _grant(SecretAccessPurpose.VIEW),
                    purpose=SecretAccessPurpose.VIEW,
                )
            self.assertEqual(captured.exception.code, "AUDIT_COMMIT_FAILED")
            self.assertNotIn(_CANARY.decode(), str(captured.exception))


if __name__ == "__main__":
    unittest.main()
