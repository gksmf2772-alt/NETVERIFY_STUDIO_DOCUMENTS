from __future__ import annotations

import hashlib
import json
import unittest
import zipfile
from dataclasses import replace
from io import BytesIO

from netverify.evidence import (
    ArtifactKind,
    ArtifactLinkage,
    EvidenceArtifact,
    EvidenceBundleError,
    SecretExportAuthorization,
    create_evidence_bundle,
    verify_evidence_bundle,
)
from netverify.security import (
    ArtifactAad,
    ArtifactClassification,
    NonceReservation,
    encrypt_secret_artifact,
)
from netverify.storage import EvidenceManifestRecord

_RUN_ID = "0190a72a-5c00-7001-8000-000000000001"
_CANARY = b"credential-canary-do-not-export"
_NOW_NS = 1_720_600_000_000_000_000


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _manifest() -> EvidenceManifestRecord:
    payload = {
        "run": {"id": _RUN_ID, "state": "PASSED"},
        "schema_version": "evidence-manifest/v1",
        "steps": [],
    }
    content = _canonical(payload).decode("utf-8")
    return EvidenceManifestRecord(
        id="0190a72a-5c00-7001-8000-000000000002",
        run_id=_RUN_ID,
        schema_version=1,
        generation=1,
        manifest_json=content,
        manifest_sha256=hashlib.sha256(content.encode()).hexdigest(),
        committed_at_ns=1_720_600_000_000_000_000,
    )


def _secret_envelope():
    aad = ArtifactAad(
        project_id="0190a72a-5c00-7001-8000-000000000003",
        artifact_id="artifact-secret-raw",
        schema_version="1.0",
        classification=ArtifactClassification.SECRET_BEARING,
        provenance_hash=hashlib.sha256(b"fixture-provenance").hexdigest(),
        key_reference="vault://fixture/evidence-key-001",
    )
    return encrypt_secret_artifact(
        _CANARY,
        data_key=b"k" * 32,
        aad=aad,
        nonce_reservation=NonceReservation(
            reservation_id="nonce-reservation-001",
            nonce=b"n" * 12,
            durable=True,
        ),
    )


def _artifacts() -> tuple[EvidenceArtifact, ...]:
    return (
        EvidenceArtifact(
            artifact_id="artifact-event",
            run_id=_RUN_ID,
            relative_path="events/events.jsonl",
            kind=ArtifactKind.EVENT,
            media_type="application/x-ndjson",
            schema_version="event/v1",
            classification=ArtifactClassification.SENSITIVE,
            provenance={"collector": "fixture", "sequence": 1},
            content=b'{"credential":"credential-canary-do-not-export"}\n',
            redacted_content=b'{"credential":{"state":"redacted"}}\n',
            linkage=ArtifactLinkage("segment-events-001", ("row-001",)),
        ),
        EvidenceArtifact(
            artifact_id="artifact-transcript",
            run_id=_RUN_ID,
            relative_path="transcripts/session.jsonl",
            kind=ArtifactKind.TRANSCRIPT,
            media_type="application/x-ndjson",
            schema_version="transcript/v1",
            classification=ArtifactClassification.SENSITIVE,
            provenance={"protocol": "NETCONF", "session": "fixture"},
            content=b'{"password":"credential-canary-do-not-export"}\n',
            redacted_content=b'{"password":{"state":"redacted"}}\n',
        ),
        EvidenceArtifact(
            artifact_id="artifact-raw",
            run_id=_RUN_ID,
            relative_path="raw/non-secret.bin",
            kind=ArtifactKind.RAW,
            media_type="application/octet-stream",
            schema_version="raw/v1",
            classification=ArtifactClassification.INTERNAL,
            provenance={"source": "fixture-generator"},
            content=b"non-secret-raw-payload",
        ),
        EvidenceArtifact(
            artifact_id="artifact-secret-raw",
            run_id=_RUN_ID,
            relative_path="secret/raw.encrypted.json",
            kind=ArtifactKind.RAW,
            media_type="application/vnd.netverify.encrypted-artifact+json",
            schema_version="encrypted-artifact/v1",
            classification=ArtifactClassification.SECRET_BEARING,
            provenance={"source": "fixture-vault"},
            encrypted=_secret_envelope(),
        ),
    )


def _authorization(*, run_id: str = _RUN_ID) -> SecretExportAuthorization:
    return SecretExportAuthorization(
        grant_id="secret-export-grant-001",
        run_id=run_id,
        actor="operator",
        purpose="EVIDENCE_ENCRYPTED_EXPORT",
        issued_at_ns=_NOW_NS - 1,
        expires_at_ns=_NOW_NS + 1,
    )


def _rewrite_zip(content: bytes, transform) -> bytes:
    with zipfile.ZipFile(BytesIO(content), "r") as source:
        files = {name: source.read(name) for name in source.namelist()}
    transform(files)
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
        for name, payload in sorted(files.items()):
            target.writestr(name, payload)
    return output.getvalue()


class EvidenceBundleTests(unittest.TestCase):
    def test_default_bundle_redacts_text_and_excludes_secret_original(self) -> None:
        bundle = create_evidence_bundle(
            manifest=_manifest(),
            verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
            artifacts=_artifacts(),
        )

        verification = verify_evidence_bundle(bundle.content, expected_run_id=_RUN_ID)
        self.assertTrue(verification.valid, verification.issues)
        self.assertEqual(bundle.sha256, hashlib.sha256(bundle.content).hexdigest())
        self.assertNotIn(_CANARY, bundle.content)
        self.assertEqual(
            create_evidence_bundle(
                manifest=_manifest(),
                verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
                artifacts=_artifacts(),
            ).content,
            bundle.content,
        )

        with zipfile.ZipFile(BytesIO(bundle.content), "r") as archive:
            self.assertEqual(
                set(archive.namelist()),
                {
                    "bundle-index.json",
                    "events/events.jsonl",
                    "manifest.json",
                    "raw/non-secret.bin",
                    "transcripts/session.jsonl",
                    "verdict.json",
                },
            )
            index = json.loads(archive.read("bundle-index.json"))
            by_id = {entry["artifact_id"]: entry for entry in index["artifacts"]}
            self.assertEqual(by_id["artifact-event"]["disposition"], "redacted")
            self.assertEqual(by_id["artifact-transcript"]["disposition"], "redacted")
            self.assertEqual(by_id["artifact-raw"]["disposition"], "included")
            secret = by_id["artifact-secret-raw"]
            self.assertEqual(secret["disposition"], "excluded")
            self.assertEqual(secret["content_hash_kind"], "ciphertext")
            self.assertEqual(secret["reason"], "SECRET_BEARING_DEFAULT_EXCLUSION")
            self.assertNotIn(secret["path"], archive.namelist())

    def test_authorized_export_links_encrypted_blob_and_key_reference_only(self) -> None:
        bundle = create_evidence_bundle(
            manifest=_manifest(),
            verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
            artifacts=_artifacts(),
            secret_export_authorization=_authorization(),
            clock_ns=lambda: _NOW_NS,
        )

        verification = verify_evidence_bundle(bundle.content, expected_run_id=_RUN_ID)
        self.assertTrue(verification.valid, verification.issues)
        self.assertNotIn(_CANARY, bundle.content)
        with zipfile.ZipFile(BytesIO(bundle.content), "r") as archive:
            index = json.loads(archive.read("bundle-index.json"))
            secret = next(
                entry
                for entry in index["artifacts"]
                if entry["artifact_id"] == "artifact-secret-raw"
            )
            envelope = json.loads(archive.read(secret["path"]))
            self.assertEqual(secret["disposition"], "encrypted")
            self.assertEqual(
                secret["reason"],
                "AUTHORIZED_ENCRYPTED_EXPORT:secret-export-grant-001",
            )
            self.assertEqual(envelope["key_reference"], secret["key_reference"])
            self.assertNotIn("plaintext", envelope)

    def test_verifier_rejects_missing_and_tampered_artifact_files(self) -> None:
        bundle = create_evidence_bundle(
            manifest=_manifest(),
            verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
            artifacts=_artifacts(),
        )
        missing = _rewrite_zip(
            bundle.content,
            lambda files: files.pop("raw/non-secret.bin"),
        )
        tampered = _rewrite_zip(
            bundle.content,
            lambda files: files.__setitem__("raw/non-secret.bin", b"tampered"),
        )
        undeclared = _rewrite_zip(
            bundle.content,
            lambda files: files.__setitem__("undeclared.bin", b"unexpected"),
        )

        missing_result = verify_evidence_bundle(missing)
        tampered_result = verify_evidence_bundle(tampered)
        undeclared_result = verify_evidence_bundle(undeclared)
        self.assertFalse(missing_result.valid)
        self.assertIn("ARTIFACT_FILE_MISSING", missing_result.issues)
        self.assertFalse(tampered_result.valid)
        self.assertIn("ARTIFACT_HASH_MISMATCH", tampered_result.issues)
        self.assertFalse(undeclared_result.valid)
        self.assertIn("BUNDLE_FILE_SET_MISMATCH", undeclared_result.issues)

    def test_verifier_rejects_secret_plaintext_disposition(self) -> None:
        bundle = create_evidence_bundle(
            manifest=_manifest(),
            verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
            artifacts=_artifacts(),
        )

        def inject_plaintext(files: dict[str, bytes]) -> None:
            index = json.loads(files["bundle-index.json"])
            secret = next(
                entry
                for entry in index["artifacts"]
                if entry["artifact_id"] == "artifact-secret-raw"
            )
            secret["disposition"] = "included"
            secret["export_sha256"] = hashlib.sha256(_CANARY).hexdigest()
            secret["export_size_bytes"] = len(_CANARY)
            files[secret["path"]] = _CANARY
            files["bundle-index.json"] = _canonical(index)

        plaintext_bundle = _rewrite_zip(bundle.content, inject_plaintext)
        verification = verify_evidence_bundle(plaintext_bundle)

        self.assertFalse(verification.valid)
        self.assertIn("SECRET_PLAINTEXT_DISPOSITION", verification.issues)

        def invent_disposition(files: dict[str, bytes]) -> None:
            index = json.loads(files["bundle-index.json"])
            raw = next(
                entry for entry in index["artifacts"] if entry["artifact_id"] == "artifact-raw"
            )
            raw["disposition"] = "secret-ish"
            files["bundle-index.json"] = _canonical(index)

        invalid_status = _rewrite_zip(bundle.content, invent_disposition)
        invalid_status_verification = verify_evidence_bundle(invalid_status)
        self.assertFalse(invalid_status_verification.valid)
        self.assertIn("ARTIFACT_INDEX_INVALID", invalid_status_verification.issues)

    def test_verifier_rejects_disconnected_encrypted_key_reference(self) -> None:
        bundle = create_evidence_bundle(
            manifest=_manifest(),
            verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
            artifacts=_artifacts(),
            secret_export_authorization=_authorization(),
            clock_ns=lambda: _NOW_NS,
        )

        def disconnect_key(files: dict[str, bytes]) -> None:
            index = json.loads(files["bundle-index.json"])
            secret = next(
                entry
                for entry in index["artifacts"]
                if entry["artifact_id"] == "artifact-secret-raw"
            )
            envelope = json.loads(files[secret["path"]])
            envelope["key_reference"] = "vault://fixture/missing-key"
            envelope_bytes = _canonical(envelope)
            files[secret["path"]] = envelope_bytes
            secret["export_sha256"] = hashlib.sha256(envelope_bytes).hexdigest()
            secret["export_size_bytes"] = len(envelope_bytes)
            files["bundle-index.json"] = _canonical(index)

        disconnected = _rewrite_zip(bundle.content, disconnect_key)
        verification = verify_evidence_bundle(disconnected)

        self.assertFalse(verification.valid)
        self.assertIn("ENCRYPTED_KEY_REFERENCE_MISMATCH", verification.issues)

        def remove_authorization(files: dict[str, bytes]) -> None:
            index = json.loads(files["bundle-index.json"])
            index["authorization"] = None
            files["bundle-index.json"] = _canonical(index)

        unauthorized = _rewrite_zip(bundle.content, remove_authorization)
        unauthorized_verification = verify_evidence_bundle(unauthorized)
        self.assertFalse(unauthorized_verification.valid)
        self.assertIn("SECRET_EXPORT_AUTHORIZATION_MISSING", unauthorized_verification.issues)

    def test_export_rejects_foreign_run_and_unsafe_path(self) -> None:
        foreign = replace(_artifacts()[0], run_id="foreign-run")
        with self.assertRaises(EvidenceBundleError) as mismatch:
            create_evidence_bundle(
                manifest=_manifest(),
                verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
                artifacts=(foreign,),
            )
        self.assertEqual(mismatch.exception.code, "ARTIFACT_RUN_MISMATCH")

        with self.assertRaises(ValueError):
            replace(_artifacts()[0], relative_path="../secret.txt")

    def test_secret_export_authorization_is_run_scoped_and_expires(self) -> None:
        with self.assertRaises(EvidenceBundleError) as wrong_run:
            create_evidence_bundle(
                manifest=_manifest(),
                verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
                artifacts=_artifacts(),
                secret_export_authorization=_authorization(run_id="foreign-run"),
                clock_ns=lambda: _NOW_NS,
            )
        self.assertEqual(wrong_run.exception.code, "SECRET_EXPORT_SCOPE_MISMATCH")

        with self.assertRaises(EvidenceBundleError) as expired:
            create_evidence_bundle(
                manifest=_manifest(),
                verdict={"run_id": _RUN_ID, "verdict": "PASSED"},
                artifacts=_artifacts(),
                secret_export_authorization=_authorization(),
                clock_ns=lambda: _NOW_NS + 1,
            )
        self.assertEqual(expired.exception.code, "SECRET_EXPORT_AUTHORIZATION_EXPIRED")


if __name__ == "__main__":
    unittest.main()
