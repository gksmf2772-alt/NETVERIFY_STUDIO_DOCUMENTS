"""Run-scoped redacted evidence ZIP creation and independent verification."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from io import BytesIO
from pathlib import PurePosixPath

from netverify.security import ArtifactClassification, EncryptedArtifact
from netverify.storage import EvidenceManifestRecord

_HASH_CHARACTERS = frozenset("0123456789abcdef")
_REQUIRED_FILES = frozenset({"bundle-index.json", "manifest.json", "verdict.json"})
_RUN_TERMINAL_STATES = frozenset(
    {
        "PASSED",
        "FAILED",
        "INCONCLUSIVE",
        "ERROR",
        "CANCELLED",
        "ABORTED",
        "ABORTED_ENGINE_CRASH",
    }
)
_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


class ArtifactKind(str, Enum):
    EVENT = "event"
    TRANSCRIPT = "transcript"
    RAW = "raw"


class ExportDisposition(str, Enum):
    INCLUDED = "included"
    EXCLUDED = "excluded"
    REDACTED = "redacted"
    ENCRYPTED = "encrypted"


@dataclass(frozen=True, slots=True)
class SecretExportAuthorization:
    """Auditable permission to link ciphertext for one Run and time window."""

    grant_id: str
    run_id: str
    actor: str
    purpose: str
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        _required_text(self.grant_id, "grant_id")
        _required_text(self.run_id, "run_id")
        _required_text(self.actor, "actor")
        if self.purpose != "EVIDENCE_ENCRYPTED_EXPORT":
            raise ValueError("secret export purpose is invalid")
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or self.issued_at_ns < 0
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ValueError("secret export authorization window is invalid")


@dataclass(frozen=True, slots=True)
class ArtifactLinkage:
    """Optional segment and row linkage carried by the artifact index."""

    segment_id: str
    row_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        _required_text(self.segment_id, "segment_id")
        if not self.row_ids or len(set(self.row_ids)) != len(self.row_ids):
            raise ValueError("row_ids must contain unique row identifiers")
        for row_id in self.row_ids:
            _required_text(row_id, "row_id")


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """Artifact bytes and provenance supplied to the export policy boundary.

    SECRET_BEARING input is ciphertext-only. Its plaintext is never accepted by
    this boundary, so default export cannot accidentally serialize it.
    """

    artifact_id: str
    run_id: str
    relative_path: str
    kind: ArtifactKind
    media_type: str
    schema_version: str
    classification: ArtifactClassification
    provenance: Mapping[str, object]
    content: bytes | None = None
    redacted_content: bytes | None = None
    encrypted: EncryptedArtifact | None = None
    linkage: ArtifactLinkage | None = None

    def __post_init__(self) -> None:
        _required_text(self.artifact_id, "artifact_id")
        _required_text(self.run_id, "run_id")
        _safe_path(self.relative_path)
        _required_text(self.media_type, "media_type")
        _required_text(self.schema_version, "schema_version")
        if not isinstance(self.kind, ArtifactKind):
            raise TypeError("kind must be ArtifactKind")
        if not isinstance(self.classification, ArtifactClassification):
            raise TypeError("classification must be ArtifactClassification")
        if not isinstance(self.provenance, Mapping) or not self.provenance:
            raise ValueError("provenance must be a non-empty mapping")
        _canonical_json(dict(self.provenance))
        if self.classification is ArtifactClassification.SECRET_BEARING:
            if self.content is not None or self.redacted_content is not None:
                raise ValueError("SECRET_BEARING artifacts must be ciphertext-only")
            if not isinstance(self.encrypted, EncryptedArtifact):
                raise ValueError("SECRET_BEARING artifacts require an encrypted envelope")
            return
        if not isinstance(self.content, bytes) or not self.content:
            raise ValueError("non-secret artifacts require non-empty content bytes")
        if self.encrypted is not None:
            raise ValueError("non-secret artifacts cannot carry an encrypted envelope")
        if self.kind in {ArtifactKind.EVENT, ArtifactKind.TRANSCRIPT} and (
            not isinstance(self.redacted_content, bytes) or not self.redacted_content
        ):
            raise ValueError("event and transcript artifacts require redacted bytes")


@dataclass(frozen=True, slots=True)
class EvidenceBundle:
    content: bytes
    sha256: str
    index: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class BundleVerification:
    valid: bool
    issues: tuple[str, ...]
    index: Mapping[str, object] | None


class EvidenceBundleError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def create_evidence_bundle(
    *,
    manifest: EvidenceManifestRecord,
    verdict: Mapping[str, object],
    artifacts: Sequence[EvidenceArtifact],
    secret_export_authorization: SecretExportAuthorization | None = None,
    clock_ns: Callable[[], int] = time.time_ns,
) -> EvidenceBundle:
    """Create a deterministic ZIP using the default or authorized-secret policy."""

    if not isinstance(manifest, EvidenceManifestRecord):
        raise TypeError("manifest must be EvidenceManifestRecord")
    if not callable(clock_ns):
        raise TypeError("clock_ns must be callable")
    if secret_export_authorization is not None:
        if not isinstance(secret_export_authorization, SecretExportAuthorization):
            raise TypeError("secret_export_authorization must be SecretExportAuthorization")
        if secret_export_authorization.run_id != manifest.run_id:
            raise EvidenceBundleError(
                "SECRET_EXPORT_SCOPE_MISMATCH",
                "secret export authorization belongs to another Run",
            )
        now_ns = clock_ns()
        if not (
            secret_export_authorization.issued_at_ns
            <= now_ns
            < secret_export_authorization.expires_at_ns
        ):
            raise EvidenceBundleError(
                "SECRET_EXPORT_AUTHORIZATION_EXPIRED",
                "secret export authorization is not currently valid",
            )
    manifest_bytes = manifest.manifest_json.encode("utf-8")
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest.manifest_sha256:
        raise EvidenceBundleError("MANIFEST_HASH_MISMATCH", "manifest bytes do not match")
    manifest_payload = _json_object(manifest_bytes, "MANIFEST_INVALID")
    run_payload = manifest_payload.get("run")
    if not isinstance(run_payload, dict) or run_payload.get("id") != manifest.run_id:
        raise EvidenceBundleError("MANIFEST_RUN_MISMATCH", "manifest Run identity is invalid")
    run_state = run_payload.get("state")
    if run_state not in _RUN_TERMINAL_STATES:
        raise EvidenceBundleError(
            "MANIFEST_RUN_STATE_INVALID",
            "manifest Run state must be terminal",
        )
    verdict_payload = dict(verdict)
    if verdict_payload.get("run_id") != manifest.run_id:
        raise EvidenceBundleError("VERDICT_RUN_MISMATCH", "verdict Run identity is invalid")
    verdict_state = _required_text(verdict_payload.get("verdict"), "verdict")
    if verdict_state != run_state:
        raise EvidenceBundleError(
            "VERDICT_RUN_STATE_MISMATCH",
            "verdict must match the immutable manifest Run state",
        )
    verdict_bytes = _canonical_json(verdict_payload).encode("utf-8")

    artifact_files: dict[str, bytes] = {}
    artifact_index: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for artifact in sorted(artifacts, key=lambda item: item.artifact_id):
        if not isinstance(artifact, EvidenceArtifact):
            raise TypeError("artifacts must contain EvidenceArtifact values")
        if artifact.artifact_id in seen_ids:
            raise EvidenceBundleError("ARTIFACT_ID_DUPLICATE", "artifact IDs must be unique")
        if artifact.relative_path in seen_paths or artifact.relative_path in _REQUIRED_FILES:
            raise EvidenceBundleError("ARTIFACT_PATH_DUPLICATE", "artifact paths must be unique")
        if artifact.run_id != manifest.run_id:
            raise EvidenceBundleError("ARTIFACT_RUN_MISMATCH", "artifact belongs to another Run")
        seen_ids.add(artifact.artifact_id)
        seen_paths.add(artifact.relative_path)
        entry, export_content = _export_artifact(
            artifact,
            secret_export_authorization=secret_export_authorization,
        )
        artifact_index.append(entry)
        if export_content is not None:
            artifact_files[artifact.relative_path] = export_content

    index: dict[str, object] = {
        "artifacts": artifact_index,
        "authorization": (
            None
            if secret_export_authorization is None
            else {
                "actor": secret_export_authorization.actor,
                "expires_at_ns": secret_export_authorization.expires_at_ns,
                "grant_id": secret_export_authorization.grant_id,
                "issued_at_ns": secret_export_authorization.issued_at_ns,
                "purpose": secret_export_authorization.purpose,
                "run_id": secret_export_authorization.run_id,
            }
        ),
        "bundle_policy": (
            "authorized-encrypted-secret/v1"
            if secret_export_authorization is not None
            else "default-secret-excluding/v1"
        ),
        "manifest": {
            "path": "manifest.json",
            "sha256": manifest.manifest_sha256,
            "size_bytes": len(manifest_bytes),
        },
        "run_id": manifest.run_id,
        "schema_version": "evidence-bundle-index/v1",
        "verdict": {
            "path": "verdict.json",
            "sha256": hashlib.sha256(verdict_bytes).hexdigest(),
            "size_bytes": len(verdict_bytes),
        },
    }
    files = {
        "bundle-index.json": _canonical_json(index).encode("utf-8"),
        "manifest.json": manifest_bytes,
        "verdict.json": verdict_bytes,
        **artifact_files,
    }
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for path, content in sorted(files.items()):
            info = zipfile.ZipInfo(path, date_time=_ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            archive.writestr(info, content)
    bundle = output.getvalue()
    verification = verify_evidence_bundle(bundle, expected_run_id=manifest.run_id)
    if not verification.valid:
        raise EvidenceBundleError(
            "BUNDLE_SELF_VERIFICATION_FAILED",
            ", ".join(verification.issues),
        )
    return EvidenceBundle(
        content=bundle,
        sha256=hashlib.sha256(bundle).hexdigest(),
        index=index,
    )


def verify_evidence_bundle(
    content: bytes,
    *,
    expected_run_id: str | None = None,
) -> BundleVerification:
    """Verify a bundle using only its bytes and an optional expected Run ID."""

    issues: list[str] = []
    index: dict[str, object] | None = None
    try:
        with zipfile.ZipFile(BytesIO(content), "r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                issues.append("ZIP_DUPLICATE_PATH")
            for name in names:
                try:
                    _safe_path(name)
                except (TypeError, ValueError):
                    issues.append("ZIP_PATH_UNSAFE")
                    break
            file_names = set(names)
            if not _REQUIRED_FILES.issubset(file_names):
                issues.append("BUNDLE_REQUIRED_FILE_MISSING")
                return BundleVerification(False, tuple(issues), None)
            index = _json_object(archive.read("bundle-index.json"), "BUNDLE_INDEX_INVALID")
            if index.get("schema_version") != "evidence-bundle-index/v1":
                issues.append("BUNDLE_SCHEMA_UNSUPPORTED")
            run_id = index.get("run_id")
            if expected_run_id is not None and run_id != expected_run_id:
                issues.append("BUNDLE_RUN_MISMATCH")
            authorization = _verify_authorization(index, run_id, issues)
            _verify_required_payload(archive, index, "manifest", issues)
            _verify_required_payload(archive, index, "verdict", issues)
            try:
                manifest = _json_object(archive.read("manifest.json"), "MANIFEST_INVALID")
                verdict = _json_object(archive.read("verdict.json"), "VERDICT_INVALID")
            except EvidenceBundleError as cause:
                issues.append(cause.code)
            else:
                manifest_run = manifest.get("run")
                if not isinstance(manifest_run, dict) or manifest_run.get("id") != run_id:
                    issues.append("MANIFEST_RUN_MISMATCH")
                if verdict.get("run_id") != run_id:
                    issues.append("VERDICT_RUN_MISMATCH")
                if isinstance(manifest_run, dict):
                    run_state = manifest_run.get("state")
                    if run_state not in _RUN_TERMINAL_STATES:
                        issues.append("MANIFEST_RUN_STATE_INVALID")
                    if verdict.get("verdict") != run_state:
                        issues.append("VERDICT_RUN_STATE_MISMATCH")
            artifacts = index.get("artifacts")
            declared_files: set[str] = set(_REQUIRED_FILES)
            if not isinstance(artifacts, list):
                issues.append("ARTIFACT_INDEX_INVALID")
            else:
                seen_ids: set[object] = set()
                seen_paths: set[object] = set()
                for entry in artifacts:
                    if not isinstance(entry, dict):
                        issues.append("ARTIFACT_INDEX_INVALID")
                        continue
                    artifact_id = entry.get("artifact_id")
                    path = entry.get("path")
                    if artifact_id in seen_ids:
                        issues.append("ARTIFACT_ID_DUPLICATE")
                    seen_ids.add(artifact_id)
                    if path in seen_paths:
                        issues.append("ARTIFACT_PATH_DUPLICATE")
                    seen_paths.add(path)
                    _verify_artifact_entry(
                        archive,
                        entry,
                        issues,
                        declared_files,
                        authorization,
                    )
            if file_names != declared_files:
                issues.append("BUNDLE_FILE_SET_MISMATCH")
    except (zipfile.BadZipFile, OSError, EvidenceBundleError, KeyError, TypeError, ValueError):
        issues.append("BUNDLE_ZIP_INVALID")
    return BundleVerification(not issues, tuple(dict.fromkeys(issues)), index)


def _export_artifact(
    artifact: EvidenceArtifact,
    *,
    secret_export_authorization: SecretExportAuthorization | None,
) -> tuple[dict[str, object], bytes | None]:
    linkage = (
        None
        if artifact.linkage is None
        else {
            "row_ids": list(artifact.linkage.row_ids),
            "segment_id": artifact.linkage.segment_id,
        }
    )
    entry: dict[str, object] = {
        "artifact_id": artifact.artifact_id,
        "classification": artifact.classification.value,
        "kind": artifact.kind.value,
        "linkage": linkage,
        "media_type": artifact.media_type,
        "path": artifact.relative_path,
        "provenance": dict(artifact.provenance),
        "schema_version": artifact.schema_version,
    }
    if artifact.classification is ArtifactClassification.SECRET_BEARING:
        assert artifact.encrypted is not None
        ciphertext = _ciphertext_bytes(artifact.encrypted)
        entry.update(
            {
                "content_hash_kind": "ciphertext",
                "content_sha256": artifact.encrypted.ciphertext_sha256,
                "content_size_bytes": len(ciphertext),
                "key_reference": artifact.encrypted.key_reference,
            }
        )
        if secret_export_authorization is None:
            entry.update(
                {
                    "disposition": ExportDisposition.EXCLUDED.value,
                    "export_sha256": None,
                    "export_size_bytes": None,
                    "reason": "SECRET_BEARING_DEFAULT_EXCLUSION",
                }
            )
            return entry, None
        envelope = artifact.encrypted.to_json_bytes()
        entry.update(
            {
                "disposition": ExportDisposition.ENCRYPTED.value,
                "export_sha256": hashlib.sha256(envelope).hexdigest(),
                "export_size_bytes": len(envelope),
                "reason": (f"AUTHORIZED_ENCRYPTED_EXPORT:{secret_export_authorization.grant_id}"),
            }
        )
        return entry, envelope

    assert artifact.content is not None
    entry.update(
        {
            "content_hash_kind": "plaintext",
            "content_sha256": hashlib.sha256(artifact.content).hexdigest(),
            "content_size_bytes": len(artifact.content),
            "key_reference": None,
        }
    )
    if artifact.kind in {ArtifactKind.EVENT, ArtifactKind.TRANSCRIPT}:
        assert artifact.redacted_content is not None
        export_content = artifact.redacted_content
        disposition = ExportDisposition.REDACTED
        reason = "TYPED_REDACTION_APPLIED"
    else:
        export_content = artifact.content
        disposition = ExportDisposition.INCLUDED
        reason = "NON_SECRET_RAW_INCLUDED"
    entry.update(
        {
            "disposition": disposition.value,
            "export_sha256": hashlib.sha256(export_content).hexdigest(),
            "export_size_bytes": len(export_content),
            "reason": reason,
        }
    )
    return entry, export_content


def _verify_artifact_entry(
    archive: zipfile.ZipFile,
    entry: Mapping[str, object],
    issues: list[str],
    declared_files: set[str],
    authorization: Mapping[str, object] | None,
) -> None:
    path = entry.get("path")
    try:
        _required_text(entry.get("artifact_id"), "artifact_id")
        path = _safe_path(path)
        _required_text(entry.get("media_type"), "media_type")
        _required_text(entry.get("schema_version"), "schema_version")
        _required_text(entry.get("reason"), "reason")
        content_hash_kind = _required_text(
            entry.get("content_hash_kind"),
            "content_hash_kind",
        )
        if content_hash_kind not in {"plaintext", "ciphertext"}:
            raise ValueError("content hash kind is invalid")
        _require_hash(entry.get("content_sha256"), "content_sha256")
        content_size = entry.get("content_size_bytes")
        if isinstance(content_size, bool) or not isinstance(content_size, int) or content_size < 1:
            raise ValueError("content size is invalid")
        provenance = entry.get("provenance")
        if not isinstance(provenance, dict) or not provenance:
            raise ValueError("provenance is invalid")
        _canonical_json(provenance)
        _verify_linkage(entry.get("linkage"))
        disposition = ExportDisposition(entry.get("disposition"))
        classification = ArtifactClassification(entry.get("classification"))
        kind = ArtifactKind(entry.get("kind"))
    except (TypeError, ValueError, EvidenceBundleError):
        issues.append("ARTIFACT_INDEX_INVALID")
        return
    if classification is ArtifactClassification.SECRET_BEARING:
        if disposition not in {ExportDisposition.EXCLUDED, ExportDisposition.ENCRYPTED}:
            issues.append("SECRET_PLAINTEXT_DISPOSITION")
        if content_hash_kind != "ciphertext":
            issues.append("SECRET_CIPHERTEXT_HASH_REQUIRED")
    elif disposition is ExportDisposition.ENCRYPTED:
        issues.append("NON_SECRET_ENCRYPTED_DISPOSITION")
    elif content_hash_kind != "plaintext":
        issues.append("NON_SECRET_PLAINTEXT_HASH_REQUIRED")
    if kind in {ArtifactKind.EVENT, ArtifactKind.TRANSCRIPT} and (
        classification is not ArtifactClassification.SECRET_BEARING
        and disposition is not ExportDisposition.REDACTED
    ):
        issues.append("REDACTED_ARTIFACT_REQUIRED")
    if (
        kind is ArtifactKind.RAW
        and classification is not ArtifactClassification.SECRET_BEARING
        and disposition is not ExportDisposition.INCLUDED
    ):
        issues.append("RAW_ARTIFACT_INCLUDED_REQUIRED")
    if disposition is ExportDisposition.EXCLUDED:
        if path in archive.namelist():
            issues.append("EXCLUDED_ARTIFACT_PRESENT")
        if entry.get("export_sha256") is not None or entry.get("export_size_bytes") is not None:
            issues.append("EXCLUDED_ARTIFACT_METADATA_INVALID")
        return
    declared_files.add(path)
    if path not in archive.namelist():
        issues.append("ARTIFACT_FILE_MISSING")
        return
    payload = archive.read(path)
    if hashlib.sha256(payload).hexdigest() != entry.get("export_sha256"):
        issues.append("ARTIFACT_HASH_MISMATCH")
    if len(payload) != entry.get("export_size_bytes"):
        issues.append("ARTIFACT_SIZE_MISMATCH")
    if disposition is ExportDisposition.INCLUDED and (
        entry.get("content_sha256") != entry.get("export_sha256")
        or entry.get("content_size_bytes") != entry.get("export_size_bytes")
    ):
        issues.append("INCLUDED_ARTIFACT_SOURCE_MISMATCH")
    if disposition is ExportDisposition.ENCRYPTED:
        if authorization is None:
            issues.append("SECRET_EXPORT_AUTHORIZATION_MISSING")
        elif entry.get("reason") != (
            f"AUTHORIZED_ENCRYPTED_EXPORT:{authorization.get('grant_id')}"
        ):
            issues.append("SECRET_EXPORT_AUTHORIZATION_MISMATCH")
        try:
            envelope = _json_object(payload, "ENCRYPTED_ARTIFACT_INVALID")
            ciphertext = base64.b64decode(envelope["ciphertext_b64"], validate=True)
        except (EvidenceBundleError, KeyError, TypeError, ValueError):
            issues.append("ENCRYPTED_ARTIFACT_INVALID")
            return
        if not entry.get("key_reference") or (
            envelope.get("key_reference") != entry.get("key_reference")
        ):
            issues.append("ENCRYPTED_KEY_REFERENCE_MISMATCH")
        if hashlib.sha256(ciphertext).hexdigest() != entry.get("content_sha256"):
            issues.append("ENCRYPTED_CIPHERTEXT_HASH_MISMATCH")


def _verify_linkage(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or set(value) != {"row_ids", "segment_id"}:
        raise ValueError("artifact linkage is invalid")
    _required_text(value.get("segment_id"), "segment_id")
    row_ids = value.get("row_ids")
    if not isinstance(row_ids, list) or not row_ids or len(set(row_ids)) != len(row_ids):
        raise ValueError("artifact row linkage is invalid")
    for row_id in row_ids:
        _required_text(row_id, "row_id")


def _verify_authorization(
    index: Mapping[str, object],
    run_id: object,
    issues: list[str],
) -> Mapping[str, object] | None:
    policy = index.get("bundle_policy")
    authorization = index.get("authorization")
    if policy == "default-secret-excluding/v1":
        if authorization is not None:
            issues.append("SECRET_EXPORT_AUTHORIZATION_UNEXPECTED")
        return None
    if policy != "authorized-encrypted-secret/v1" or not isinstance(authorization, dict):
        issues.append("SECRET_EXPORT_AUTHORIZATION_MISSING")
        return None
    try:
        _required_text(authorization.get("grant_id"), "grant_id")
        _required_text(authorization.get("actor"), "actor")
        issued_at_ns = authorization.get("issued_at_ns")
        expires_at_ns = authorization.get("expires_at_ns")
        if (
            authorization.get("run_id") != run_id
            or authorization.get("purpose") != "EVIDENCE_ENCRYPTED_EXPORT"
            or isinstance(issued_at_ns, bool)
            or not isinstance(issued_at_ns, int)
            or issued_at_ns < 0
            or isinstance(expires_at_ns, bool)
            or not isinstance(expires_at_ns, int)
            or expires_at_ns <= issued_at_ns
        ):
            raise ValueError("authorization context is invalid")
    except (TypeError, ValueError):
        issues.append("SECRET_EXPORT_AUTHORIZATION_INVALID")
        return None
    return authorization


def _verify_required_payload(
    archive: zipfile.ZipFile,
    index: Mapping[str, object],
    key: str,
    issues: list[str],
) -> None:
    metadata = index.get(key)
    if not isinstance(metadata, dict):
        issues.append(f"{key.upper()}_INDEX_INVALID")
        return
    path = metadata.get("path")
    if path != f"{key}.json":
        issues.append(f"{key.upper()}_PATH_INVALID")
        return
    payload = archive.read(path)
    if hashlib.sha256(payload).hexdigest() != metadata.get("sha256"):
        issues.append(f"{key.upper()}_HASH_MISMATCH")
    if len(payload) != metadata.get("size_bytes"):
        issues.append(f"{key.upper()}_SIZE_MISMATCH")


def _ciphertext_bytes(envelope: EncryptedArtifact) -> bytes:
    try:
        content = base64.b64decode(envelope.ciphertext_b64, validate=True)
    except (TypeError, ValueError) as cause:
        raise ValueError("encrypted artifact ciphertext is invalid") from cause
    if hashlib.sha256(content).hexdigest() != envelope.ciphertext_sha256:
        raise ValueError("encrypted artifact ciphertext hash is invalid")
    return content


def _json_object(content: bytes, code: str) -> dict[str, object]:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise EvidenceBundleError(code, "JSON payload is invalid") from cause
    if not isinstance(value, dict):
        raise EvidenceBundleError(code, "JSON payload must be an object")
    return value


def _canonical_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as cause:
        raise EvidenceBundleError("JSON_VALUE_INVALID", "value is not JSON serializable") from cause


def _safe_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("artifact path must be a relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or value != path.as_posix()
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise ValueError("artifact path must not traverse or alias")
    return value


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required")
    return value


def _require_hash(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARACTERS for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value
