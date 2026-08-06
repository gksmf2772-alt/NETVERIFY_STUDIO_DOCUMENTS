"""Durable SECRET_BEARING artifact protection and audited access."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from .artifact_crypto import (
    ArtifactAad,
    ArtifactClassification,
    ArtifactIntegrityError,
    EncryptedArtifact,
    NonceReservation,
    decrypt_secret_artifact,
    encrypt_secret_artifact,
    generate_data_key,
    validate_secret_artifact_envelope,
)
from .dpapi import (
    WrappedDataKey,
    unwrap_data_key_current_user,
    wrap_data_key_current_user,
)
from .redaction import SecretValue

_NONCE_BYTES = 12
_MAX_NONCE_ATTEMPTS = 32


class EvidenceProtectionError(RuntimeError):
    """Stable security-boundary failure without secret-bearing details."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class SecretAccessPurpose(str, Enum):
    DECRYPT = "EVIDENCE_DECRYPT"
    VIEW = "EVIDENCE_VIEW"
    EXPORT = "EVIDENCE_ENCRYPTED_EXPORT"


@dataclass(frozen=True, slots=True)
class SecretAccessGrant:
    grant_id: str
    artifact_id: str
    actor: str
    purpose: SecretAccessPurpose
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        for label, value in (
            ("grant_id", self.grant_id),
            ("artifact_id", self.artifact_id),
            ("actor", self.actor),
        ):
            _required_text(value, label)
        if not isinstance(self.purpose, SecretAccessPurpose):
            raise TypeError("purpose must be SecretAccessPurpose")
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or self.issued_at_ns < 0
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ValueError("secret access grant window is invalid")


@dataclass(frozen=True, slots=True)
class ProjectDataKey:
    project_id: str
    key_reference: str
    secret: SecretValue
    wrapped: WrappedDataKey

    def __post_init__(self) -> None:
        _required_text(self.project_id, "project_id")
        _required_text(self.key_reference, "key_reference")
        if not isinstance(self.secret, SecretValue):
            raise TypeError("project data key must use SecretValue")
        if not isinstance(self.wrapped, WrappedDataKey):
            raise TypeError("wrapped project data key is required")


@dataclass(frozen=True, slots=True)
class AccessAuditRecord:
    audit_id: str
    grant_id: str
    artifact_id: str
    actor: str
    purpose: str
    outcome: str
    reason_code: str
    timestamp_ns: int

    def to_dict(self) -> dict[str, object]:
        return {
            "actor": self.actor,
            "artifact_id": self.artifact_id,
            "audit_id": self.audit_id,
            "grant_id": self.grant_id,
            "outcome": self.outcome,
            "purpose": self.purpose,
            "reason_code": self.reason_code,
            "timestamp_ns": self.timestamp_ns,
        }


@dataclass(frozen=True, slots=True)
class ProtectedArtifact:
    artifact_id: str
    project_id: str
    schema_version: str
    provenance_hash: str
    created_at_ns: int
    aad: ArtifactAad
    envelope: EncryptedArtifact

    def __post_init__(self) -> None:
        for label, value in (
            ("artifact_id", self.artifact_id),
            ("project_id", self.project_id),
            ("schema_version", self.schema_version),
        ):
            _required_text(value, label)
        _require_sha256(self.provenance_hash, "provenance_hash")
        if (
            isinstance(self.created_at_ns, bool)
            or not isinstance(self.created_at_ns, int)
            or self.created_at_ns < 0
        ):
            raise ValueError("created_at_ns must be a non-negative integer")
        if not isinstance(self.aad, ArtifactAad) or not isinstance(
            self.envelope, EncryptedArtifact
        ):
            raise TypeError("protected artifact requires typed AAD and envelope")
        if (
            self.aad.artifact_id != self.artifact_id
            or self.aad.project_id != self.project_id
            or self.aad.schema_version != self.schema_version
            or self.aad.provenance_hash != self.provenance_hash
            or self.aad.classification is not ArtifactClassification.SECRET_BEARING
            or self.aad.key_reference != self.envelope.key_reference
        ):
            raise ValueError("protected artifact metadata does not match its AAD envelope")

    def to_dict(self) -> dict[str, object]:
        return {
            "aad": {
                "artifact_id": self.aad.artifact_id,
                "classification": self.aad.classification.value,
                "key_reference": self.aad.key_reference,
                "project_id": self.aad.project_id,
                "provenance_hash": self.aad.provenance_hash,
                "schema_version": self.aad.schema_version,
            },
            "artifact_id": self.artifact_id,
            "created_at_ns": self.created_at_ns,
            "envelope": self.envelope.to_dict(),
            "project_id": self.project_id,
            "provenance_hash": self.provenance_hash,
            "schema_version": self.schema_version,
        }

    def to_json_bytes(self) -> bytes:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_json_bytes(cls, content: bytes) -> ProtectedArtifact:
        value = _json_object(content, "protected artifact")
        if set(value) != {
            "aad",
            "artifact_id",
            "created_at_ns",
            "envelope",
            "project_id",
            "provenance_hash",
            "schema_version",
        }:
            raise EvidenceProtectionError(
                "PROTECTED_ARTIFACT_INVALID",
                "protected artifact fields are invalid",
            )
        aad_value = _mapping(value.get("aad"), "protected artifact AAD")
        envelope_value = _mapping(value.get("envelope"), "protected artifact envelope")
        if set(aad_value) != {
            "artifact_id",
            "classification",
            "key_reference",
            "project_id",
            "provenance_hash",
            "schema_version",
        } or set(envelope_value) != {
            "aad_sha256",
            "algorithm",
            "ciphertext_b64",
            "ciphertext_sha256",
            "key_reference",
            "nonce_b64",
            "nonce_reservation_id",
            "tag_b64",
            "tag_sha256",
        }:
            raise EvidenceProtectionError(
                "PROTECTED_ARTIFACT_INVALID",
                "protected artifact nested fields are invalid",
            )
        try:
            aad = ArtifactAad(
                project_id=aad_value["project_id"],
                artifact_id=aad_value["artifact_id"],
                schema_version=aad_value["schema_version"],
                classification=ArtifactClassification(aad_value["classification"]),
                provenance_hash=aad_value["provenance_hash"],
                key_reference=aad_value["key_reference"],
            )
            envelope = EncryptedArtifact(
                algorithm=envelope_value["algorithm"],
                key_reference=envelope_value["key_reference"],
                nonce_reservation_id=envelope_value["nonce_reservation_id"],
                nonce_b64=envelope_value["nonce_b64"],
                ciphertext_b64=envelope_value["ciphertext_b64"],
                ciphertext_sha256=envelope_value["ciphertext_sha256"],
                tag_b64=envelope_value["tag_b64"],
                tag_sha256=envelope_value["tag_sha256"],
                aad_sha256=envelope_value["aad_sha256"],
            )
            return cls(
                artifact_id=value["artifact_id"],
                project_id=value["project_id"],
                schema_version=value["schema_version"],
                provenance_hash=value["provenance_hash"],
                created_at_ns=value["created_at_ns"],
                aad=aad,
                envelope=envelope,
            )
        except (KeyError, TypeError, ValueError) as cause:
            raise EvidenceProtectionError(
                "PROTECTED_ARTIFACT_INVALID",
                "protected artifact content is invalid",
            ) from cause


@runtime_checkable
class EvidenceProtectionStore(Protocol):
    def reserve_nonce(self, key_reference: str) -> NonceReservation: ...

    def commit_artifact(
        self,
        artifact: ProtectedArtifact,
        reservation: NonceReservation,
    ) -> None: ...

    def load_artifact(self, artifact_id: str) -> ProtectedArtifact: ...


@runtime_checkable
class AccessAuditSink(Protocol):
    def append_access_audit(self, record: AccessAuditRecord) -> None: ...


@runtime_checkable
class ProjectDataKeyVault(Protocol):
    def load_or_create(self, project_id: str) -> ProjectDataKey: ...

    def load(self, project_id: str, key_reference: str) -> ProjectDataKey: ...


class FilesystemEvidenceProtectionStore(EvidenceProtectionStore, AccessAuditSink):
    """Append-only durable nonce, ciphertext, commit-receipt, and audit ledger."""

    def __init__(
        self,
        root: Path | str,
        *,
        nonce_factory: Callable[[int], bytes] = secrets.token_bytes,
        id_factory: Callable[[], str] = lambda: secrets.token_hex(16),
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not callable(nonce_factory) or not callable(id_factory) or not callable(clock_ns):
            raise TypeError("evidence protection factories must be callable")
        self._root = _secure_root(root)
        self._nonces = _child_directory(self._root, "nonces")
        self._artifacts = _child_directory(self._root, "artifacts")
        self._commits = _child_directory(self._root, "commits")
        self._audits = _child_directory(self._root, "audit")
        self._nonce_factory = nonce_factory
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    @property
    def root(self) -> Path:
        return self._root

    def reserve_nonce(self, key_reference: str) -> NonceReservation:
        _required_text(key_reference, "key_reference")
        for _ in range(_MAX_NONCE_ATTEMPTS):
            nonce = self._nonce_factory(_NONCE_BYTES)
            if not isinstance(nonce, bytes) or len(nonce) != _NONCE_BYTES:
                raise EvidenceProtectionError(
                    "NONCE_FACTORY_INVALID",
                    "nonce factory did not return 12 bytes",
                )
            reservation_id = self._id_factory()
            _required_text(reservation_id, "reservation_id")
            record = {
                "key_reference_sha256": hashlib.sha256(key_reference.encode("utf-8")).hexdigest(),
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "reservation_id": reservation_id,
                "reserved_at_ns": self._clock_ns(),
                "state": "RESERVED",
            }
            path = self._nonce_path(key_reference, nonce)
            if _durable_create(path, _canonical_json(record)):
                return NonceReservation(
                    reservation_id=reservation_id,
                    nonce=nonce,
                    durable=True,
                )
        raise EvidenceProtectionError(
            "NONCE_RESERVATION_EXHAUSTED",
            "a unique durable nonce could not be reserved",
        )

    def commit_artifact(
        self,
        artifact: ProtectedArtifact,
        reservation: NonceReservation,
    ) -> None:
        if not isinstance(artifact, ProtectedArtifact):
            raise TypeError("artifact must be ProtectedArtifact")
        if not isinstance(reservation, NonceReservation):
            raise TypeError("reservation must be NonceReservation")
        if (
            artifact.envelope.nonce_reservation_id != reservation.reservation_id
            or artifact.envelope.nonce_b64 != base64.b64encode(reservation.nonce).decode("ascii")
        ):
            raise EvidenceProtectionError(
                "NONCE_RESERVATION_MISMATCH",
                "artifact envelope does not match the durable nonce reservation",
            )
        self._require_reservation(artifact.envelope.key_reference, reservation)

        content = artifact.to_json_bytes()
        artifact_path = self._artifact_path(artifact.artifact_id)
        if not _durable_create(artifact_path, content) and artifact_path.read_bytes() != content:
            raise EvidenceProtectionError(
                "ARTIFACT_COMMIT_CONFLICT",
                "artifact identity is already committed with different content",
            )
        receipt = _canonical_json(
            {
                "artifact_id": artifact.artifact_id,
                "artifact_sha256": hashlib.sha256(content).hexdigest(),
                "committed_at_ns": self._clock_ns(),
                "nonce_reservation_id": reservation.reservation_id,
                "state": "COMMITTED",
            }
        )
        receipt_path = self._commit_path(reservation.reservation_id)
        if not _durable_create(receipt_path, receipt):
            existing = _json_object(receipt_path.read_bytes(), "commit receipt")
            if (
                existing.get("artifact_id") != artifact.artifact_id
                or existing.get("artifact_sha256") != hashlib.sha256(content).hexdigest()
            ):
                raise EvidenceProtectionError(
                    "NONCE_ALREADY_COMMITTED",
                    "nonce reservation is already committed to another artifact",
                )

    def load_artifact(self, artifact_id: str) -> ProtectedArtifact:
        _required_text(artifact_id, "artifact_id")
        path = self._artifact_path(artifact_id)
        if not path.is_file():
            raise EvidenceProtectionError(
                "ARTIFACT_NOT_FOUND",
                "protected artifact is not available",
            )
        artifact = ProtectedArtifact.from_json_bytes(path.read_bytes())
        if artifact.artifact_id != artifact_id:
            raise EvidenceProtectionError(
                "PROTECTED_ARTIFACT_INVALID",
                "protected artifact identity does not match its durable path",
            )
        receipt_path = self._commit_path(artifact.envelope.nonce_reservation_id)
        if not receipt_path.is_file():
            raise EvidenceProtectionError(
                "ARTIFACT_NOT_COMMITTED",
                "protected artifact has no durable commit receipt",
            )
        receipt = _json_object(receipt_path.read_bytes(), "commit receipt")
        if (
            receipt.get("artifact_id") != artifact_id
            or receipt.get("artifact_sha256")
            != hashlib.sha256(artifact.to_json_bytes()).hexdigest()
            or receipt.get("state") != "COMMITTED"
        ):
            raise EvidenceProtectionError(
                "ARTIFACT_COMMIT_INVALID",
                "protected artifact commit receipt is invalid",
            )
        return artifact

    def append_access_audit(self, record: AccessAuditRecord) -> None:
        if not isinstance(record, AccessAuditRecord):
            raise TypeError("record must be AccessAuditRecord")
        path = self._audits / f"{_name_hash(record.audit_id)}.json"
        if not _durable_create(path, _canonical_json(record.to_dict())):
            raise EvidenceProtectionError(
                "AUDIT_ID_CONFLICT",
                "security audit identity is already committed",
            )

    def list_access_audits(self) -> tuple[AccessAuditRecord, ...]:
        records: list[AccessAuditRecord] = []
        for path in sorted(self._audits.glob("*.json")):
            value = _json_object(path.read_bytes(), "access audit")
            try:
                records.append(
                    AccessAuditRecord(
                        audit_id=value["audit_id"],
                        grant_id=value["grant_id"],
                        artifact_id=value["artifact_id"],
                        actor=value["actor"],
                        purpose=value["purpose"],
                        outcome=value["outcome"],
                        reason_code=value["reason_code"],
                        timestamp_ns=value["timestamp_ns"],
                    )
                )
            except (KeyError, TypeError, ValueError) as cause:
                raise EvidenceProtectionError(
                    "AUDIT_RECORD_INVALID",
                    "security audit record is invalid",
                ) from cause
        return tuple(sorted(records, key=lambda item: (item.timestamp_ns, item.audit_id)))

    def _require_reservation(
        self,
        key_reference: str,
        reservation: NonceReservation,
    ) -> None:
        path = self._nonce_path(key_reference, reservation.nonce)
        if not path.is_file():
            raise EvidenceProtectionError(
                "NONCE_NOT_RESERVED",
                "nonce was not durably reserved for this data key",
            )
        record = _json_object(path.read_bytes(), "nonce reservation")
        if (
            record.get("reservation_id") != reservation.reservation_id
            or record.get("nonce_b64") != base64.b64encode(reservation.nonce).decode("ascii")
            or record.get("key_reference_sha256")
            != hashlib.sha256(key_reference.encode("utf-8")).hexdigest()
            or record.get("state") != "RESERVED"
        ):
            raise EvidenceProtectionError(
                "NONCE_RESERVATION_INVALID",
                "durable nonce reservation content is invalid",
            )

    def _nonce_path(self, key_reference: str, nonce: bytes) -> Path:
        identity = hashlib.sha256(key_reference.encode("utf-8") + b"\0" + nonce).hexdigest()
        return self._nonces / f"{identity}.json"

    def _artifact_path(self, artifact_id: str) -> Path:
        return self._artifacts / f"{_name_hash(artifact_id)}.json"

    def _commit_path(self, reservation_id: str) -> Path:
        return self._commits / f"{_name_hash(reservation_id)}.json"


class CurrentUserProjectDataKeyVault(ProjectDataKeyVault):
    """Per-project AES key files protected by Windows DPAPI CurrentUser."""

    def __init__(self, root: Path | str) -> None:
        self._root = _secure_root(root)
        self._keys = _child_directory(self._root, "keys")

    def load_or_create(self, project_id: str) -> ProjectDataKey:
        _required_text(project_id, "project_id")
        path = self._key_path(project_id)
        if path.is_file():
            return self._load_file(path, project_id)
        data_key = generate_data_key()
        context = _key_context(project_id)
        wrapped = wrap_data_key_current_user(data_key, context=context)
        key_reference = _key_reference(project_id)
        record = _canonical_json(
            {
                "key_reference": key_reference,
                "project_id": project_id,
                "schema_version": "project-data-key/v1",
                "wrapped": wrapped.to_dict(),
            }
        )
        if not _durable_create(path, record):
            return self._load_file(path, project_id)
        return ProjectDataKey(
            project_id=project_id,
            key_reference=key_reference,
            secret=SecretValue(data_key),
            wrapped=wrapped,
        )

    def load(self, project_id: str, key_reference: str) -> ProjectDataKey:
        _required_text(project_id, "project_id")
        _required_text(key_reference, "key_reference")
        key = self._load_file(self._key_path(project_id), project_id)
        if key.key_reference != key_reference:
            key.secret.clear()
            raise EvidenceProtectionError(
                "KEY_REFERENCE_MISMATCH",
                "project data key reference does not match",
            )
        return key

    def _load_file(self, path: Path, project_id: str) -> ProjectDataKey:
        if not path.is_file():
            raise EvidenceProtectionError(
                "PROJECT_DATA_KEY_NOT_FOUND",
                "project data key is not available",
            )
        value = _json_object(path.read_bytes(), "project data key")
        wrapped_value = _mapping(value.get("wrapped"), "wrapped project data key")
        if (
            value.get("schema_version") != "project-data-key/v1"
            or value.get("project_id") != project_id
            or value.get("key_reference") != _key_reference(project_id)
        ):
            raise EvidenceProtectionError(
                "PROJECT_DATA_KEY_INVALID",
                "project data key metadata is invalid",
            )
        try:
            wrapped = WrappedDataKey(
                scope=wrapped_value["scope"],
                protected_key_b64=wrapped_value["protected_key_b64"],
                context_sha256=wrapped_value["context_sha256"],
                description=wrapped_value["description"],
            )
            data_key = unwrap_data_key_current_user(
                wrapped,
                context=_key_context(project_id),
            )
        except (KeyError, TypeError, ValueError) as cause:
            raise EvidenceProtectionError(
                "PROJECT_DATA_KEY_INVALID",
                "project data key content is invalid",
            ) from cause
        return ProjectDataKey(
            project_id=project_id,
            key_reference=value["key_reference"],
            secret=SecretValue(data_key),
            wrapped=wrapped,
        )

    def _key_path(self, project_id: str) -> Path:
        return self._keys / f"{_name_hash(project_id)}.json"


class EvidenceProtectionService:
    def __init__(
        self,
        store: EvidenceProtectionStore,
        vault: ProjectDataKeyVault,
        audit_sink: AccessAuditSink,
        *,
        id_factory: Callable[[], str] = lambda: secrets.token_hex(16),
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, EvidenceProtectionStore):
            raise TypeError("store must implement EvidenceProtectionStore")
        if not isinstance(vault, ProjectDataKeyVault):
            raise TypeError("vault must implement ProjectDataKeyVault")
        if not isinstance(audit_sink, AccessAuditSink):
            raise TypeError("audit_sink must implement AccessAuditSink")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("evidence protection factories must be callable")
        self._store = store
        self._vault = vault
        self._audit_sink = audit_sink
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def protect(
        self,
        plaintext: bytes,
        *,
        project_id: str,
        artifact_id: str,
        schema_version: str,
        provenance_hash: str,
    ) -> ProtectedArtifact:
        if not isinstance(plaintext, bytes) or not plaintext:
            raise ValueError("secret artifact plaintext must be non-empty bytes")
        key = self._vault.load_or_create(project_id)
        try:
            reservation = self._store.reserve_nonce(key.key_reference)
            aad = ArtifactAad(
                project_id=project_id,
                artifact_id=artifact_id,
                schema_version=schema_version,
                classification=ArtifactClassification.SECRET_BEARING,
                provenance_hash=provenance_hash,
                key_reference=key.key_reference,
            )
            envelope = encrypt_secret_artifact(
                plaintext,
                data_key=key.secret.reveal_bytes(),
                aad=aad,
                nonce_reservation=reservation,
            )
            artifact = ProtectedArtifact(
                artifact_id=artifact_id,
                project_id=project_id,
                schema_version=schema_version,
                provenance_hash=provenance_hash,
                created_at_ns=self._clock_ns(),
                aad=aad,
                envelope=envelope,
            )
            self._store.commit_artifact(artifact, reservation)
            return artifact
        finally:
            key.secret.clear()

    def decrypt_for_access(
        self,
        artifact_id: str,
        grant: SecretAccessGrant,
        *,
        purpose: SecretAccessPurpose,
    ) -> bytes:
        if purpose not in {SecretAccessPurpose.DECRYPT, SecretAccessPurpose.VIEW}:
            raise ValueError("decrypt purpose must be EVIDENCE_DECRYPT or EVIDENCE_VIEW")
        artifact = self._store.load_artifact(artifact_id)
        try:
            self._require_grant(artifact, grant, purpose)
            key = self._vault.load(artifact.project_id, artifact.envelope.key_reference)
            try:
                plaintext = decrypt_secret_artifact(
                    artifact.envelope,
                    data_key=key.secret.reveal_bytes(),
                    aad=artifact.aad,
                )
            finally:
                key.secret.clear()
        except Exception as cause:
            self._audit(artifact, grant, purpose, "DENIED", _reason_code(cause))
            if isinstance(cause, EvidenceProtectionError):
                raise
            if isinstance(cause, ArtifactIntegrityError):
                raise EvidenceProtectionError(
                    "ARTIFACT_INTEGRITY_FAILED",
                    "protected artifact integrity verification failed",
                ) from cause
            raise EvidenceProtectionError(
                "SECRET_ACCESS_DENIED",
                "secret access was denied",
            ) from cause
        self._audit(artifact, grant, purpose, "ALLOWED", "ACCESS_GRANTED")
        return plaintext

    def export_ciphertext(
        self,
        artifact_id: str,
        grant: SecretAccessGrant,
    ) -> bytes:
        artifact = self._store.load_artifact(artifact_id)
        purpose = SecretAccessPurpose.EXPORT
        try:
            self._require_grant(artifact, grant, purpose)
            validate_secret_artifact_envelope(artifact.envelope, aad=artifact.aad)
        except Exception as cause:
            self._audit(artifact, grant, purpose, "DENIED", _reason_code(cause))
            if isinstance(cause, EvidenceProtectionError):
                raise
            raise EvidenceProtectionError(
                "SECRET_EXPORT_DENIED",
                "encrypted secret export was denied",
            ) from cause
        self._audit(artifact, grant, purpose, "ALLOWED", "ACCESS_GRANTED")
        return artifact.envelope.to_json_bytes()

    def _require_grant(
        self,
        artifact: ProtectedArtifact,
        grant: SecretAccessGrant,
        purpose: SecretAccessPurpose,
    ) -> None:
        if not isinstance(grant, SecretAccessGrant):
            raise TypeError("grant must be SecretAccessGrant")
        now_ns = self._clock_ns()
        if grant.artifact_id != artifact.artifact_id:
            raise EvidenceProtectionError(
                "GRANT_SCOPE_MISMATCH",
                "secret access grant does not match the artifact",
            )
        if grant.purpose is not purpose:
            raise EvidenceProtectionError(
                "GRANT_PURPOSE_MISMATCH",
                "secret access grant purpose does not match the operation",
            )
        if now_ns < grant.issued_at_ns or now_ns >= grant.expires_at_ns:
            raise EvidenceProtectionError(
                "GRANT_EXPIRED",
                "secret access grant is not active",
            )

    def _audit(
        self,
        artifact: ProtectedArtifact,
        grant: SecretAccessGrant,
        purpose: SecretAccessPurpose,
        outcome: str,
        reason_code: str,
    ) -> None:
        try:
            record = AccessAuditRecord(
                audit_id=self._id_factory(),
                grant_id=(grant.grant_id if isinstance(grant, SecretAccessGrant) else "invalid"),
                artifact_id=artifact.artifact_id,
                actor=(grant.actor if isinstance(grant, SecretAccessGrant) else "unknown"),
                purpose=purpose.value,
                outcome=outcome,
                reason_code=reason_code,
                timestamp_ns=self._clock_ns(),
            )
            self._audit_sink.append_access_audit(record)
        except Exception as cause:
            raise EvidenceProtectionError(
                "AUDIT_COMMIT_FAILED",
                "security audit could not be durably committed",
            ) from cause


def _secure_root(value: Path | str) -> Path:
    root = Path(value)
    if not root.is_absolute():
        raise ValueError("security storage root must be absolute")
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise ValueError("security storage root must be a directory")
    return root.resolve(strict=True)


def _child_directory(root: Path, name: str) -> Path:
    child = root / name
    child.mkdir(exist_ok=True)
    resolved = child.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as cause:
        raise ValueError("security storage directory escapes its root") from cause
    if not resolved.is_dir():
        raise ValueError("security storage child must be a directory")
    return resolved


def _durable_create(path: Path, content: bytes) -> bool:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return True


def _canonical_json(value: Mapping[str, object]) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as cause:
        raise EvidenceProtectionError(
            "SECURITY_RECORD_INVALID",
            "security record is not canonical JSON",
        ) from cause


def _json_object(content: bytes, label: str) -> dict[str, object]:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise EvidenceProtectionError(
            "SECURITY_RECORD_INVALID",
            f"{label} is invalid",
        ) from cause
    if not isinstance(value, dict):
        raise EvidenceProtectionError(
            "SECURITY_RECORD_INVALID",
            f"{label} must be an object",
        )
    return value


def _mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise EvidenceProtectionError(
            "SECURITY_RECORD_INVALID",
            f"{label} must be an object",
        )
    return value


def _name_hash(value: str) -> str:
    _required_text(value, "identity")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _key_reference(project_id: str) -> str:
    return f"vault://projects/{_name_hash(project_id)}/evidence-data-key/v1"


def _key_context(project_id: str) -> bytes:
    return b"netverify-project-data-key/v1\0" + project_id.encode("utf-8")


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} is required")
    return value


def _require_sha256(value: str, label: str) -> str:
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _reason_code(error: Exception) -> str:
    if isinstance(error, EvidenceProtectionError):
        return error.code
    if isinstance(error, ArtifactIntegrityError):
        return "ARTIFACT_INTEGRITY_FAILED"
    if isinstance(error, TypeError):
        return "GRANT_TYPE_INVALID"
    return "SECRET_ACCESS_DENIED"
