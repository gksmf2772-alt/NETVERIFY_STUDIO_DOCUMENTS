"""Encrypted-at-rest secret artifacts with a redacted repository projection."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from netverify.security import (
    REDACTED,
    ArtifactClassification,
    EvidenceProtectionService,
    EvidenceProtectionStore,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
)
from netverify.storage import (
    ArtifactIndexStore,
    ArtifactLinkRecord,
    ArtifactRecord,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .artifact_index import ArtifactLinkageCatalog, ArtifactLinkTarget

_HASH_CHARACTERS = frozenset("0123456789abcdef")
_PROJECTION_VERSION = "secret-artifact-projection/v1"


class SecretArtifactStorageError(RuntimeError):
    """Stable failure raised by the encrypted artifact storage boundary."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class StoreSecretArtifact:
    project_id: str
    run_id: str
    kind: str
    media_type: str
    schema_version: str
    provenance_hash: str
    secret: SecretValue
    linkage: tuple[ArtifactLinkTarget, ...] = ()

    def __post_init__(self) -> None:
        for label, value in (
            ("project_id", self.project_id),
            ("run_id", self.run_id),
            ("kind", self.kind),
            ("media_type", self.media_type),
            ("schema_version", self.schema_version),
        ):
            _required_text(value, label)
        _require_sha256(self.provenance_hash, "provenance_hash")
        if not isinstance(self.secret, SecretValue):
            raise TypeError("secret must be SecretValue")
        if not isinstance(self.linkage, tuple) or any(
            not isinstance(target, ArtifactLinkTarget) for target in self.linkage
        ):
            raise TypeError("linkage must contain ArtifactLinkTarget values")
        if len(set(self.linkage)) != len(self.linkage):
            raise ValueError("secret artifact linkage targets must be unique")


@dataclass(frozen=True, slots=True)
class SecretArtifactProjection:
    artifact_id: str
    run_id: str
    kind: str
    media_type: str
    schema_version: str
    ciphertext_sha256: str
    size_bytes: int
    classification: str = ArtifactClassification.SECRET_BEARING.value
    redaction_state: str = "ENCRYPTED"
    content: str = REDACTED
    projection_version: str = _PROJECTION_VERSION

    def __post_init__(self) -> None:
        for label, value in (
            ("artifact_id", self.artifact_id),
            ("run_id", self.run_id),
            ("kind", self.kind),
            ("media_type", self.media_type),
            ("schema_version", self.schema_version),
        ):
            _required_text(value, label)
        _require_sha256(self.ciphertext_sha256, "ciphertext_sha256")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int):
            raise TypeError("size_bytes must be an integer")
        if self.size_bytes < 1:
            raise ValueError("size_bytes must be positive")
        if (
            self.classification != ArtifactClassification.SECRET_BEARING.value
            or self.redaction_state != "ENCRYPTED"
            or self.content != REDACTED
            or self.projection_version != _PROJECTION_VERSION
        ):
            raise ValueError("secret artifact projection must remain redacted")

    def to_dict(self) -> dict[str, object]:
        return {
            "artifact_id": self.artifact_id,
            "ciphertext_sha256": self.ciphertext_sha256,
            "classification": self.classification,
            "content": self.content,
            "kind": self.kind,
            "media_type": self.media_type,
            "projection_version": self.projection_version,
            "redaction_state": self.redaction_state,
            "run_id": self.run_id,
            "schema_version": self.schema_version,
            "size_bytes": self.size_bytes,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> SecretArtifactProjection:
        expected = {
            "artifact_id",
            "ciphertext_sha256",
            "classification",
            "content",
            "kind",
            "media_type",
            "projection_version",
            "redaction_state",
            "run_id",
            "schema_version",
            "size_bytes",
        }
        if set(value) != expected:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PROJECTION_INVALID",
                "secret artifact query projection is invalid",
            )
        try:
            return cls(**dict(value))  # type: ignore[arg-type]
        except (TypeError, ValueError) as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PROJECTION_INVALID",
                "secret artifact query projection is invalid",
            ) from cause


@dataclass(frozen=True, slots=True)
class SecretArtifactRegistration:
    artifact: ArtifactRecord
    links: tuple[ArtifactLinkRecord, ...]
    projection: SecretArtifactProjection


class SecretArtifactStorageService:
    """Store ciphertext bytes and expose only a fixed redacted index projection."""

    def __init__(
        self,
        index_store: ArtifactIndexStore,
        protection_store: EvidenceProtectionStore,
        protection_service: EvidenceProtectionService,
        artifact_root: Path | str,
        *,
        linkage_catalog: ArtifactLinkageCatalog | None = None,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(index_store, ArtifactIndexStore):
            raise TypeError("index_store must implement ArtifactIndexStore")
        if not isinstance(protection_store, EvidenceProtectionStore):
            raise TypeError("protection_store must implement EvidenceProtectionStore")
        if not isinstance(protection_service, EvidenceProtectionService):
            raise TypeError("protection_service must be EvidenceProtectionService")
        if linkage_catalog is not None and not isinstance(linkage_catalog, ArtifactLinkageCatalog):
            raise TypeError("linkage_catalog must implement ArtifactLinkageCatalog")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("secret artifact factories must be callable")
        self._index_store = index_store
        self._protection_store = protection_store
        self._protection_service = protection_service
        self._artifact_root = _secure_root(artifact_root)
        self._linkage_catalog = linkage_catalog
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    @property
    def artifact_root(self) -> Path:
        return self._artifact_root

    def store_secret(self, command: StoreSecretArtifact) -> SecretArtifactRegistration:
        if not isinstance(command, StoreSecretArtifact):
            raise TypeError("command must be StoreSecretArtifact")
        self._require_linkage(command.linkage)
        artifact_id = self._id_factory()
        plaintext = command.secret.reveal_bytes()
        try:
            protected = self._protection_service.protect(
                plaintext,
                project_id=command.project_id,
                artifact_id=artifact_id,
                schema_version=command.schema_version,
                provenance_hash=command.provenance_hash,
            )
        finally:
            del plaintext
        try:
            ciphertext = base64.b64decode(
                protected.envelope.ciphertext_b64,
                validate=True,
            )
        except (ValueError, TypeError) as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_ENVELOPE_INVALID",
                "protected artifact ciphertext encoding is invalid",
            ) from cause
        ciphertext_sha256 = hashlib.sha256(ciphertext).hexdigest()
        if not ciphertext or ciphertext_sha256 != protected.envelope.ciphertext_sha256:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_ENVELOPE_INVALID",
                "protected artifact ciphertext integrity is invalid",
            )
        relative_path = _content_path(ciphertext_sha256)
        self._commit_ciphertext(relative_path, ciphertext, ciphertext_sha256)
        projection = SecretArtifactProjection(
            artifact_id=artifact_id,
            run_id=command.run_id,
            kind=command.kind,
            media_type=command.media_type,
            schema_version=command.schema_version,
            ciphertext_sha256=ciphertext_sha256,
            size_bytes=len(ciphertext),
        )
        record = ArtifactRecord(
            id=artifact_id,
            kind=command.kind,
            path=relative_path,
            media_type=command.media_type,
            schema_version=command.schema_version,
            size_bytes=len(ciphertext),
            hash_kind="CIPHERTEXT",
            content_sha256=ciphertext_sha256,
            classification=ArtifactClassification.SECRET_BEARING.value,
            encryption_json=canonical_json(
                {
                    "aad_sha256": protected.envelope.aad_sha256,
                    "algorithm": protected.envelope.algorithm,
                    "ciphertext_sha256": ciphertext_sha256,
                    "key_reference_sha256": hashlib.sha256(
                        protected.envelope.key_reference.encode("utf-8")
                    ).hexdigest(),
                    "nonce_reservation_id": protected.envelope.nonce_reservation_id,
                    "project_id_sha256": hashlib.sha256(
                        command.project_id.encode("utf-8")
                    ).hexdigest(),
                    "tag_sha256": protected.envelope.tag_sha256,
                }
            ),
            redaction_state="ENCRYPTED",
            provenance_json=canonical_json(
                {
                    "provenance_sha256": command.provenance_hash,
                    "query_projection": projection.to_dict(),
                }
            ),
            state="COMMITTED",
            created_at_ns=self._clock_ns(),
        )
        links = self._links(artifact_id, command.run_id, command.linkage)
        try:
            self._index_store.add_artifact_index(record, links)
        except RepositoryError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INDEX_REJECTED",
                "encrypted artifact index was rejected",
            ) from cause
        return SecretArtifactRegistration(record, links, projection)

    def get_redacted(self, artifact_id: str) -> SecretArtifactProjection | None:
        try:
            record = self._index_store.get_artifact(artifact_id)
        except RepositoryError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_QUERY_FAILED",
                "secret artifact query failed",
            ) from cause
        return None if record is None else self._projection_from_record(record)

    def list_redacted(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[SecretArtifactProjection, ...]:
        try:
            records = self._index_store.list_artifacts(
                run_id,
                after_id=after_id,
                limit=limit,
            )
        except RepositoryError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_QUERY_FAILED",
                "secret artifact query failed",
            ) from cause
        return tuple(
            self._projection_from_record(record)
            for record in records
            if record.classification == ArtifactClassification.SECRET_BEARING.value
        )

    def decrypt_for_access(
        self,
        artifact_id: str,
        grant: SecretAccessGrant,
        *,
        purpose: SecretAccessPurpose,
    ) -> bytes:
        record = self._required_record(artifact_id)
        ciphertext = self._read_ciphertext(record.path)
        if (
            len(ciphertext) != record.size_bytes
            or hashlib.sha256(ciphertext).hexdigest() != record.content_sha256
        ):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INTEGRITY_FAILED",
                "encrypted artifact content does not match its index",
            )
        protected = self._protection_store.load_artifact(artifact_id)
        try:
            encryption = json.loads(record.encryption_json or "")
        except json.JSONDecodeError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INTEGRITY_FAILED",
                "encrypted artifact metadata is invalid",
            ) from cause
        if not isinstance(encryption, dict):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INTEGRITY_FAILED",
                "encrypted artifact metadata is invalid",
            )
        try:
            protected_ciphertext = base64.b64decode(
                protected.envelope.ciphertext_b64,
                validate=True,
            )
        except (ValueError, TypeError) as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INTEGRITY_FAILED",
                "encrypted artifact envelope is invalid",
            ) from cause
        if (
            protected_ciphertext != ciphertext
            or protected.envelope.ciphertext_sha256 != record.content_sha256
            or encryption.get("algorithm") != protected.envelope.algorithm
            or encryption.get("aad_sha256") != protected.envelope.aad_sha256
            or encryption.get("tag_sha256") != protected.envelope.tag_sha256
            or encryption.get("project_id_sha256")
            != hashlib.sha256(protected.project_id.encode("utf-8")).hexdigest()
            or encryption.get("key_reference_sha256")
            != hashlib.sha256(protected.envelope.key_reference.encode("utf-8")).hexdigest()
        ):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INTEGRITY_FAILED",
                "encrypted artifact envelope does not match its index",
            )
        return self._protection_service.decrypt_for_access(
            artifact_id,
            grant,
            purpose=purpose,
        )

    def _required_record(self, artifact_id: str) -> ArtifactRecord:
        try:
            record = self._index_store.get_artifact(artifact_id)
        except RepositoryError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_QUERY_FAILED",
                "secret artifact query failed",
            ) from cause
        if record is None:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_NOT_FOUND",
                "secret artifact does not exist",
            )
        if (
            record.classification != ArtifactClassification.SECRET_BEARING.value
            or record.hash_kind != "CIPHERTEXT"
            or record.redaction_state != "ENCRYPTED"
        ):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_INDEX_INVALID",
                "artifact index does not describe encrypted secret content",
            )
        return record

    def _projection_from_record(self, record: ArtifactRecord) -> SecretArtifactProjection:
        self._required_record(record.id)
        try:
            provenance = json.loads(record.provenance_json)
            if not isinstance(provenance, dict) or set(provenance) != {
                "provenance_sha256",
                "query_projection",
            }:
                raise TypeError
            _require_sha256(provenance["provenance_sha256"], "provenance_sha256")
            projection_value = provenance["query_projection"]
            if not isinstance(projection_value, dict):
                raise TypeError
            projection = SecretArtifactProjection.from_mapping(projection_value)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PROJECTION_INVALID",
                "secret artifact query projection is invalid",
            ) from cause
        if (
            projection.artifact_id != record.id
            or projection.kind != record.kind
            or projection.media_type != record.media_type
            or projection.schema_version != record.schema_version
            or projection.ciphertext_sha256 != record.content_sha256
            or projection.size_bytes != record.size_bytes
        ):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PROJECTION_INVALID",
                "secret artifact query projection does not match its index",
            )
        try:
            owner_links = tuple(
                link
                for link in self._index_store.list_artifact_links(record.id)
                if link.owner_kind == "RUN" and link.relation == "OWNER"
            )
        except RepositoryError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_QUERY_FAILED",
                "secret artifact ownership query failed",
            ) from cause
        if len(owner_links) != 1 or owner_links[0].owner_id != projection.run_id:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PROJECTION_INVALID",
                "secret artifact query projection does not match its owner",
            )
        return projection

    def _require_linkage(self, linkage: tuple[ArtifactLinkTarget, ...]) -> None:
        if not linkage:
            return
        if self._linkage_catalog is None:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_LINKAGE_UNAVAILABLE",
                "artifact linkage requires a linkage catalog",
            )
        for target in linkage:
            if not self._linkage_catalog.has_segment(target.segment_id):
                raise SecretArtifactStorageError(
                    "SECRET_ARTIFACT_SEGMENT_ORPHAN",
                    "secret artifact references a missing segment",
                )
            if target.row_id is not None and not self._linkage_catalog.has_row(
                target.segment_id,
                target.row_id,
            ):
                raise SecretArtifactStorageError(
                    "SECRET_ARTIFACT_ROW_DANGLING",
                    "secret artifact references a missing segment row",
                )

    def _commit_ciphertext(
        self,
        relative_path: str,
        ciphertext: bytes,
        expected_sha256: str,
    ) -> None:
        target = self._resolve_content_path(relative_path, create_parent=True)
        if target.exists():
            existing = target.read_bytes()
            if existing == ciphertext:
                return
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_CONTENT_CONFLICT",
                "content-addressed encrypted artifact path is occupied",
            )
        partial = target.with_name(f".{target.name}.{secrets.token_hex(8)}.partial")
        try:
            with partial.open("xb") as stream:
                stream.write(ciphertext)
                stream.flush()
                os.fsync(stream.fileno())
            if hashlib.sha256(partial.read_bytes()).hexdigest() != expected_sha256:
                raise SecretArtifactStorageError(
                    "SECRET_ARTIFACT_WRITE_FAILED",
                    "encrypted artifact staging hash does not match",
                )
            os.replace(partial, target)
        finally:
            try:
                partial.unlink()
            except FileNotFoundError:
                pass

    def _read_ciphertext(self, relative_path: str) -> bytes:
        target = self._resolve_content_path(relative_path, create_parent=False)
        try:
            content = target.read_bytes()
        except OSError as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_CONTENT_UNAVAILABLE",
                "encrypted artifact content is unavailable",
            ) from cause
        if not content:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_CONTENT_UNAVAILABLE",
                "encrypted artifact content is unavailable",
            )
        return content

    def _resolve_content_path(self, relative_path: str, *, create_parent: bool) -> Path:
        path = PurePosixPath(relative_path)
        if (
            path.is_absolute()
            or path.as_posix() != relative_path
            or any(part in {"", ".", ".."} for part in path.parts)
        ):
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PATH_INVALID",
                "encrypted artifact path is invalid",
            )
        target = self._artifact_root.joinpath(*path.parts)
        if create_parent:
            target.parent.mkdir(parents=True, exist_ok=True)
        try:
            resolved_parent = target.parent.resolve(strict=True)
            resolved_parent.relative_to(self._artifact_root)
        except (OSError, ValueError) as cause:
            raise SecretArtifactStorageError(
                "SECRET_ARTIFACT_PATH_INVALID",
                "encrypted artifact path escapes its storage root",
            ) from cause
        return resolved_parent / target.name

    @staticmethod
    def _links(
        artifact_id: str,
        run_id: str,
        linkage: tuple[ArtifactLinkTarget, ...],
    ) -> tuple[ArtifactLinkRecord, ...]:
        return (
            ArtifactLinkRecord(artifact_id, "RUN", run_id, "OWNER"),
            *(
                ArtifactLinkRecord(
                    artifact_id,
                    "RUN",
                    run_id,
                    "SOURCE_ROW" if target.row_id is not None else "SOURCE_SEGMENT",
                    target.segment_id,
                    target.row_id,
                )
                for target in linkage
            ),
        )


def _secure_root(value: Path | str) -> Path:
    root = Path(value)
    if not root.is_absolute():
        raise ValueError("artifact storage root must be absolute")
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise ValueError("artifact storage root must be a directory")
    return root.resolve(strict=True)


def _content_path(ciphertext_sha256: str) -> str:
    _require_sha256(ciphertext_sha256, "ciphertext_sha256")
    return f"secret/sha256/{ciphertext_sha256[:2]}/{ciphertext_sha256[2:4]}/{ciphertext_sha256}.bin"


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be non-empty text")
    return value


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARACTERS for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    return value
