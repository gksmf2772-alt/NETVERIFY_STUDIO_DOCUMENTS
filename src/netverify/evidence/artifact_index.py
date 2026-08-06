"""Durable artifact provenance index with exact-byte and linkage verification."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol, runtime_checkable

from netverify.security import ArtifactClassification
from netverify.storage import (
    ArtifactIndexStore,
    ArtifactLinkRecord,
    ArtifactRecord,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

_CHUNK_SIZE = 1024 * 1024
_HASH_CHARACTERS = frozenset("0123456789abcdef")


class ArtifactHashKind(str, Enum):
    PLAINTEXT = "PLAINTEXT"
    CIPHERTEXT = "CIPHERTEXT"


class ArtifactRedactionState(str, Enum):
    NONE = "NONE"
    REDACTED = "REDACTED"
    ENCRYPTED = "ENCRYPTED"


@dataclass(frozen=True, slots=True)
class ArtifactLinkTarget:
    segment_id: str
    row_id: str | None = None

    def __post_init__(self) -> None:
        _required_text(self.segment_id, "segment_id")
        if self.row_id is not None:
            _required_text(self.row_id, "row_id")


@dataclass(frozen=True, slots=True)
class RegisterArtifact:
    run_id: str
    kind: str
    path: str
    media_type: str
    schema_version: str
    expected_size_bytes: int
    expected_sha256: str
    hash_kind: ArtifactHashKind
    classification: ArtifactClassification
    redaction_state: ArtifactRedactionState
    provenance: Mapping[str, object]
    linkage: tuple[ArtifactLinkTarget, ...] = ()
    encryption: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        for label, value in (
            ("run_id", self.run_id),
            ("kind", self.kind),
            ("path", self.path),
            ("media_type", self.media_type),
            ("schema_version", self.schema_version),
        ):
            _required_text(value, label)
        _safe_path(self.path)
        if (
            isinstance(self.expected_size_bytes, bool)
            or not isinstance(self.expected_size_bytes, int)
            or self.expected_size_bytes < 1
        ):
            raise ValueError("expected_size_bytes must be a positive integer")
        _require_hash(self.expected_sha256, "expected_sha256")
        if not isinstance(self.hash_kind, ArtifactHashKind):
            raise TypeError("hash_kind must be ArtifactHashKind")
        if not isinstance(self.classification, ArtifactClassification):
            raise TypeError("classification must be ArtifactClassification")
        if not isinstance(self.redaction_state, ArtifactRedactionState):
            raise TypeError("redaction_state must be ArtifactRedactionState")
        if not isinstance(self.provenance, Mapping) or not self.provenance:
            raise ValueError("provenance must be a non-empty mapping")
        _service_json(dict(self.provenance))
        if not isinstance(self.linkage, tuple) or any(
            not isinstance(target, ArtifactLinkTarget) for target in self.linkage
        ):
            raise TypeError("linkage must contain ArtifactLinkTarget values")
        if len(set(self.linkage)) != len(self.linkage):
            raise ValueError("artifact linkage targets must be unique")
        if self.classification is ArtifactClassification.SECRET_BEARING:
            if (
                self.hash_kind is not ArtifactHashKind.CIPHERTEXT
                or self.redaction_state is not ArtifactRedactionState.ENCRYPTED
                or not isinstance(self.encryption, Mapping)
                or not self.encryption
            ):
                raise ValueError("SECRET_BEARING artifact metadata must be ciphertext-only")
            _service_json(dict(self.encryption))
        elif (
            self.hash_kind is not ArtifactHashKind.PLAINTEXT
            or self.redaction_state is ArtifactRedactionState.ENCRYPTED
            or self.encryption is not None
        ):
            raise ValueError("non-secret artifact metadata cannot claim encryption")


@dataclass(frozen=True, slots=True)
class ArtifactRegistration:
    artifact: ArtifactRecord
    links: tuple[ArtifactLinkRecord, ...]


@dataclass(frozen=True, slots=True)
class ArtifactIndexVerification:
    artifact: ArtifactRecord
    valid: bool
    issues: tuple[str, ...]


class ArtifactIndexError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@runtime_checkable
class ArtifactContentSource(Protocol):
    def open_binary(self, relative_path: str) -> AbstractContextManager[BinaryIO]: ...


@runtime_checkable
class ArtifactLinkageCatalog(Protocol):
    def has_segment(self, segment_id: str) -> bool: ...

    def has_row(self, segment_id: str, row_id: str) -> bool: ...


class FilesystemArtifactContentSource:
    """Read artifact bytes only from one resolved local artifact root."""

    def __init__(self, root: Path | str) -> None:
        candidate = Path(root)
        if not candidate.is_absolute() or not candidate.is_dir():
            raise ValueError("artifact root must be an existing absolute directory")
        self._root = candidate.resolve(strict=True)

    def open_binary(self, relative_path: str) -> AbstractContextManager[BinaryIO]:
        safe_path = _safe_path(relative_path)
        try:
            resolved = (self._root / Path(*PurePosixPath(safe_path).parts)).resolve(strict=True)
            resolved.relative_to(self._root)
        except (OSError, ValueError) as cause:
            raise ArtifactIndexError(
                "ARTIFACT_CONTENT_UNAVAILABLE",
                "artifact content is unavailable",
            ) from cause
        if not resolved.is_file():
            raise ArtifactIndexError(
                "ARTIFACT_CONTENT_UNAVAILABLE",
                "artifact content is unavailable",
            )
        return resolved.open("rb")


class RepositoryArtifactIndexService:
    def __init__(
        self,
        store: ArtifactIndexStore,
        content_source: ArtifactContentSource,
        linkage_catalog: ArtifactLinkageCatalog,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, ArtifactIndexStore):
            raise TypeError("store must implement ArtifactIndexStore")
        if not isinstance(content_source, ArtifactContentSource):
            raise TypeError("content_source must implement ArtifactContentSource")
        if not isinstance(linkage_catalog, ArtifactLinkageCatalog):
            raise TypeError("linkage_catalog must implement ArtifactLinkageCatalog")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("artifact index factories must be callable")
        self._store = store
        self._content_source = content_source
        self._linkage_catalog = linkage_catalog
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def register_artifact(self, command: RegisterArtifact) -> ArtifactRegistration:
        if not isinstance(command, RegisterArtifact):
            raise TypeError("command must be RegisterArtifact")
        self._require_linkage(command.linkage)
        size_bytes, content_sha256 = self._measure(command.path)
        if size_bytes != command.expected_size_bytes:
            raise ArtifactIndexError(
                "ARTIFACT_SIZE_MISMATCH",
                "artifact size does not match the exact content bytes",
            )
        if content_sha256 != command.expected_sha256:
            raise ArtifactIndexError(
                "ARTIFACT_HASH_MISMATCH",
                "artifact hash does not match the exact content bytes",
            )
        artifact_id = self._id_factory()
        record = ArtifactRecord(
            id=artifact_id,
            kind=command.kind,
            path=command.path,
            media_type=command.media_type,
            schema_version=command.schema_version,
            size_bytes=size_bytes,
            hash_kind=command.hash_kind.value,
            content_sha256=content_sha256,
            classification=command.classification.value,
            encryption_json=(
                None if command.encryption is None else _service_json(dict(command.encryption))
            ),
            redaction_state=command.redaction_state.value,
            provenance_json=_service_json(dict(command.provenance)),
            state="COMMITTED",
            created_at_ns=self._clock_ns(),
        )
        links = (
            ArtifactLinkRecord(
                artifact_id=artifact_id,
                owner_kind="RUN",
                owner_id=command.run_id,
                relation="OWNER",
            ),
            *(
                ArtifactLinkRecord(
                    artifact_id=artifact_id,
                    owner_kind="RUN",
                    owner_id=command.run_id,
                    relation=("SOURCE_ROW" if target.row_id is not None else "SOURCE_SEGMENT"),
                    segment_id=target.segment_id,
                    row_id=target.row_id,
                )
                for target in command.linkage
            ),
        )
        self._mutate(lambda: self._store.add_artifact_index(record, links))
        return ArtifactRegistration(artifact=record, links=links)

    def get_artifact(self, artifact_id: str) -> ArtifactRecord | None:
        return self._read(lambda: self._store.get_artifact(artifact_id))

    def list_artifacts(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ArtifactRecord, ...]:
        return self._read(
            lambda: self._store.list_artifacts(run_id, after_id=after_id, limit=limit)
        )

    def verify_artifact(self, artifact_id: str) -> ArtifactIndexVerification:
        record = self.get_artifact(artifact_id)
        if record is None:
            raise ArtifactIndexError("ARTIFACT_NOT_FOUND", "artifact index record does not exist")
        issues: list[str] = []
        try:
            size_bytes, content_sha256 = self._measure(record.path)
        except ArtifactIndexError:
            issues.append("ARTIFACT_CONTENT_UNAVAILABLE")
        else:
            if size_bytes != record.size_bytes:
                issues.append("ARTIFACT_SIZE_MISMATCH")
            if content_sha256 != record.content_sha256:
                issues.append("ARTIFACT_HASH_MISMATCH")
        links = self._read(lambda: self._store.list_artifact_links(record.id))
        if not any(link.relation == "OWNER" and link.owner_kind == "RUN" for link in links):
            issues.append("ARTIFACT_OWNER_ORPHAN")
        for link in links:
            if link.segment_id is None:
                continue
            if not self._linkage_catalog.has_segment(link.segment_id):
                issues.append("ARTIFACT_SEGMENT_ORPHAN")
            elif link.row_id is not None and not self._linkage_catalog.has_row(
                link.segment_id,
                link.row_id,
            ):
                issues.append("ARTIFACT_ROW_DANGLING")
        return ArtifactIndexVerification(
            artifact=record,
            valid=not issues,
            issues=tuple(dict.fromkeys(issues)),
        )

    def _require_linkage(self, linkage: tuple[ArtifactLinkTarget, ...]) -> None:
        for target in linkage:
            if not self._linkage_catalog.has_segment(target.segment_id):
                raise ArtifactIndexError(
                    "ARTIFACT_SEGMENT_ORPHAN",
                    "artifact references a missing segment",
                )
            if target.row_id is not None and not self._linkage_catalog.has_row(
                target.segment_id,
                target.row_id,
            ):
                raise ArtifactIndexError(
                    "ARTIFACT_ROW_DANGLING",
                    "artifact references a missing segment row",
                )

    def _measure(self, relative_path: str) -> tuple[int, str]:
        digest = hashlib.sha256()
        size = 0
        try:
            with self._content_source.open_binary(relative_path) as stream:
                while True:
                    chunk = stream.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    if not isinstance(chunk, bytes):
                        raise ArtifactIndexError(
                            "ARTIFACT_CONTENT_INVALID",
                            "artifact content source did not return bytes",
                        )
                    size += len(chunk)
                    digest.update(chunk)
        except ArtifactIndexError:
            raise
        except OSError as cause:
            raise ArtifactIndexError(
                "ARTIFACT_CONTENT_UNAVAILABLE",
                "artifact content is unavailable",
            ) from cause
        if size < 1:
            raise ArtifactIndexError(
                "ARTIFACT_CONTENT_INVALID",
                "artifact content cannot be empty",
            )
        return size, digest.hexdigest()

    def _read[T](self, operation: Callable[[], T]) -> T:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause

    def _mutate(self, operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause


def _translate_repository_error(cause: RepositoryError) -> ArtifactIndexError:
    mapping = {
        "REPOSITORY_CONFLICT": ("ARTIFACT_CONFLICT", "artifact index already exists"),
        "REPOSITORY_REFERENCE_INVALID": (
            "ARTIFACT_OWNER_ORPHAN",
            "artifact owner does not exist",
        ),
    }
    code, message = mapping.get(
        cause.code,
        ("ARTIFACT_INDEX_INVALID", "artifact index mutation was rejected"),
    )
    return ArtifactIndexError(code, message, cause_code=cause.code)


def _service_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise ValueError("artifact metadata must be canonical JSON-compatible data") from cause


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
