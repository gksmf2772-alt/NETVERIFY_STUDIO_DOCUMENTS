"""Deterministic, hash-verified workspace export and clean import."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import zipfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

_BUFFER_SIZE = 1024 * 1024
_FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_FORMAT_VERSION = "netverify-workspace-package/v1"
_MANIFEST_NAME = "workspace-package-manifest.json"
_HASH_CHARACTERS = frozenset("0123456789abcdef")
_SQLITE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})
_EPHEMERAL_SUFFIXES = ("-journal", "-shm", "-wal", ".lock", ".partial")


class WorkspacePortabilityError(RuntimeError):
    """Stable, non-secret portability boundary failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class WorkspacePackageEntry:
    path: str
    size_bytes: int
    sha256: str
    kind: str
    sqlite_schema_version: int | None = None

    def __post_init__(self) -> None:
        _safe_relative_path(self.path)
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int):
            raise TypeError("package entry size_bytes must be an integer")
        if self.size_bytes < 0:
            raise ValueError("package entry size_bytes must be non-negative")
        _require_sha256(self.sha256, "package entry sha256")
        if self.kind not in {"file", "sqlite"}:
            raise ValueError("package entry kind is invalid")
        if self.kind == "sqlite":
            if (
                isinstance(self.sqlite_schema_version, bool)
                or not isinstance(self.sqlite_schema_version, int)
                or self.sqlite_schema_version < 0
            ):
                raise ValueError("SQLite package entry requires a user version")
        elif self.sqlite_schema_version is not None:
            raise ValueError("regular package entry cannot declare a SQLite version")

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "kind": self.kind,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }
        if self.sqlite_schema_version is not None:
            value["sqlite_schema_version"] = self.sqlite_schema_version
        return value

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> WorkspacePackageEntry:
        expected = {"kind", "path", "sha256", "size_bytes"}
        if value.get("kind") == "sqlite":
            expected.add("sqlite_schema_version")
        if set(value) != expected:
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package entry fields are invalid",
            )
        try:
            return cls(**dict(value))  # type: ignore[arg-type]
        except (TypeError, ValueError) as cause:
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package entry is invalid",
            ) from cause


@dataclass(frozen=True, slots=True)
class WorkspacePackageManifest:
    repository_path: str
    repository_schema_version: int
    entries: tuple[WorkspacePackageEntry, ...]
    manifest_sha256: str
    format_version: str = _FORMAT_VERSION

    def __post_init__(self) -> None:
        _safe_relative_path(self.repository_path)
        if (
            isinstance(self.repository_schema_version, bool)
            or not isinstance(self.repository_schema_version, int)
            or self.repository_schema_version < 1
        ):
            raise ValueError("repository_schema_version must be positive")
        if not isinstance(self.entries, tuple) or not self.entries:
            raise ValueError("workspace package must contain files")
        if any(not isinstance(entry, WorkspacePackageEntry) for entry in self.entries):
            raise TypeError("workspace package entries are invalid")
        paths = tuple(entry.path for entry in self.entries)
        if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
            raise ValueError("workspace package paths must be unique and sorted")
        repository = tuple(entry for entry in self.entries if entry.path == self.repository_path)
        if (
            len(repository) != 1
            or repository[0].kind != "sqlite"
            or repository[0].sqlite_schema_version != self.repository_schema_version
        ):
            raise ValueError("workspace package repository binding is invalid")
        if self.format_version != _FORMAT_VERSION:
            raise ValueError("workspace package format is unsupported")
        _require_sha256(self.manifest_sha256, "manifest_sha256")
        if self.manifest_sha256 != _manifest_hash(self.body_dict()):
            raise ValueError("workspace package manifest hash does not match")

    def body_dict(self) -> dict[str, object]:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "format_version": self.format_version,
            "repository_path": self.repository_path,
            "repository_schema_version": self.repository_schema_version,
        }

    def to_dict(self) -> dict[str, object]:
        return {**self.body_dict(), "manifest_sha256": self.manifest_sha256}

    def to_json_bytes(self) -> bytes:
        return _canonical_json(self.to_dict())

    @classmethod
    def create(
        cls,
        *,
        repository_path: str,
        repository_schema_version: int,
        entries: tuple[WorkspacePackageEntry, ...],
    ) -> WorkspacePackageManifest:
        body = {
            "entries": [entry.to_dict() for entry in entries],
            "format_version": _FORMAT_VERSION,
            "repository_path": repository_path,
            "repository_schema_version": repository_schema_version,
        }
        return cls(
            repository_path=repository_path,
            repository_schema_version=repository_schema_version,
            entries=entries,
            manifest_sha256=_manifest_hash(body),
        )

    @classmethod
    def from_json_bytes(cls, content: bytes) -> WorkspacePackageManifest:
        try:
            value = json.loads(content)
        except (UnicodeDecodeError, json.JSONDecodeError) as cause:
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package manifest is invalid",
            ) from cause
        if not isinstance(value, dict) or set(value) != {
            "entries",
            "format_version",
            "manifest_sha256",
            "repository_path",
            "repository_schema_version",
        }:
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package manifest fields are invalid",
            )
        entries_value = value.get("entries")
        if not isinstance(entries_value, list):
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package entry list is invalid",
            )
        entries = tuple(
            WorkspacePackageEntry.from_mapping(entry)
            if isinstance(entry, dict)
            else _invalid_entry()
            for entry in entries_value
        )
        try:
            return cls(
                repository_path=value["repository_path"],
                repository_schema_version=value["repository_schema_version"],
                entries=entries,
                manifest_sha256=value["manifest_sha256"],
                format_version=value["format_version"],
            )
        except (TypeError, ValueError) as cause:
            raise WorkspacePortabilityError(
                "PORTABILITY_MANIFEST_INVALID",
                "workspace package manifest is invalid",
            ) from cause


@dataclass(frozen=True, slots=True)
class WorkspaceExportResult:
    package_path: Path
    package_sha256: str
    package_size_bytes: int
    manifest: WorkspacePackageManifest


@dataclass(frozen=True, slots=True)
class WorkspaceDryRunResult:
    package_sha256: str
    package_size_bytes: int
    repository_schema_version: int
    file_count: int
    identity_count: int


@dataclass(frozen=True, slots=True)
class WorkspaceImportResult:
    destination_root: Path
    package_sha256: str
    file_count: int
    identity_count: int


@dataclass(frozen=True, slots=True)
class _Inspection:
    manifest: WorkspacePackageManifest
    package_sha256: str
    package_size_bytes: int
    identities: Mapping[str, frozenset[tuple[str, tuple[object, ...]]]]

    @property
    def identity_count(self) -> int:
        return sum(len(values) for values in self.identities.values())


class WorkspacePortabilityService:
    """Export a closed workspace and import it only into a clean destination."""

    def __init__(
        self,
        *,
        repository_path: str = "workspace.sqlite3",
        repository_schema_version: int = 9,
        max_files: int = 10_000,
        max_total_bytes: int = 50 * 1024 * 1024 * 1024,
    ) -> None:
        _safe_relative_path(repository_path)
        if (
            isinstance(repository_schema_version, bool)
            or not isinstance(repository_schema_version, int)
            or repository_schema_version < 1
        ):
            raise ValueError("repository_schema_version must be positive")
        for label, value in (("max_files", max_files), ("max_total_bytes", max_total_bytes)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{label} must be positive")
        self._repository_path = repository_path
        self._repository_schema_version = repository_schema_version
        self._max_files = max_files
        self._max_total_bytes = max_total_bytes

    def export_workspace(
        self,
        source_root: Path | str,
        package_path: Path | str,
    ) -> WorkspaceExportResult:
        source = _existing_absolute_directory(source_root, "source workspace")
        package = _absolute_file_path(package_path, "package path")
        try:
            package.relative_to(source)
        except ValueError:
            pass
        else:
            raise ValueError("workspace package must be outside the source workspace")
        package.parent.mkdir(parents=True, exist_ok=True)
        partial = package.with_name(f".{package.name}.partial")
        if partial.exists():
            raise WorkspacePortabilityError(
                "PORTABILITY_EXPORT_BUSY",
                "workspace package partial already exists",
            )
        with tempfile.TemporaryDirectory(
            prefix="netverify-portability-export-",
            dir=package.parent,
        ) as temporary:
            staged_root = Path(temporary).resolve() / "workspace"
            staged_root.mkdir()
            entries = self._stage_workspace(source, staged_root)
            repository_entry = next(
                (entry for entry in entries if entry.path == self._repository_path),
                None,
            )
            if repository_entry is None:
                raise WorkspacePortabilityError(
                    "PORTABILITY_REPOSITORY_MISSING",
                    "source workspace repository is missing",
                )
            if repository_entry.sqlite_schema_version != self._repository_schema_version:
                raise WorkspacePortabilityError(
                    "PORTABILITY_SCHEMA_INCOMPATIBLE",
                    "source workspace repository schema is incompatible",
                )
            manifest = WorkspacePackageManifest.create(
                repository_path=self._repository_path,
                repository_schema_version=self._repository_schema_version,
                entries=entries,
            )
            try:
                with zipfile.ZipFile(
                    partial,
                    "x",
                    compression=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                    allowZip64=True,
                ) as archive:
                    archive.writestr(_zip_info(_MANIFEST_NAME), manifest.to_json_bytes())
                    for entry in entries:
                        source_path = _contained_path(staged_root, entry.path)
                        with (
                            source_path.open("rb") as reader,
                            archive.open(
                                _zip_info(entry.path),
                                "w",
                                force_zip64=True,
                            ) as writer,
                        ):
                            shutil.copyfileobj(reader, writer, _BUFFER_SIZE)
                _fsync_file(partial)
                os.replace(partial, package)
            except Exception:
                try:
                    partial.unlink()
                except FileNotFoundError:
                    pass
                raise
        package_sha256, package_size = _hash_and_size(package)
        return WorkspaceExportResult(
            package_path=package,
            package_sha256=package_sha256,
            package_size_bytes=package_size,
            manifest=manifest,
        )

    def dry_run_import(
        self,
        package_path: Path | str,
        destination_root: Path | str,
    ) -> WorkspaceDryRunResult:
        package = _existing_absolute_file(package_path, "workspace package")
        destination = _absolute_directory_path(destination_root, "destination workspace")
        inspection = self._inspect_package(package)
        self._validate_destination(destination, inspection)
        return WorkspaceDryRunResult(
            package_sha256=inspection.package_sha256,
            package_size_bytes=inspection.package_size_bytes,
            repository_schema_version=inspection.manifest.repository_schema_version,
            file_count=len(inspection.manifest.entries),
            identity_count=inspection.identity_count,
        )

    def import_workspace(
        self,
        package_path: Path | str,
        destination_root: Path | str,
    ) -> WorkspaceImportResult:
        package = _existing_absolute_file(package_path, "workspace package")
        destination = _absolute_directory_path(destination_root, "destination workspace")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="netverify-portability-import-",
            dir=destination.parent,
        ) as temporary:
            stage_root = Path(temporary).resolve()
            sealed_package = stage_root / "package.zip"
            _copy_file(package, sealed_package)
            inspection = self._inspect_package(sealed_package)
            if inspection.package_sha256 != _hash_and_size(package)[0]:
                raise WorkspacePortabilityError(
                    "PORTABILITY_PACKAGE_CHANGED",
                    "workspace package changed while import was starting",
                )
            self._validate_destination(destination, inspection)
            payload_root = stage_root / "payload"
            payload_root.mkdir()
            self._extract_payload(sealed_package, inspection.manifest, payload_root)
            self._validate_staged_payload(payload_root, inspection.manifest)
            self._validate_destination(destination, inspection)
            destination.mkdir(parents=True, exist_ok=True)
            for entry in inspection.manifest.entries:
                source = _contained_path(payload_root, entry.path)
                target = _contained_path(destination, entry.path, strict_root=False)
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() and entry.kind != "sqlite":
                    raise WorkspacePortabilityError(
                        "PORTABILITY_DESTINATION_CHANGED",
                        "destination changed after import preflight",
                    )
                os.replace(source, target)
        return WorkspaceImportResult(
            destination_root=destination.resolve(strict=True),
            package_sha256=inspection.package_sha256,
            file_count=len(inspection.manifest.entries),
            identity_count=inspection.identity_count,
        )

    def _stage_workspace(
        self,
        source_root: Path,
        staged_root: Path,
    ) -> tuple[WorkspacePackageEntry, ...]:
        source_files = tuple(self._source_files(source_root))
        if len(source_files) > self._max_files:
            raise WorkspacePortabilityError(
                "PORTABILITY_FILE_LIMIT",
                "source workspace contains too many files",
            )
        entries: list[WorkspacePackageEntry] = []
        total_bytes = 0
        for source, relative_path in source_files:
            destination = _contained_path(staged_root, relative_path, strict_root=False)
            destination.parent.mkdir(parents=True, exist_ok=True)
            if source.suffix.lower() in _SQLITE_SUFFIXES:
                _snapshot_sqlite(source, destination)
                sqlite_schema_version = _validate_sqlite(destination)
                kind = "sqlite"
            else:
                _copy_file(source, destination)
                sqlite_schema_version = None
                kind = "file"
            sha256, size_bytes = _hash_and_size(destination)
            total_bytes += size_bytes
            if total_bytes > self._max_total_bytes:
                raise WorkspacePortabilityError(
                    "PORTABILITY_SIZE_LIMIT",
                    "source workspace exceeds the package byte limit",
                )
            entries.append(
                WorkspacePackageEntry(
                    path=relative_path,
                    size_bytes=size_bytes,
                    sha256=sha256,
                    kind=kind,
                    sqlite_schema_version=sqlite_schema_version,
                )
            )
        return tuple(sorted(entries, key=lambda entry: entry.path))

    def _source_files(self, source_root: Path) -> Iterable[tuple[Path, str]]:
        for path in sorted(source_root.rglob("*"), key=lambda value: value.as_posix()):
            _reject_link(path)
            if not path.is_file():
                continue
            if path.name.endswith(_EPHEMERAL_SUFFIXES):
                continue
            relative_path = path.relative_to(source_root).as_posix()
            _safe_relative_path(relative_path)
            yield path, relative_path

    def _inspect_package(self, package: Path) -> _Inspection:
        package_sha256, package_size = _hash_and_size(package)
        if package_size > self._max_total_bytes:
            raise WorkspacePortabilityError(
                "PORTABILITY_SIZE_LIMIT",
                "workspace package exceeds the byte limit",
            )
        try:
            with zipfile.ZipFile(package, "r") as archive:
                infos = archive.infolist()
                names = tuple(info.filename for info in infos)
                if len(names) != len(set(names)):
                    raise WorkspacePortabilityError(
                        "PORTABILITY_ARCHIVE_DUPLICATE_PATH",
                        "workspace package contains duplicate paths",
                    )
                if _MANIFEST_NAME not in names:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_MANIFEST_MISSING",
                        "workspace package manifest is missing",
                    )
                manifest_info = archive.getinfo(_MANIFEST_NAME)
                if manifest_info.file_size > 16 * 1024 * 1024:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_MANIFEST_INVALID",
                        "workspace package manifest is too large",
                    )
                manifest = WorkspacePackageManifest.from_json_bytes(archive.read(manifest_info))
                if (
                    manifest.repository_path != self._repository_path
                    or manifest.repository_schema_version != self._repository_schema_version
                ):
                    raise WorkspacePortabilityError(
                        "PORTABILITY_SCHEMA_INCOMPATIBLE",
                        "workspace package repository schema is incompatible",
                    )
                expected_names = {_MANIFEST_NAME, *(entry.path for entry in manifest.entries)}
                if set(names) != expected_names or len(manifest.entries) > self._max_files:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_ARCHIVE_FILE_SET_INVALID",
                        "workspace package file set differs from its manifest",
                    )
                total_bytes = 0
                for entry in manifest.entries:
                    info = archive.getinfo(entry.path)
                    _safe_relative_path(info.filename)
                    if info.is_dir() or info.flag_bits & 0x1:
                        raise WorkspacePortabilityError(
                            "PORTABILITY_ARCHIVE_ENTRY_INVALID",
                            "workspace package entry is invalid",
                        )
                    total_bytes += info.file_size
                    if (
                        info.file_size != entry.size_bytes
                        or total_bytes > self._max_total_bytes
                        or _hash_archive_entry(archive, info) != entry.sha256
                    ):
                        raise WorkspacePortabilityError(
                            "PORTABILITY_ARTIFACT_HASH_MISMATCH",
                            "workspace package content hash does not match",
                        )
                identities = self._inspect_sqlite_entries(archive, manifest)
                if archive.testzip() is not None:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_ARCHIVE_CRC_INVALID",
                        "workspace package CRC validation failed",
                    )
        except WorkspacePortabilityError:
            raise
        except (OSError, zipfile.BadZipFile, KeyError, RuntimeError) as cause:
            raise WorkspacePortabilityError(
                "PORTABILITY_ARCHIVE_INVALID",
                "workspace package is invalid",
            ) from cause
        return _Inspection(
            manifest=manifest,
            package_sha256=package_sha256,
            package_size_bytes=package_size,
            identities=identities,
        )

    def _inspect_sqlite_entries(
        self,
        archive: zipfile.ZipFile,
        manifest: WorkspacePackageManifest,
    ) -> Mapping[str, frozenset[tuple[str, tuple[object, ...]]]]:
        identities: dict[str, frozenset[tuple[str, tuple[object, ...]]]] = {}
        with tempfile.TemporaryDirectory(prefix="netverify-portability-inspect-") as temporary:
            root = Path(temporary).resolve()
            for entry in manifest.entries:
                if entry.kind != "sqlite":
                    continue
                destination = _contained_path(root, entry.path, strict_root=False)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry.path, "r") as reader, destination.open("xb") as writer:
                    shutil.copyfileobj(reader, writer, _BUFFER_SIZE)
                actual_version = _validate_sqlite(destination)
                if actual_version != entry.sqlite_schema_version:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_SCHEMA_INCOMPATIBLE",
                        "workspace package SQLite schema version does not match",
                    )
                identities[entry.path] = frozenset(_database_identities(destination))
        return identities

    def _validate_destination(self, destination: Path, inspection: _Inspection) -> None:
        if not destination.exists():
            return
        _reject_link(destination)
        if not destination.is_dir():
            raise WorkspacePortabilityError(
                "PORTABILITY_DESTINATION_INVALID",
                "destination workspace must be a directory",
            )
        package_paths = {entry.path: entry for entry in inspection.manifest.entries}
        for relative_path, entry in package_paths.items():
            target = _contained_path(destination, relative_path, strict_root=False)
            if not target.exists():
                continue
            _reject_link(target)
            if entry.kind != "sqlite" or not target.is_file():
                raise WorkspacePortabilityError(
                    "PORTABILITY_DESTINATION_NOT_CLEAN",
                    "destination workspace already contains package content",
                )
            actual_version = _validate_sqlite(target)
            if actual_version != entry.sqlite_schema_version:
                raise WorkspacePortabilityError(
                    "PORTABILITY_SCHEMA_INCOMPATIBLE",
                    "destination workspace SQLite schema is incompatible",
                )
            target_ids = set(_database_identities(target))
            duplicates = target_ids.intersection(inspection.identities.get(relative_path, ()))
            if duplicates:
                raise WorkspacePortabilityError(
                    "PORTABILITY_DUPLICATE_ID",
                    "destination workspace contains an imported identity",
                )
            if _database_has_user_rows(target):
                raise WorkspacePortabilityError(
                    "PORTABILITY_DESTINATION_NOT_CLEAN",
                    "destination workspace database is not clean",
                )
        for path in destination.rglob("*"):
            _reject_link(path)
            if not path.is_file():
                continue
            relative_path = path.relative_to(destination).as_posix()
            entry = package_paths.get(relative_path)
            if entry is None or entry.kind != "sqlite":
                raise WorkspacePortabilityError(
                    "PORTABILITY_DESTINATION_NOT_CLEAN",
                    "destination workspace contains unrelated files",
                )

    def _extract_payload(
        self,
        package: Path,
        manifest: WorkspacePackageManifest,
        payload_root: Path,
    ) -> None:
        with zipfile.ZipFile(package, "r") as archive:
            for entry in manifest.entries:
                destination = _contained_path(payload_root, entry.path, strict_root=False)
                destination.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                size = 0
                with archive.open(entry.path, "r") as reader, destination.open("xb") as writer:
                    while chunk := reader.read(_BUFFER_SIZE):
                        digest.update(chunk)
                        size += len(chunk)
                        writer.write(chunk)
                    writer.flush()
                    os.fsync(writer.fileno())
                if digest.hexdigest() != entry.sha256 or size != entry.size_bytes:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_ARTIFACT_HASH_MISMATCH",
                        "extracted workspace content hash does not match",
                    )

    def _validate_staged_payload(
        self,
        payload_root: Path,
        manifest: WorkspacePackageManifest,
    ) -> None:
        for entry in manifest.entries:
            path = _contained_path(payload_root, entry.path)
            sha256, size_bytes = _hash_and_size(path)
            if sha256 != entry.sha256 or size_bytes != entry.size_bytes:
                raise WorkspacePortabilityError(
                    "PORTABILITY_ARTIFACT_HASH_MISMATCH",
                    "staged workspace content hash does not match",
                )
            if entry.kind == "sqlite" and _validate_sqlite(path) != entry.sqlite_schema_version:
                raise WorkspacePortabilityError(
                    "PORTABILITY_SCHEMA_INCOMPATIBLE",
                    "staged workspace SQLite schema is incompatible",
                )


def _snapshot_sqlite(source: Path, destination: Path) -> None:
    try:
        source_connection = sqlite3.connect(
            f"file:{source.as_posix()}?mode=ro",
            uri=True,
            timeout=5.0,
        )
        destination_connection = sqlite3.connect(destination, timeout=5.0)
        try:
            source_connection.backup(destination_connection)
        finally:
            destination_connection.close()
            source_connection.close()
        _fsync_file(destination)
    except sqlite3.Error as cause:
        raise WorkspacePortabilityError(
            "PORTABILITY_SQLITE_SNAPSHOT_FAILED",
            "workspace SQLite snapshot failed",
        ) from cause


def _validate_sqlite(path: Path) -> int:
    try:
        connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        try:
            quick_check = connection.execute("PRAGMA quick_check").fetchone()
            repository_schema = connection.execute(
                """
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'repository_schema'
                """
            ).fetchone()
            if repository_schema is None:
                version_row = connection.execute("PRAGMA user_version").fetchone()
            else:
                version_row = connection.execute(
                    "SELECT version FROM repository_schema WHERE singleton = 1"
                ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error as cause:
        raise WorkspacePortabilityError(
            "PORTABILITY_SQLITE_INVALID",
            "workspace SQLite database is invalid",
        ) from cause
    if quick_check is None or quick_check[0] != "ok" or version_row is None:
        raise WorkspacePortabilityError(
            "PORTABILITY_SQLITE_INVALID",
            "workspace SQLite integrity check failed",
        )
    return int(version_row[0])


def _database_identities(path: Path) -> tuple[tuple[str, tuple[object, ...]], ...]:
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        identities: list[tuple[str, tuple[object, ...]]] = []
        for table in _user_tables(connection):
            primary_key = _primary_key_columns(connection, table)
            if not primary_key:
                continue
            columns = ", ".join(_quote_identifier(column) for column in primary_key)
            rows = connection.execute(
                f"SELECT {columns} FROM {_quote_identifier(table)}"
            ).fetchall()
            identities.extend((table, tuple(row)) for row in rows)
        return tuple(identities)
    finally:
        connection.close()


def _database_has_user_rows(path: Path) -> bool:
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        return any(
            connection.execute(f"SELECT 1 FROM {_quote_identifier(table)} LIMIT 1").fetchone()
            is not None
            for table in _user_tables(connection)
        )
    finally:
        connection.close()


def _user_tables(connection: sqlite3.Connection) -> tuple[str, ...]:
    return tuple(
        str(row[0])
        for row in connection.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
              AND name != 'repository_schema'
            ORDER BY name
            """
        ).fetchall()
    )


def _primary_key_columns(connection: sqlite3.Connection, table: str) -> tuple[str, ...]:
    columns = connection.execute(f"PRAGMA table_info({_quote_identifier(table)})").fetchall()
    return tuple(
        str(row[1]) for row in sorted(columns, key=lambda value: int(value[5])) if int(row[5]) > 0
    )


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _copy_file(source: Path, destination: Path) -> None:
    try:
        with source.open("rb") as reader, destination.open("xb") as writer:
            shutil.copyfileobj(reader, writer, _BUFFER_SIZE)
            writer.flush()
            os.fsync(writer.fileno())
    except OSError as cause:
        raise WorkspacePortabilityError(
            "PORTABILITY_FILE_COPY_FAILED",
            "workspace file could not be copied",
        ) from cause


def _hash_archive_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    digest = hashlib.sha256()
    with archive.open(info, "r") as stream:
        while chunk := stream.read(_BUFFER_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(_BUFFER_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _manifest_hash(body: Mapping[str, object]) -> str:
    return hashlib.sha256(_canonical_json(body)).hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _zip_info(name: str) -> zipfile.ZipInfo:
    _safe_relative_path(name)
    info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100600 << 16
    return info


def _safe_relative_path(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("workspace package path must be text")
    path = PurePosixPath(value)
    if (
        not value
        or value.startswith(("/", "\\"))
        or path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts)
        or "\\" in value
        or ":" in path.parts[0]
    ):
        raise ValueError("workspace package path must be safe and relative")
    return value


def _contained_path(root: Path, relative_path: str, *, strict_root: bool = True) -> Path:
    _safe_relative_path(relative_path)
    if strict_root:
        root = root.resolve(strict=True)
    else:
        root = root.resolve(strict=False)
    candidate = root.joinpath(*PurePosixPath(relative_path).parts).resolve(strict=False)
    try:
        candidate.relative_to(root)
    except ValueError as cause:
        raise WorkspacePortabilityError(
            "PORTABILITY_PATH_ESCAPE",
            "workspace package path escapes its root",
        ) from cause
    return candidate


def _existing_absolute_directory(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or not path.is_dir():
        raise ValueError(f"{label} must be an existing absolute directory")
    return path.resolve(strict=True)


def _absolute_directory_path(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"{label} must be an absolute path")
    return path.resolve(strict=False)


def _absolute_file_path(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or not path.name:
        raise ValueError(f"{label} must be an absolute file path")
    return path.resolve(strict=False)


def _existing_absolute_file(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        raise ValueError(f"{label} must be an existing absolute file")
    return path.resolve(strict=True)


def _reject_link(path: Path) -> None:
    try:
        stat_result = path.lstat()
    except OSError as cause:
        raise WorkspacePortabilityError(
            "PORTABILITY_PATH_UNAVAILABLE",
            "workspace path metadata is unavailable",
        ) from cause
    attributes = int(getattr(stat_result, "st_file_attributes", 0))
    if path.is_symlink() or attributes & 0x00000400:
        raise WorkspacePortabilityError(
            "PORTABILITY_REPARSE_FORBIDDEN",
            "workspace package cannot traverse a reparse point",
        )


def _fsync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARACTERS for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _invalid_entry() -> WorkspacePackageEntry:
    raise WorkspacePortabilityError(
        "PORTABILITY_MANIFEST_INVALID",
        "workspace package entry must be an object",
    )
