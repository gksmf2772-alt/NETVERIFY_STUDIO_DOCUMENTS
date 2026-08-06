"""Closed, verified workspace backup copies for network-share destinations."""

from __future__ import annotations

import ctypes
import hashlib
import json
import ntpath
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol
from uuid import uuid4

from .segment_writer import StorageWriterLease
from .workspace_policy import DRIVE_REMOTE, validate_local_workspace

_BACKUP_SCHEMA_VERSION = 1
_ARCHIVE_MANIFEST_PATH = "_backup/manifest.json"
_SQLITE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})
_BUFFER_SIZE = 1024 * 1024
_FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


class ClosedBackupError(RuntimeError):
    """Stable, path-safe closed-backup failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class NetworkShareInspection:
    path: Path
    remote: bool
    exists: bool
    is_directory: bool
    drive_type: int


class NetworkShareProbe(Protocol):
    def inspect(self, path: Path) -> NetworkShareInspection: ...


class WindowsNetworkShareProbe:
    """Classify UNC and mapped-drive destinations using Win32 drive metadata."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise ClosedBackupError(
                "BACKUP_PLATFORM_UNSUPPORTED",
                "closed network-share backup requires Windows",
            )
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel32.GetDriveTypeW.argtypes = (ctypes.c_wchar_p,)
        self._kernel32.GetDriveTypeW.restype = ctypes.c_uint

    def inspect(self, path: Path) -> NetworkShareInspection:
        raw = ntpath.normpath(str(path))
        lowered = raw.lower()
        if lowered.startswith(("\\\\?\\", "\\\\.\\")):
            raise ClosedBackupError(
                "BACKUP_TARGET_DEVICE_NAMESPACE_FORBIDDEN",
                "backup target device namespaces are forbidden",
            )
        if raw.startswith("\\\\"):
            components = [part for part in raw[2:].split("\\") if part]
            if len(components) < 2:
                raise ClosedBackupError(
                    "BACKUP_TARGET_UNC_INVALID",
                    "backup target UNC path requires server and share components",
                )
            drive_type = DRIVE_REMOTE
        else:
            drive, _ = ntpath.splitdrive(raw)
            if not drive:
                raise ClosedBackupError(
                    "BACKUP_TARGET_NOT_ABSOLUTE",
                    "backup target must be an absolute UNC or mapped-drive path",
                )
            drive_type = int(self._kernel32.GetDriveTypeW(f"{drive}\\"))
        return NetworkShareInspection(
            path=Path(raw),
            remote=drive_type == DRIVE_REMOTE,
            exists=Path(raw).exists(),
            is_directory=Path(raw).is_dir(),
            drive_type=drive_type,
        )


@dataclass(frozen=True, slots=True)
class BackupFileRecord:
    relative_path: str
    size_bytes: int
    sha256: str
    source_kind: str


@dataclass(frozen=True, slots=True)
class BackupAuditRecord:
    sequence: int
    job_id: str
    snapshot_id: str
    archive_sha256: str
    archive_size_bytes: int
    target_key_sha256: str
    copied_at_ns: int
    previous_sha256: str
    entry_sha256: str


@dataclass(frozen=True, slots=True)
class ClosedBackupReport:
    job_id: str
    snapshot_id: str
    archive_path: Path
    archive_sha256: str
    archive_size_bytes: int
    destination_path: Path
    copied: bool
    recovered: bool
    file_count: int


@dataclass(frozen=True, slots=True)
class _SourceFile:
    record: BackupFileRecord
    physical_path: Path
    mutable_source: bool


@dataclass(frozen=True, slots=True)
class _BackupJob:
    job_id: str
    snapshot_id: str
    archive_name: str
    archive_sha256: str
    archive_size_bytes: int
    target_path: str
    target_key_sha256: str
    file_count: int
    state: str


class ClosedBackupStore:
    """Durable local copy journal and tamper-evident backup audit chain."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        if not self._path.is_absolute() or not self._path.parent.is_dir():
            raise ClosedBackupError(
                "BACKUP_STATE_PATH_INVALID",
                "backup state requires an absolute path with an existing parent",
            )
        self._initialize()

    @property
    def path(self) -> Path:
        return self._path

    def start_job(
        self,
        *,
        snapshot_id: str,
        archive_name: str,
        archive_sha256: str,
        archive_size_bytes: int,
        target_path: Path,
        file_count: int,
        created_at_ns: int,
    ) -> _BackupJob:
        job_id = str(uuid4())
        target_key = _target_key(target_path)
        with self._transaction() as connection:
            connection.execute(
                """
                INSERT INTO closed_backup_job(
                    job_id, snapshot_id, archive_name, archive_sha256,
                    archive_size_bytes, target_path, target_key_sha256,
                    file_count, state, created_at_ns, updated_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'LOCAL_READY', ?, ?)
                """,
                (
                    job_id,
                    snapshot_id,
                    archive_name,
                    archive_sha256,
                    archive_size_bytes,
                    str(target_path),
                    target_key,
                    file_count,
                    created_at_ns,
                    created_at_ns,
                ),
            )
        job = self.get_job(job_id)
        assert job is not None
        return job

    def get_job(self, job_id: str) -> _BackupJob | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM closed_backup_job WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return None if row is None else _job_from_row(row)

    def active_jobs(self, target_path: Path) -> tuple[_BackupJob, ...]:
        target_key = _target_key(target_path)
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM closed_backup_job
                WHERE target_key_sha256 = ? AND state != 'COMPLETE'
                ORDER BY created_at_ns, job_id
                """,
                (target_key,),
            ).fetchall()
        return tuple(_job_from_row(row) for row in rows)

    def completed_job(self, snapshot_id: str, target_path: Path) -> _BackupJob | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM closed_backup_job
                WHERE snapshot_id = ? AND target_key_sha256 = ? AND state = 'COMPLETE'
                ORDER BY updated_at_ns DESC LIMIT 1
                """,
                (snapshot_id, _target_key(target_path)),
            ).fetchone()
        return None if row is None else _job_from_row(row)

    def mark_destination_committed(self, job_id: str, *, updated_at_ns: int) -> _BackupJob:
        with self._transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE closed_backup_job
                SET state = 'DEST_COMMITTED', updated_at_ns = ?
                WHERE job_id = ? AND state IN ('LOCAL_READY','DEST_COMMITTED')
                """,
                (updated_at_ns, job_id),
            )
            if cursor.rowcount != 1:
                raise ClosedBackupError(
                    "BACKUP_JOB_STATE_CONFLICT",
                    "backup job cannot commit its destination from the current state",
                )
        job = self.get_job(job_id)
        assert job is not None
        return job

    def commit_audit(self, job_id: str, *, copied_at_ns: int) -> BackupAuditRecord:
        with self._transaction() as connection:
            job_row = connection.execute(
                "SELECT * FROM closed_backup_job WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if job_row is None:
                raise ClosedBackupError("BACKUP_JOB_NOT_FOUND", "backup job does not exist")
            job = _job_from_row(job_row)
            existing = connection.execute(
                "SELECT * FROM closed_backup_audit WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if existing is not None:
                connection.execute(
                    "UPDATE closed_backup_job SET state = 'COMPLETE' WHERE job_id = ?",
                    (job_id,),
                )
                return BackupAuditRecord(**dict(existing))
            if job.state != "DEST_COMMITTED":
                raise ClosedBackupError(
                    "BACKUP_JOB_NOT_DEST_COMMITTED",
                    "backup audit requires a committed destination archive",
                )
            previous_row = connection.execute(
                "SELECT entry_sha256 FROM closed_backup_audit ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous = "0" * 64 if previous_row is None else str(previous_row[0])
            record = BackupAuditRecord(
                sequence=0,
                job_id=job.job_id,
                snapshot_id=job.snapshot_id,
                archive_sha256=job.archive_sha256,
                archive_size_bytes=job.archive_size_bytes,
                target_key_sha256=job.target_key_sha256,
                copied_at_ns=copied_at_ns,
                previous_sha256=previous,
                entry_sha256="0" * 64,
            )
            digest = _audit_hash(record)
            cursor = connection.execute(
                """
                INSERT INTO closed_backup_audit(
                    job_id, snapshot_id, archive_sha256, archive_size_bytes,
                    target_key_sha256, copied_at_ns, previous_sha256, entry_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.job_id,
                    record.snapshot_id,
                    record.archive_sha256,
                    record.archive_size_bytes,
                    record.target_key_sha256,
                    record.copied_at_ns,
                    record.previous_sha256,
                    digest,
                ),
            )
            sequence = int(cursor.lastrowid)
            connection.execute(
                """
                UPDATE closed_backup_job
                SET state = 'COMPLETE', updated_at_ns = ? WHERE job_id = ?
                """,
                (copied_at_ns, job_id),
            )
        return BackupAuditRecord(
            sequence=sequence,
            job_id=record.job_id,
            snapshot_id=record.snapshot_id,
            archive_sha256=record.archive_sha256,
            archive_size_bytes=record.archive_size_bytes,
            target_key_sha256=record.target_key_sha256,
            copied_at_ns=record.copied_at_ns,
            previous_sha256=record.previous_sha256,
            entry_sha256=digest,
        )

    def list_audit(self) -> tuple[BackupAuditRecord, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM closed_backup_audit ORDER BY sequence"
            ).fetchall()
        return tuple(BackupAuditRecord(**dict(row)) for row in rows)

    def verify_audit_chain(self) -> tuple[BackupAuditRecord, ...]:
        previous = "0" * 64
        records = self.list_audit()
        for record in records:
            if record.previous_sha256 != previous:
                raise ClosedBackupError(
                    "BACKUP_AUDIT_PREVIOUS_HASH_INVALID",
                    "backup audit previous hash is invalid",
                )
            if record.entry_sha256 != _audit_hash(record):
                raise ClosedBackupError(
                    "BACKUP_AUDIT_ENTRY_HASH_INVALID",
                    "backup audit entry hash is invalid",
                )
            previous = record.entry_sha256
        return records

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS closed_backup_schema (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    version INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS closed_backup_job (
                    job_id TEXT PRIMARY KEY,
                    snapshot_id TEXT NOT NULL,
                    archive_name TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    archive_size_bytes INTEGER NOT NULL CHECK (archive_size_bytes >= 0),
                    target_path TEXT NOT NULL,
                    target_key_sha256 TEXT NOT NULL,
                    file_count INTEGER NOT NULL CHECK (file_count >= 0),
                    state TEXT NOT NULL CHECK (state IN (
                        'LOCAL_READY','DEST_COMMITTED','COMPLETE'
                    )),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    updated_at_ns INTEGER NOT NULL CHECK (updated_at_ns >= 0)
                );
                CREATE INDEX IF NOT EXISTS closed_backup_job_target
                    ON closed_backup_job(target_key_sha256, state, created_at_ns);
                CREATE TABLE IF NOT EXISTS closed_backup_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL UNIQUE REFERENCES closed_backup_job(job_id),
                    snapshot_id TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    archive_size_bytes INTEGER NOT NULL CHECK (archive_size_bytes >= 0),
                    target_key_sha256 TEXT NOT NULL,
                    copied_at_ns INTEGER NOT NULL CHECK (copied_at_ns >= 0),
                    previous_sha256 TEXT NOT NULL,
                    entry_sha256 TEXT NOT NULL UNIQUE
                );
                """
            )
            row = connection.execute(
                "SELECT version FROM closed_backup_schema WHERE singleton = 1"
            ).fetchone()
            if row is None:
                connection.execute(
                    "INSERT INTO closed_backup_schema(singleton, version) VALUES (1, ?)",
                    (_BACKUP_SCHEMA_VERSION,),
                )
            elif int(row[0]) != _BACKUP_SCHEMA_VERSION:
                raise ClosedBackupError(
                    "BACKUP_STATE_SCHEMA_UNSUPPORTED",
                    "backup state schema version is unsupported",
                )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._path, isolation_level=None, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 5000")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                yield connection
                connection.execute("COMMIT")
            except Exception:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise


class ClosedBackupManager:
    """Create a verified local ZIP, then copy only that immutable ZIP remotely."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        catalog_path: Path | str,
        target_probe: NetworkShareProbe | None = None,
    ) -> None:
        requested_root = Path(workspace_root)
        validate_local_workspace(requested_root)
        self._root = requested_root.resolve()
        self._catalog_path = Path(catalog_path).resolve()
        if self._catalog_path.parent != self._root:
            raise ClosedBackupError(
                "BACKUP_CATALOG_OUTSIDE_WORKSPACE",
                "backup catalog must be directly inside the workspace",
            )
        self._target_probe = target_probe or WindowsNetworkShareProbe()
        self._store: ClosedBackupStore | None = None

    @property
    def store(self) -> ClosedBackupStore:
        if self._store is None:
            raise ClosedBackupError(
                "BACKUP_STORE_NOT_OPEN",
                "backup state is available after the first backup attempt",
            )
        return self._store

    def backup(
        self,
        target_directory: Path | str,
        *,
        engine_shutdown_confirmed: bool,
        now_ns: int | None = None,
        fault_hook: Callable[[str], None] | None = None,
    ) -> ClosedBackupReport:
        if engine_shutdown_confirmed is not True:
            raise ClosedBackupError(
                "BACKUP_ENGINE_NOT_SHUT_DOWN",
                "closed backup requires confirmed Engine shutdown",
            )
        target = _validate_network_target(Path(target_directory), self._target_probe)
        timestamp = _timestamp(now_ns)
        with StorageWriterLease(self._root / ".storage-writer.lock"):
            backup_root = self._root / "backups"
            backup_root.mkdir(exist_ok=True)
            _reject_reparse(backup_root)
            self._store = ClosedBackupStore((backup_root / "closed-backup-state.sqlite3").resolve())
            _cleanup_abandoned_staging(backup_root)
            active = self._store.active_jobs(target)
            if active:
                return self._finish_job(
                    active[0],
                    target=target,
                    timestamp=timestamp,
                    recovered=True,
                    fault_hook=fault_hook,
                )
            with tempfile.TemporaryDirectory(prefix=".snapshot-", dir=backup_root) as temporary:
                sources, manifest_bytes, snapshot_id = self._snapshot_sources(Path(temporary))
                if fault_hook is not None:
                    fault_hook("after_checkpoint")
                archive_name = f"closed-backup-{snapshot_id}.zip"
                archive_path = backup_root / archive_name
                self._build_or_verify_archive(
                    archive_path,
                    sources=sources,
                    manifest_bytes=manifest_bytes,
                )
            archive_sha256, archive_size = _hash_and_size(archive_path)
            completed = self._store.completed_job(snapshot_id, target)
            if completed is not None:
                destination = target / completed.archive_name
                _verify_exact_file(
                    destination,
                    expected_sha256=completed.archive_sha256,
                    expected_size=completed.archive_size_bytes,
                    missing_code="BACKUP_DESTINATION_MISSING",
                    changed_code="BACKUP_DESTINATION_CHANGED",
                )
                return _report(completed, archive_path, destination, copied=False, recovered=False)
            job = self._store.start_job(
                snapshot_id=snapshot_id,
                archive_name=archive_name,
                archive_sha256=archive_sha256,
                archive_size_bytes=archive_size,
                target_path=target,
                file_count=len(sources),
                created_at_ns=timestamp,
            )
            if fault_hook is not None:
                fault_hook("after_local_finalize")
            return self._finish_job(
                job,
                target=target,
                timestamp=timestamp,
                recovered=False,
                fault_hook=fault_hook,
            )

    def _snapshot_sources(
        self,
        snapshot_root: Path,
    ) -> tuple[tuple[_SourceFile, ...], bytes, str]:
        paths = _workspace_files(self._root)
        if self._catalog_path not in paths:
            raise ClosedBackupError(
                "BACKUP_CATALOG_MISSING",
                "segment catalog is missing from the closed workspace",
            )
        sqlite_sources = tuple(path for path in paths if path.suffix.lower() in _SQLITE_SUFFIXES)
        sqlite_snapshots: dict[Path, Path] = {}
        for source in sqlite_sources:
            relative = source.relative_to(self._root)
            destination = snapshot_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            _snapshot_sqlite(source, destination)
            sqlite_snapshots[source] = destination
        self._verify_catalog_snapshot(sqlite_snapshots[self._catalog_path])
        sources: list[_SourceFile] = []
        for source in paths:
            relative = source.relative_to(self._root).as_posix()
            physical = sqlite_snapshots.get(source, source)
            digest, size = _hash_and_size(physical)
            sources.append(
                _SourceFile(
                    BackupFileRecord(
                        relative_path=relative,
                        size_bytes=size,
                        sha256=digest,
                        source_kind="SQLITE_SNAPSHOT" if source in sqlite_snapshots else "FILE",
                    ),
                    physical,
                    source not in sqlite_snapshots,
                )
            )
        sources.sort(key=lambda item: item.record.relative_path)
        payload = {
            "schema_version": "closed-backup/v1",
            "catalog_path": self._catalog_path.relative_to(self._root).as_posix(),
            "files": [
                {
                    "path": item.record.relative_path,
                    "sha256": item.record.sha256,
                    "size_bytes": item.record.size_bytes,
                    "source_kind": item.record.source_kind,
                }
                for item in sources
            ],
        }
        canonical_payload = _canonical_json(payload)
        snapshot_id = hashlib.sha256(canonical_payload).hexdigest()
        manifest = dict(payload)
        manifest["snapshot_id"] = snapshot_id
        return tuple(sources), _canonical_json(manifest), snapshot_id

    def _verify_catalog_snapshot(self, catalog_snapshot: Path) -> None:
        connection = sqlite3.connect(f"file:{catalog_snapshot.as_posix()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            preparing = int(
                connection.execute(
                    "SELECT COUNT(*) FROM segment_index WHERE state = 'PREPARING'"
                ).fetchone()[0]
            )
            if preparing:
                raise ClosedBackupError(
                    "BACKUP_SEGMENT_RECOVERY_INCOMPLETE",
                    "closed backup cannot contain preparing segments",
                )
            rows = connection.execute(
                """
                SELECT s.id, s.relative_path, s.content_sha256, s.byte_count,
                       a.content_sha256 AS artifact_sha256,
                       a.size_bytes AS artifact_size, a.state AS artifact_state
                FROM segment_index s
                LEFT JOIN segment_artifact a ON a.segment_id = s.id
                WHERE s.state = 'COMMITTED'
                ORDER BY s.id
                """
            ).fetchall()
        except sqlite3.Error as cause:
            raise ClosedBackupError(
                "BACKUP_CATALOG_INVALID",
                "segment catalog cannot be verified",
            ) from cause
        finally:
            connection.close()
        for row in rows:
            if (
                row["artifact_state"] != "COMMITTED"
                or row["artifact_sha256"] != row["content_sha256"]
                or row["artifact_size"] != row["byte_count"]
            ):
                raise ClosedBackupError(
                    "BACKUP_SEGMENT_ARTIFACT_MISMATCH",
                    "committed segment and artifact metadata differ",
                )
            path = _contained_path(self._root, str(row["relative_path"]))
            _verify_exact_file(
                path,
                expected_sha256=str(row["content_sha256"]),
                expected_size=int(row["byte_count"]),
                missing_code="BACKUP_COMMITTED_SEGMENT_MISSING",
                changed_code="BACKUP_COMMITTED_SEGMENT_CHANGED",
            )

    def _build_or_verify_archive(
        self,
        archive_path: Path,
        *,
        sources: tuple[_SourceFile, ...],
        manifest_bytes: bytes,
    ) -> None:
        if archive_path.exists():
            _verify_archive(archive_path, manifest_bytes)
            return
        partial = archive_path.with_name(f".{archive_path.name}.partial")
        if partial.exists():
            partial.unlink()
        try:
            with zipfile.ZipFile(
                partial,
                mode="x",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=6,
                allowZip64=True,
            ) as archive:
                archive.writestr(_zip_info(_ARCHIVE_MANIFEST_PATH), manifest_bytes)
                for source in sources:
                    digest = hashlib.sha256()
                    count = 0
                    with (
                        source.physical_path.open("rb") as reader,
                        archive.open(_zip_info(source.record.relative_path), "w") as writer,
                    ):
                        while chunk := reader.read(_BUFFER_SIZE):
                            writer.write(chunk)
                            digest.update(chunk)
                            count += len(chunk)
                    if (
                        digest.hexdigest() != source.record.sha256
                        or count != source.record.size_bytes
                    ):
                        raise ClosedBackupError(
                            "BACKUP_SOURCE_CHANGED_DURING_ARCHIVE",
                            "workspace source changed while the closed archive was created",
                        )
                    if source.mutable_source:
                        _verify_exact_file(
                            source.physical_path,
                            expected_sha256=source.record.sha256,
                            expected_size=source.record.size_bytes,
                            missing_code="BACKUP_SOURCE_MISSING_DURING_ARCHIVE",
                            changed_code="BACKUP_SOURCE_CHANGED_DURING_ARCHIVE",
                        )
            _fsync_file(partial)
            _verify_archive(partial, manifest_bytes)
            partial.replace(archive_path)
            _fsync_directory(archive_path.parent)
        except BaseException:
            if partial.exists():
                partial.unlink()
            raise

    def _finish_job(
        self,
        job: _BackupJob,
        *,
        target: Path,
        timestamp: int,
        recovered: bool,
        fault_hook: Callable[[str], None] | None,
    ) -> ClosedBackupReport:
        assert self._store is not None
        archive_path = self._root / "backups" / job.archive_name
        _verify_exact_file(
            archive_path,
            expected_sha256=job.archive_sha256,
            expected_size=job.archive_size_bytes,
            missing_code="BACKUP_LOCAL_ARCHIVE_MISSING",
            changed_code="BACKUP_LOCAL_ARCHIVE_CHANGED",
        )
        target = _validate_network_target(target, self._target_probe)
        destination = target / job.archive_name
        copied = False
        if job.state == "LOCAL_READY":
            if destination.exists():
                _verify_exact_file(
                    destination,
                    expected_sha256=job.archive_sha256,
                    expected_size=job.archive_size_bytes,
                    missing_code="BACKUP_DESTINATION_MISSING",
                    changed_code="BACKUP_DESTINATION_CHANGED",
                )
            else:
                partial = target / f".{job.archive_name}.{job.job_id}.partial"
                _copy_verified(
                    archive_path,
                    partial,
                    expected_sha256=job.archive_sha256,
                    expected_size=job.archive_size_bytes,
                )
                if fault_hook is not None:
                    fault_hook("after_copy_partial")
                partial.replace(destination)
                _fsync_directory(target)
                copied = True
            _verify_exact_file(
                destination,
                expected_sha256=job.archive_sha256,
                expected_size=job.archive_size_bytes,
                missing_code="BACKUP_DESTINATION_MISSING",
                changed_code="BACKUP_DESTINATION_CHANGED",
            )
            _validate_network_target(target, self._target_probe)
            job = self._store.mark_destination_committed(job.job_id, updated_at_ns=timestamp)
            if fault_hook is not None:
                fault_hook("after_destination_commit")
        if job.state == "DEST_COMMITTED":
            _verify_exact_file(
                destination,
                expected_sha256=job.archive_sha256,
                expected_size=job.archive_size_bytes,
                missing_code="BACKUP_DESTINATION_MISSING",
                changed_code="BACKUP_DESTINATION_CHANGED",
            )
            self._store.commit_audit(job.job_id, copied_at_ns=timestamp)
            if fault_hook is not None:
                fault_hook("after_audit")
            job = self._store.get_job(job.job_id) or job
        if job.state != "COMPLETE":
            raise ClosedBackupError(
                "BACKUP_JOB_STATE_CONFLICT",
                "backup job did not reach its terminal state",
            )
        return _report(job, archive_path, destination, copied=copied, recovered=recovered)


def _validate_network_target(path: Path, probe: NetworkShareProbe) -> Path:
    inspection = probe.inspect(path)
    if not inspection.remote or inspection.drive_type != DRIVE_REMOTE:
        raise ClosedBackupError(
            "BACKUP_TARGET_NOT_NETWORK_SHARE",
            "closed backup destination must be a UNC or mapped network share",
        )
    if not inspection.exists:
        raise ClosedBackupError(
            "BACKUP_TARGET_MISSING",
            "closed backup destination does not exist",
        )
    if not inspection.is_directory:
        raise ClosedBackupError(
            "BACKUP_TARGET_NOT_DIRECTORY",
            "closed backup destination is not a directory",
        )
    return inspection.path


def _workspace_files(root: Path) -> tuple[Path, ...]:
    results: list[Path] = []
    for directory, names, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(directory)
        kept_names: list[str] = []
        for name in names:
            candidate = current / name
            if candidate == root / "backups":
                continue
            _reject_reparse(candidate)
            kept_names.append(name)
        names[:] = kept_names
        for name in filenames:
            unresolved = current / name
            _reject_reparse(unresolved)
            candidate = unresolved.resolve()
            if candidate.name == ".storage-writer.lock":
                continue
            if candidate.name.endswith(("-wal", "-shm")):
                continue
            if candidate.suffix == ".partial" or candidate.name.endswith(".partial"):
                raise ClosedBackupError(
                    "BACKUP_PARTIAL_SOURCE_PRESENT",
                    "closed workspace still contains a partial file",
                )
            if not candidate.is_relative_to(root):
                raise ClosedBackupError(
                    "BACKUP_SOURCE_ESCAPES_WORKSPACE",
                    "backup source escapes the workspace",
                )
            if not candidate.is_file():
                raise ClosedBackupError(
                    "BACKUP_SOURCE_NOT_REGULAR_FILE",
                    "backup source is not a regular file",
                )
            relative = candidate.relative_to(root).as_posix()
            if relative == _ARCHIVE_MANIFEST_PATH or relative.startswith("_backup/"):
                raise ClosedBackupError(
                    "BACKUP_RESERVED_PATH_CONFLICT",
                    "workspace uses the reserved backup manifest path",
                )
            results.append(candidate)
    results.sort(key=lambda item: item.relative_to(root).as_posix())
    return tuple(results)


def _cleanup_abandoned_staging(backup_root: Path) -> None:
    for candidate in backup_root.iterdir():
        if candidate.name.startswith(".snapshot-") and candidate.is_dir():
            _reject_reparse(candidate)
            shutil.rmtree(candidate)
        elif candidate.name.startswith(".closed-backup-") and candidate.name.endswith(".partial"):
            _reject_reparse(candidate)
            candidate.unlink()


def _snapshot_sqlite(source: Path, destination: Path) -> None:
    source_connection: sqlite3.Connection | None = None
    destination_connection: sqlite3.Connection | None = None
    try:
        source_connection = sqlite3.connect(source, isolation_level=None, timeout=5)
        source_connection.execute("PRAGMA busy_timeout = 5000")
        checkpoint = source_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint is None or int(checkpoint[0]) != 0:
            raise ClosedBackupError(
                "BACKUP_SQLITE_CHECKPOINT_BUSY",
                "SQLite checkpoint did not complete after Engine shutdown",
            )
        quick_check = source_connection.execute("PRAGMA quick_check").fetchone()
        if quick_check is None or quick_check[0] != "ok":
            raise ClosedBackupError(
                "BACKUP_SQLITE_SOURCE_INVALID",
                "SQLite source failed its integrity check",
            )
        destination_connection = sqlite3.connect(destination, isolation_level=None)
        source_connection.backup(destination_connection)
        destination_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        copied_check = destination_connection.execute("PRAGMA quick_check").fetchone()
        if copied_check is None or copied_check[0] != "ok":
            raise ClosedBackupError(
                "BACKUP_SQLITE_SNAPSHOT_INVALID",
                "SQLite backup snapshot failed its integrity check",
            )
    except sqlite3.Error as cause:
        raise ClosedBackupError(
            "BACKUP_SQLITE_SNAPSHOT_FAILED",
            "SQLite checkpoint or snapshot failed",
        ) from cause
    finally:
        if destination_connection is not None:
            destination_connection.close()
        if source_connection is not None:
            source_connection.close()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{source}{suffix}")
        if sidecar.exists() and sidecar.stat().st_size > 0:
            raise ClosedBackupError(
                "BACKUP_SQLITE_STILL_OPEN",
                "SQLite sidecar remains active after the closed-workspace checkpoint",
            )


def _verify_archive(path: Path, expected_manifest: bytes) -> None:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if not names or names[0] != _ARCHIVE_MANIFEST_PATH or len(names) != len(set(names)):
                raise ClosedBackupError(
                    "BACKUP_ARCHIVE_LAYOUT_INVALID",
                    "backup archive layout is invalid",
                )
            actual_manifest = archive.read(_ARCHIVE_MANIFEST_PATH)
            if actual_manifest != expected_manifest:
                raise ClosedBackupError(
                    "BACKUP_ARCHIVE_MANIFEST_CHANGED",
                    "backup archive manifest differs from the closed snapshot",
                )
            manifest = json.loads(actual_manifest)
            records = manifest.get("files")
            if not isinstance(records, list):
                raise ClosedBackupError(
                    "BACKUP_ARCHIVE_MANIFEST_INVALID",
                    "backup archive manifest file list is invalid",
                )
            expected_names = [
                _ARCHIVE_MANIFEST_PATH,
                *(str(item["path"]) for item in records),
            ]
            if names != expected_names:
                raise ClosedBackupError(
                    "BACKUP_ARCHIVE_FILE_SET_CHANGED",
                    "backup archive file set differs from its manifest",
                )
            for item in records:
                name = str(item["path"])
                _safe_archive_name(name)
                digest = hashlib.sha256()
                size = 0
                with archive.open(name, "r") as stream:
                    while chunk := stream.read(_BUFFER_SIZE):
                        digest.update(chunk)
                        size += len(chunk)
                if digest.hexdigest() != item["sha256"] or size != item["size_bytes"]:
                    raise ClosedBackupError(
                        "BACKUP_ARCHIVE_CONTENT_CHANGED",
                        "backup archive content differs from its manifest",
                    )
            if archive.testzip() is not None:
                raise ClosedBackupError(
                    "BACKUP_ARCHIVE_CRC_INVALID",
                    "backup archive CRC verification failed",
                )
    except (
        OSError,
        zipfile.BadZipFile,
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
    ) as cause:
        raise ClosedBackupError(
            "BACKUP_ARCHIVE_INVALID",
            "backup archive could not be verified",
        ) from cause


def _copy_verified(
    source: Path,
    destination: Path,
    *,
    expected_sha256: str,
    expected_size: int,
) -> None:
    if destination.exists():
        destination.unlink()
    try:
        with source.open("rb") as reader, destination.open("xb") as writer:
            while chunk := reader.read(_BUFFER_SIZE):
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        _verify_exact_file(
            destination,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            missing_code="BACKUP_COPY_PARTIAL_MISSING",
            changed_code="BACKUP_COPY_PARTIAL_CHANGED",
        )
    except OSError as cause:
        raise ClosedBackupError(
            "BACKUP_NETWORK_COPY_FAILED",
            "closed backup ZIP could not be copied to the network share",
        ) from cause


def _verify_exact_file(
    path: Path,
    *,
    expected_sha256: str,
    expected_size: int,
    missing_code: str,
    changed_code: str,
) -> None:
    if not path.is_file():
        raise ClosedBackupError(missing_code, "required backup file is missing")
    _reject_reparse(path)
    digest, size = _hash_and_size(path)
    if digest != expected_sha256 or size != expected_size:
        raise ClosedBackupError(changed_code, "required backup file bytes changed")


def _contained_path(root: Path, relative_path: str) -> Path:
    _safe_archive_name(relative_path)
    candidate = (root / Path(*PurePosixPath(relative_path).parts)).resolve()
    if not candidate.is_relative_to(root):
        raise ClosedBackupError(
            "BACKUP_SEGMENT_PATH_ESCAPES_WORKSPACE",
            "committed segment path escapes the workspace",
        )
    return candidate


def _safe_archive_name(value: str) -> None:
    path = PurePosixPath(value)
    if (
        not value
        or value.startswith(("/", "\\"))
        or path.is_absolute()
        or any(part in {"", ".", ".."} for part in path.parts)
        or "\\" in value
        or ":" in path.parts[0]
    ):
        raise ClosedBackupError(
            "BACKUP_ARCHIVE_PATH_INVALID",
            "backup archive path is not a safe workspace-relative path",
        )


def _reject_reparse(path: Path) -> None:
    try:
        stat_result = path.lstat()
    except OSError as cause:
        raise ClosedBackupError(
            "BACKUP_SOURCE_STAT_FAILED",
            "backup source metadata is unavailable",
        ) from cause
    attributes = int(getattr(stat_result, "st_file_attributes", 0))
    if path.is_symlink() or attributes & 0x00000400:
        raise ClosedBackupError(
            "BACKUP_REPARSE_SOURCE_FORBIDDEN",
            "closed backup source cannot contain a reparse point",
        )


def _zip_info(name: str) -> zipfile.ZipInfo:
    _safe_archive_name(name)
    info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100600 << 16
    return info


def _hash_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(_BUFFER_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _fsync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _target_key(path: Path) -> str:
    normalized = ntpath.normcase(ntpath.normpath(str(path)))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _audit_hash(record: BackupAuditRecord) -> str:
    return hashlib.sha256(
        _canonical_json(
            {
                "archive_sha256": record.archive_sha256,
                "archive_size_bytes": record.archive_size_bytes,
                "copied_at_ns": record.copied_at_ns,
                "job_id": record.job_id,
                "previous_sha256": record.previous_sha256,
                "snapshot_id": record.snapshot_id,
                "target_key_sha256": record.target_key_sha256,
            }
        )
    ).hexdigest()


def _job_from_row(row: sqlite3.Row) -> _BackupJob:
    return _BackupJob(
        job_id=str(row["job_id"]),
        snapshot_id=str(row["snapshot_id"]),
        archive_name=str(row["archive_name"]),
        archive_sha256=str(row["archive_sha256"]),
        archive_size_bytes=int(row["archive_size_bytes"]),
        target_path=str(row["target_path"]),
        target_key_sha256=str(row["target_key_sha256"]),
        file_count=int(row["file_count"]),
        state=str(row["state"]),
    )


def _report(
    job: _BackupJob,
    archive_path: Path,
    destination: Path,
    *,
    copied: bool,
    recovered: bool,
) -> ClosedBackupReport:
    return ClosedBackupReport(
        job_id=job.job_id,
        snapshot_id=job.snapshot_id,
        archive_path=archive_path,
        archive_sha256=job.archive_sha256,
        archive_size_bytes=job.archive_size_bytes,
        destination_path=destination,
        copied=copied,
        recovered=recovered,
        file_count=job.file_count,
    )


def _timestamp(value: int | None) -> int:
    result = time.time_ns() if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise ValueError("now_ns must be a non-negative integer")
    return result
