"""Single-writer segment publication journal and crash recovery."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path, PurePosixPath

from .segmented_ingest import (
    CanonicalObservationRow,
    CanonicalRowSetEvidence,
    IngestProtocol,
    SegmentedIngestError,
    SegmentRowCodec,
    summarize_canonical_rows,
)
from .workspace_policy import validate_local_workspace

_UUID7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_PARTITION = re.compile(r"^\d{4}-\d{2}-\d{2}/hour=\d{2}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CATALOG_SCHEMA_VERSION = 1
_ACTIVE_LEASES: set[Path] = set()
_ACTIVE_LEASES_LOCK = threading.Lock()


class SegmentState(str, Enum):
    PREPARING = "PREPARING"
    COMMITTED = "COMMITTED"
    INCOMPLETE = "INCOMPLETE"
    QUARANTINED = "QUARANTINED"
    MISSING = "MISSING"
    CORRUPT = "CORRUPT"


class SegmentCompleteness(str, Enum):
    COMPLETE = "COMPLETE"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True, slots=True)
class SegmentPreparation:
    segment_id: str
    protocol: IngestProtocol
    partition: str
    schema_version: int
    row_count: int
    min_received_at_ns: int
    max_received_at_ns: int
    run_id: str
    worker_generation: int
    relative_path: str
    temp_relative_path: str
    codec_format: str
    semantic_sha256: str
    primary_key_sha256: str
    primary_keys: tuple[str, ...]
    created_at_ns: int

    def __post_init__(self) -> None:
        _uuid7(self.segment_id, "segment_id")
        _uuid7(self.run_id, "run_id")
        if not isinstance(self.protocol, IngestProtocol):
            raise TypeError("protocol must be IngestProtocol")
        if not isinstance(self.partition, str) or _PARTITION.fullmatch(self.partition) is None:
            raise ValueError("partition must use YYYY-MM-DD/hour=HH")
        for label, value, minimum in (
            ("schema_version", self.schema_version, 1),
            ("row_count", self.row_count, 1),
            ("min_received_at_ns", self.min_received_at_ns, 0),
            ("max_received_at_ns", self.max_received_at_ns, 0),
            ("worker_generation", self.worker_generation, 0),
            ("created_at_ns", self.created_at_ns, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{label} must be an integer of at least {minimum}")
        if self.max_received_at_ns < self.min_received_at_ns:
            raise ValueError("segment time range is invalid")
        _relative_path(self.relative_path, "relative_path")
        _relative_path(self.temp_relative_path, "temp_relative_path")
        _text(self.codec_format, "codec_format")
        _sha256(self.semantic_sha256, "semantic_sha256")
        _sha256(self.primary_key_sha256, "primary_key_sha256")
        if len(self.primary_keys) != self.row_count or len(set(self.primary_keys)) != len(
            self.primary_keys
        ):
            raise ValueError("primary_keys must be unique and match row_count")
        for primary_key in self.primary_keys:
            _uuid7(primary_key, "row primary key")


@dataclass(frozen=True, slots=True)
class SegmentRecord:
    preparation: SegmentPreparation
    state: SegmentState
    byte_count: int | None
    content_sha256: str | None
    committed_at_ns: int | None
    recovery_reason: str | None


@dataclass(frozen=True, slots=True)
class SegmentPublishResult:
    segment: SegmentRecord
    resumed: bool


@dataclass(frozen=True, slots=True)
class SegmentRecoveryEvent:
    sequence: int
    segment_id: str | None
    kind: str
    relative_path: str | None
    reason: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class SegmentRecoveryReport:
    completeness: SegmentCompleteness
    resumed_segments: tuple[str, ...]
    quarantined_paths: tuple[str, ...]
    missing_segments: tuple[str, ...]
    corrupt_segments: tuple[str, ...]
    artifact_missing_segments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MigrationParityResult:
    sqlite: CanonicalRowSetEvidence
    segment: CanonicalRowSetEvidence
    query: CanonicalRowSetEvidence
    m3_open: bool
    mismatch_reasons: tuple[str, ...]


class SegmentCatalog:
    """SQLite metadata/index journal owned by the single storage writer."""

    def __init__(self, path: Path | str, *, busy_timeout_ms: int = 5000) -> None:
        self._path = Path(path)
        if not self._path.is_absolute() or not self._path.parent.is_dir():
            raise SegmentedIngestError(
                "SEGMENT_CATALOG_PATH_INVALID",
                "segment catalog requires an absolute path with an existing parent",
            )
        validate_local_workspace(self._path.parent)
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 1
        ):
            raise ValueError("busy_timeout_ms must be a positive integer")
        try:
            self._connection = sqlite3.connect(
                self._path,
                isolation_level=None,
                timeout=busy_timeout_ms / 1000,
            )
        except sqlite3.Error as cause:
            raise SegmentedIngestError(
                "SEGMENT_CATALOG_OPEN_FAILED",
                "segment catalog could not be opened",
            ) from cause
        self._connection.row_factory = sqlite3.Row
        self._closed = False
        try:
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            self._initialize_schema()
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    @property
    def diagnostics(self) -> tuple[str, bool, int]:
        self._require_open()
        journal = str(self._connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        foreign_keys = bool(self._connection.execute("PRAGMA foreign_keys").fetchone()[0])
        version = int(
            self._connection.execute(
                "SELECT version FROM segment_catalog_schema WHERE singleton = 1"
            ).fetchone()[0]
        )
        return journal, foreign_keys, version

    @property
    def path(self) -> Path:
        return self._path

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            self._connection.close()
            self._closed = True

    def __enter__(self) -> SegmentCatalog:
        self._require_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def prepare(self, preparation: SegmentPreparation) -> SegmentRecord:
        if not isinstance(preparation, SegmentPreparation):
            raise TypeError("preparation must be SegmentPreparation")
        existing = self.get_segment(preparation.segment_id)
        if existing is not None:
            if _preparation_identity(existing.preparation) != _preparation_identity(preparation):
                raise SegmentedIngestError(
                    "SEGMENT_ID_CONFLICT",
                    "segment ID is already bound to different content",
                )
            return existing
        with self._transaction():
            self._connection.execute(
                """
                INSERT INTO segment_index (
                    id, protocol, partition_key, schema_version, row_count,
                    min_received_at_ns, max_received_at_ns, run_id, worker_generation,
                    relative_path, temp_relative_path, codec_format, semantic_sha256,
                    primary_key_sha256, primary_keys_json, state, created_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    preparation.segment_id,
                    preparation.protocol.value,
                    preparation.partition,
                    preparation.schema_version,
                    preparation.row_count,
                    preparation.min_received_at_ns,
                    preparation.max_received_at_ns,
                    preparation.run_id,
                    preparation.worker_generation,
                    preparation.relative_path,
                    preparation.temp_relative_path,
                    preparation.codec_format,
                    preparation.semantic_sha256,
                    preparation.primary_key_sha256,
                    _canonical_json(list(preparation.primary_keys)),
                    SegmentState.PREPARING.value,
                    preparation.created_at_ns,
                ),
            )
        result = self.get_segment(preparation.segment_id)
        assert result is not None
        return result

    def commit(
        self,
        segment_id: str,
        *,
        byte_count: int,
        content_sha256: str,
        committed_at_ns: int,
    ) -> SegmentRecord:
        _uuid7(segment_id, "segment_id")
        _non_negative(byte_count, "byte_count")
        _sha256(content_sha256, "content_sha256")
        _non_negative(committed_at_ns, "committed_at_ns")
        with self._transaction():
            row = self._connection.execute(
                "SELECT * FROM segment_index WHERE id = ?",
                (segment_id,),
            ).fetchone()
            if row is None:
                raise SegmentedIngestError(
                    "SEGMENT_NOT_PREPARED",
                    "segment must be prepared before commit",
                )
            current = _record_from_row(row)
            if current.state is SegmentState.COMMITTED:
                if (
                    current.byte_count != byte_count
                    or current.content_sha256 != content_sha256
                    or current.committed_at_ns != committed_at_ns
                ):
                    raise SegmentedIngestError(
                        "SEGMENT_COMMIT_CONFLICT",
                        "committed segment metadata changed",
                    )
                return current
            if current.state is not SegmentState.PREPARING:
                raise SegmentedIngestError(
                    "SEGMENT_STATE_CONFLICT",
                    "only a prepared segment can be committed",
                )
            self._connection.execute(
                """
                UPDATE segment_index
                SET state = ?, byte_count = ?, content_sha256 = ?, committed_at_ns = ?,
                    recovery_reason = NULL
                WHERE id = ? AND state = ?
                """,
                (
                    SegmentState.COMMITTED.value,
                    byte_count,
                    content_sha256,
                    committed_at_ns,
                    segment_id,
                    SegmentState.PREPARING.value,
                ),
            )
            self._connection.execute(
                """
                INSERT INTO segment_artifact (
                    segment_id, relative_path, content_sha256, size_bytes, state,
                    committed_at_ns
                ) VALUES (?, ?, ?, ?, 'COMMITTED', ?)
                """,
                (
                    segment_id,
                    current.preparation.relative_path,
                    content_sha256,
                    byte_count,
                    committed_at_ns,
                ),
            )
        result = self.get_segment(segment_id)
        assert result is not None
        return result

    def mark_state(self, segment_id: str, state: SegmentState, reason: str) -> SegmentRecord:
        _uuid7(segment_id, "segment_id")
        if state in {SegmentState.PREPARING, SegmentState.COMMITTED}:
            raise ValueError("recovery cannot mark PREPARING or COMMITTED directly")
        _text(reason, "recovery reason")
        with self._transaction():
            cursor = self._connection.execute(
                "UPDATE segment_index SET state = ?, recovery_reason = ? WHERE id = ?",
                (state.value, reason, segment_id),
            )
            if cursor.rowcount != 1:
                raise SegmentedIngestError("SEGMENT_NOT_FOUND", "segment does not exist")
            self._connection.execute(
                "UPDATE segment_artifact SET state = ? WHERE segment_id = ?",
                (state.value, segment_id),
            )
        result = self.get_segment(segment_id)
        assert result is not None
        return result

    def get_segment(self, segment_id: str) -> SegmentRecord | None:
        self._require_open()
        _uuid7(segment_id, "segment_id")
        row = self._connection.execute(
            "SELECT * FROM segment_index WHERE id = ?",
            (segment_id,),
        ).fetchone()
        return None if row is None else _record_from_row(row)

    def list_segments(self) -> tuple[SegmentRecord, ...]:
        self._require_open()
        rows = self._connection.execute("SELECT * FROM segment_index ORDER BY id").fetchall()
        return tuple(_record_from_row(row) for row in rows)

    def artifact_exists(self, segment_id: str) -> bool:
        self._require_open()
        _uuid7(segment_id, "segment_id")
        return (
            self._connection.execute(
                "SELECT 1 FROM segment_artifact WHERE segment_id = ?",
                (segment_id,),
            ).fetchone()
            is not None
        )

    def has_segment(self, segment_id: str) -> bool:
        record = self.get_segment(segment_id)
        return record is not None and record.state is SegmentState.COMMITTED

    def has_row(self, segment_id: str, row_id: str) -> bool:
        record = self.get_segment(segment_id)
        return (
            record is not None
            and record.state is SegmentState.COMMITTED
            and row_id in record.preparation.primary_keys
        )

    def append_recovery_event(
        self,
        *,
        segment_id: str | None,
        kind: str,
        relative_path: str | None,
        reason: str,
        created_at_ns: int,
    ) -> SegmentRecoveryEvent:
        if segment_id is not None:
            _uuid7(segment_id, "segment_id")
        _text(kind, "recovery event kind")
        if relative_path is not None:
            _relative_path(relative_path, "recovery relative path")
        _text(reason, "recovery event reason")
        _non_negative(created_at_ns, "recovery event time")
        with self._transaction():
            cursor = self._connection.execute(
                """
                INSERT INTO segment_recovery_event (
                    segment_id, kind, relative_path, reason, created_at_ns
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (segment_id, kind, relative_path, reason, created_at_ns),
            )
            sequence = int(cursor.lastrowid)
        return SegmentRecoveryEvent(
            sequence,
            segment_id,
            kind,
            relative_path,
            reason,
            created_at_ns,
        )

    def list_recovery_events(self) -> tuple[SegmentRecoveryEvent, ...]:
        self._require_open()
        rows = self._connection.execute(
            "SELECT * FROM segment_recovery_event ORDER BY sequence"
        ).fetchall()
        return tuple(SegmentRecoveryEvent(**dict(row)) for row in rows)

    def _initialize_schema(self) -> None:
        with self._transaction():
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS segment_catalog_schema (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    version INTEGER NOT NULL
                )
                """
            )
            row = self._connection.execute(
                "SELECT version FROM segment_catalog_schema WHERE singleton = 1"
            ).fetchone()
            if row is None:
                self._connection.execute(
                    "INSERT INTO segment_catalog_schema(singleton, version) VALUES (1, ?)",
                    (_CATALOG_SCHEMA_VERSION,),
                )
            elif int(row["version"]) != _CATALOG_SCHEMA_VERSION:
                raise SegmentedIngestError(
                    "SEGMENT_CATALOG_SCHEMA_UNSUPPORTED",
                    "segment catalog schema version is unsupported",
                )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS segment_index (
                    id TEXT PRIMARY KEY,
                    protocol TEXT NOT NULL CHECK (protocol IN ('SYSLOG', 'FLOW', 'METRIC')),
                    partition_key TEXT NOT NULL,
                    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
                    row_count INTEGER NOT NULL CHECK (row_count >= 1),
                    byte_count INTEGER CHECK (byte_count >= 0),
                    min_received_at_ns INTEGER NOT NULL CHECK (min_received_at_ns >= 0),
                    max_received_at_ns INTEGER NOT NULL CHECK (max_received_at_ns >= 0),
                    content_sha256 TEXT,
                    run_id TEXT NOT NULL,
                    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
                    relative_path TEXT NOT NULL UNIQUE,
                    temp_relative_path TEXT NOT NULL UNIQUE,
                    codec_format TEXT NOT NULL,
                    semantic_sha256 TEXT NOT NULL,
                    primary_key_sha256 TEXT NOT NULL,
                    primary_keys_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN (
                        'PREPARING','COMMITTED','INCOMPLETE',
                        'QUARANTINED','MISSING','CORRUPT'
                    )),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    committed_at_ns INTEGER CHECK (committed_at_ns >= 0),
                    recovery_reason TEXT
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS segment_artifact (
                    segment_id TEXT PRIMARY KEY REFERENCES segment_index(id) ON DELETE RESTRICT,
                    relative_path TEXT NOT NULL UNIQUE,
                    content_sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
                    state TEXT NOT NULL,
                    committed_at_ns INTEGER NOT NULL CHECK (committed_at_ns >= 0)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS segment_recovery_event (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    segment_id TEXT REFERENCES segment_index(id) ON DELETE RESTRICT,
                    kind TEXT NOT NULL,
                    relative_path TEXT,
                    reason TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0)
                )
                """
            )

    @contextmanager
    def _transaction(self) -> Iterable[None]:
        self._require_open()
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            yield
            self._connection.execute("COMMIT")
        except Exception:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise

    def _require_open(self) -> None:
        if self._closed:
            raise SegmentedIngestError("SEGMENT_CATALOG_CLOSED", "segment catalog is closed")


class StorageWriterLease:
    """Cross-process best-effort byte-range lock plus same-process exact guard."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path).resolve()
        if not self._path.parent.is_dir():
            raise SegmentedIngestError(
                "SEGMENT_WRITER_LEASE_PATH_INVALID",
                "writer lease parent directory does not exist",
            )
        self._stream: object | None = None

    def acquire(self) -> None:
        if self._stream is not None:
            raise SegmentedIngestError(
                "SEGMENT_WRITER_LEASE_ACTIVE",
                "writer lease is already acquired",
            )
        with _ACTIVE_LEASES_LOCK:
            if self._path in _ACTIVE_LEASES:
                raise SegmentedIngestError(
                    "SEGMENT_WRITER_ALREADY_ACTIVE",
                    "another storage writer owns this workspace",
                )
            _ACTIVE_LEASES.add(self._path)
        stream = None
        try:
            stream = self._path.open("a+b")
            stream.seek(0, os.SEEK_END)
            if stream.tell() == 0:
                stream.write(b"\0")
                stream.flush()
                os.fsync(stream.fileno())
            stream.seek(0)
            _lock_stream(stream)
            self._stream = stream
        except Exception as cause:
            if stream is not None:
                stream.close()
            with _ACTIVE_LEASES_LOCK:
                _ACTIVE_LEASES.discard(self._path)
            if isinstance(cause, SegmentedIngestError):
                raise
            raise SegmentedIngestError(
                "SEGMENT_WRITER_ALREADY_ACTIVE",
                "another storage writer owns this workspace",
            ) from cause

    def close(self) -> None:
        stream = self._stream
        if stream is None:
            return
        try:
            _unlock_stream(stream)
        finally:
            stream.close()
            self._stream = None
            with _ACTIVE_LEASES_LOCK:
                _ACTIVE_LEASES.discard(self._path)

    def __enter__(self) -> StorageWriterLease:
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class SegmentedIngestWriter:
    """Serialize codec finalization, atomic rename and catalog/artifact commit."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        catalog: SegmentCatalog,
        codec: SegmentRowCodec,
    ) -> None:
        requested_root = Path(workspace_root)
        validate_local_workspace(requested_root)
        root = requested_root.resolve()
        if not root.is_dir():
            raise SegmentedIngestError(
                "SEGMENT_WORKSPACE_INVALID",
                "segment workspace root does not exist",
            )
        if not isinstance(catalog, SegmentCatalog):
            raise TypeError("catalog must be SegmentCatalog")
        if not isinstance(codec, SegmentRowCodec):
            raise TypeError("codec must implement SegmentRowCodec")
        extension = codec.file_extension
        if (
            not isinstance(extension, str)
            or not extension.startswith(".")
            or "/" in extension
            or "\\" in extension
        ):
            raise ValueError("codec file_extension is invalid")
        _text(codec.format_id, "codec format")
        self._root = root
        self._catalog = catalog
        self._codec = codec
        self._lease = StorageWriterLease(root / ".storage-writer.lock")
        self._lease.acquire()
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._lease.close()
        self._closed = True

    def __enter__(self) -> SegmentedIngestWriter:
        self._require_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def publish(
        self,
        segment_id: str,
        rows: Iterable[CanonicalObservationRow],
        *,
        fault_hook: Callable[[str], None] | None = None,
        now_ns: int | None = None,
    ) -> SegmentPublishResult:
        self._require_open()
        _uuid7(segment_id, "segment_id")
        materialized = tuple(rows)
        evidence = summarize_canonical_rows(materialized)
        protocol, run_id, generation, partition = _segment_context(materialized)
        created_at_ns = time.time_ns() if now_ns is None else now_ns
        _non_negative(created_at_ns, "publish time")
        partition_date, partition_hour = partition.split("/", 1)
        directory = PurePosixPath(
            "bulk",
            f"protocol={protocol.value.lower()}",
            f"date={partition_date}",
            partition_hour,
            f"run_id={run_id}",
            f"schema={evidence.schema_version}",
        )
        filename = f"segment-{segment_id}{self._codec.file_extension}"
        relative_path = str(directory / filename)
        temp_relative_path = str(directory / f".{filename}.partial")
        preparation = SegmentPreparation(
            segment_id=segment_id,
            protocol=protocol,
            partition=partition,
            schema_version=evidence.schema_version,
            row_count=evidence.row_count,
            min_received_at_ns=evidence.min_received_at_ns,
            max_received_at_ns=evidence.max_received_at_ns,
            run_id=run_id,
            worker_generation=generation,
            relative_path=relative_path,
            temp_relative_path=temp_relative_path,
            codec_format=self._codec.format_id,
            semantic_sha256=evidence.semantic_sha256,
            primary_key_sha256=evidence.primary_key_sha256,
            primary_keys=evidence.primary_keys,
            created_at_ns=created_at_ns,
        )
        existing = self._catalog.prepare(preparation)
        if existing.state is SegmentState.COMMITTED:
            final = self._path(relative_path)
            measurement = self._verify_file(existing, final)
            if existing.byte_count != measurement[0] or existing.content_sha256 != measurement[1]:
                raise SegmentedIngestError(
                    "SEGMENT_COMMITTED_CONTENT_CHANGED",
                    "committed segment no longer matches its index",
                )
            return SegmentPublishResult(existing, resumed=True)
        if existing.state is not SegmentState.PREPARING:
            raise SegmentedIngestError(
                "SEGMENT_STATE_CONFLICT",
                "segment is not publishable in its current state",
            )
        _call_fault(fault_hook, "after_prepare")
        final = self._path(relative_path)
        temporary = self._path(temp_relative_path)
        final.parent.mkdir(parents=True, exist_ok=True)
        if final.exists() or temporary.exists():
            raise SegmentedIngestError(
                "SEGMENT_PATH_CONFLICT",
                "prepared segment path already exists and requires recovery",
            )
        self._codec.write_rows(temporary, materialized)
        _fsync_file(temporary)
        _call_fault(fault_hook, "after_temp_write")
        self._codec.validate_footer(temporary)
        actual_rows = self._codec.read_rows(temporary)
        _require_same_rows(evidence, actual_rows)
        _call_fault(fault_hook, "after_footer_validation")
        byte_count, content_sha256 = _measure(temporary)
        os.replace(temporary, final)
        _call_fault(fault_hook, "after_atomic_rename")
        committed = self._catalog.commit(
            segment_id,
            byte_count=byte_count,
            content_sha256=content_sha256,
            committed_at_ns=created_at_ns,
        )
        _call_fault(fault_hook, "after_catalog_commit")
        return SegmentPublishResult(committed, resumed=False)

    def recover(self, *, now_ns: int | None = None) -> SegmentRecoveryReport:
        self._require_open()
        timestamp = time.time_ns() if now_ns is None else now_ns
        _non_negative(timestamp, "recovery time")
        resumed: list[str] = []
        quarantined: list[str] = []
        missing: list[str] = []
        corrupt: list[str] = []
        artifact_missing: list[str] = []
        records = self._catalog.list_segments()
        referenced = {record.preparation.relative_path for record in records} | {
            record.preparation.temp_relative_path for record in records
        }
        for record in records:
            final = self._path(record.preparation.relative_path)
            temporary = self._path(record.preparation.temp_relative_path)
            if record.state is SegmentState.PREPARING:
                candidate = final if final.exists() else temporary if temporary.exists() else None
                if candidate is None:
                    self._catalog.mark_state(
                        record.preparation.segment_id,
                        SegmentState.INCOMPLETE,
                        "PREPARED_FILE_MISSING",
                    )
                    self._event(
                        record,
                        "MARKED_INCOMPLETE",
                        None,
                        "PREPARED_FILE_MISSING",
                        timestamp,
                    )
                    missing.append(record.preparation.segment_id)
                    continue
                try:
                    byte_count, content_sha256 = self._verify_file(record, candidate)
                except Exception:
                    quarantined_path = self._quarantine(candidate, timestamp)
                    self._catalog.mark_state(
                        record.preparation.segment_id,
                        SegmentState.QUARANTINED,
                        "PREPARED_FILE_INVALID",
                    )
                    self._event(
                        record,
                        "QUARANTINED_PARTIAL",
                        quarantined_path,
                        "PREPARED_FILE_INVALID",
                        timestamp,
                    )
                    quarantined.append(quarantined_path)
                    continue
                if candidate == temporary:
                    final.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(temporary, final)
                self._catalog.commit(
                    record.preparation.segment_id,
                    byte_count=byte_count,
                    content_sha256=content_sha256,
                    committed_at_ns=record.preparation.created_at_ns,
                )
                self._event(
                    record,
                    "RESUMED_COMMIT",
                    record.preparation.relative_path,
                    "VALID",
                    timestamp,
                )
                resumed.append(record.preparation.segment_id)
                continue
            if record.state is not SegmentState.COMMITTED:
                continue
            if not final.exists():
                self._catalog.mark_state(
                    record.preparation.segment_id,
                    SegmentState.MISSING,
                    "COMMITTED_FILE_MISSING",
                )
                self._event(record, "MARKED_MISSING", None, "COMMITTED_FILE_MISSING", timestamp)
                missing.append(record.preparation.segment_id)
                continue
            try:
                byte_count, content_sha256 = self._verify_file(record, final)
                if byte_count != record.byte_count or content_sha256 != record.content_sha256:
                    raise SegmentedIngestError(
                        "SEGMENT_COMMITTED_CONTENT_CHANGED",
                        "committed file hash or size changed",
                    )
            except Exception:
                quarantined_path = self._quarantine(final, timestamp)
                self._catalog.mark_state(
                    record.preparation.segment_id,
                    SegmentState.CORRUPT,
                    "COMMITTED_FILE_INVALID",
                )
                self._event(
                    record,
                    "QUARANTINED_CORRUPT",
                    quarantined_path,
                    "COMMITTED_FILE_INVALID",
                    timestamp,
                )
                quarantined.append(quarantined_path)
                corrupt.append(record.preparation.segment_id)
                continue
            if not self._catalog.artifact_exists(record.preparation.segment_id):
                self._catalog.mark_state(
                    record.preparation.segment_id,
                    SegmentState.INCOMPLETE,
                    "ARTIFACT_INDEX_MISSING",
                )
                self._event(
                    record,
                    "ARTIFACT_INDEX_MISSING",
                    record.preparation.relative_path,
                    "ARTIFACT_INDEX_MISSING",
                    timestamp,
                )
                artifact_missing.append(record.preparation.segment_id)

        segment_root = self._root / "bulk"
        if segment_root.exists():
            for path in sorted(item for item in segment_root.rglob("*") if item.is_file()):
                relative = path.relative_to(self._root).as_posix()
                if relative in referenced:
                    continue
                quarantined_path = self._quarantine(path, timestamp)
                self._catalog.append_recovery_event(
                    segment_id=None,
                    kind="QUARANTINED_ORPHAN",
                    relative_path=quarantined_path,
                    reason="UNREFERENCED_SEGMENT_FILE",
                    created_at_ns=timestamp,
                )
                quarantined.append(quarantined_path)
        incomplete = bool(quarantined or missing or corrupt or artifact_missing)
        return SegmentRecoveryReport(
            completeness=(
                SegmentCompleteness.INCONCLUSIVE if incomplete else SegmentCompleteness.COMPLETE
            ),
            resumed_segments=tuple(resumed),
            quarantined_paths=tuple(quarantined),
            missing_segments=tuple(missing),
            corrupt_segments=tuple(corrupt),
            artifact_missing_segments=tuple(artifact_missing),
        )

    def _verify_file(self, record: SegmentRecord, path: Path) -> tuple[int, str]:
        if not path.is_file():
            raise SegmentedIngestError("SEGMENT_FILE_MISSING", "segment file is missing")
        self._codec.validate_footer(path)
        actual_rows = self._codec.read_rows(path)
        _require_same_rows(
            CanonicalRowSetEvidence(
                schema_version=record.preparation.schema_version,
                row_count=record.preparation.row_count,
                semantic_sha256=record.preparation.semantic_sha256,
                primary_key_sha256=record.preparation.primary_key_sha256,
                primary_keys=record.preparation.primary_keys,
                min_received_at_ns=record.preparation.min_received_at_ns,
                max_received_at_ns=record.preparation.max_received_at_ns,
            ),
            actual_rows,
        )
        return _measure(path)

    def _quarantine(self, path: Path, timestamp: int) -> str:
        quarantine = self._root / "quarantine"
        quarantine.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(path.relative_to(self._root).as_posix().encode("utf-8")).hexdigest()
        destination = quarantine / f"{timestamp}-{digest[:16]}-{path.name}"
        os.replace(path, destination)
        return destination.relative_to(self._root).as_posix()

    def _event(
        self,
        record: SegmentRecord,
        kind: str,
        relative_path: str | None,
        reason: str,
        timestamp: int,
    ) -> None:
        self._catalog.append_recovery_event(
            segment_id=record.preparation.segment_id,
            kind=kind,
            relative_path=relative_path,
            reason=reason,
            created_at_ns=timestamp,
        )

    def _path(self, relative_path: str) -> Path:
        normalized = _relative_path(relative_path, "segment relative path")
        candidate = (self._root / Path(*PurePosixPath(normalized).parts)).resolve()
        try:
            candidate.relative_to(self._root)
        except ValueError as cause:
            raise SegmentedIngestError(
                "SEGMENT_PATH_ESCAPE",
                "segment path escapes the workspace",
            ) from cause
        return candidate

    def _require_open(self) -> None:
        if self._closed:
            raise SegmentedIngestError("SEGMENT_WRITER_CLOSED", "storage writer is closed")


def evaluate_migration_parity(
    sqlite_rows: Iterable[CanonicalObservationRow],
    segment_rows: Iterable[CanonicalObservationRow],
    query_rows: Iterable[CanonicalObservationRow],
) -> MigrationParityResult:
    sqlite_evidence = summarize_canonical_rows(sqlite_rows)
    segment_evidence = summarize_canonical_rows(segment_rows)
    query_evidence = summarize_canonical_rows(query_rows)
    reasons: list[str] = []
    for label, actual in (("SEGMENT", segment_evidence), ("QUERY", query_evidence)):
        if actual.schema_version != sqlite_evidence.schema_version:
            reasons.append(f"{label}_SCHEMA_MISMATCH")
        if actual.row_count != sqlite_evidence.row_count:
            reasons.append(f"{label}_ROW_COUNT_MISMATCH")
        if actual.primary_keys != sqlite_evidence.primary_keys:
            reasons.append(f"{label}_PRIMARY_KEY_MISMATCH")
        if actual.primary_key_sha256 != sqlite_evidence.primary_key_sha256:
            reasons.append(f"{label}_PRIMARY_KEY_DIGEST_MISMATCH")
        if actual.semantic_sha256 != sqlite_evidence.semantic_sha256:
            reasons.append(f"{label}_SEMANTIC_DIGEST_MISMATCH")
    return MigrationParityResult(
        sqlite=sqlite_evidence,
        segment=segment_evidence,
        query=query_evidence,
        m3_open=not reasons,
        mismatch_reasons=tuple(reasons),
    )


def _segment_context(
    rows: tuple[CanonicalObservationRow, ...],
) -> tuple[IngestProtocol, str, int, str]:
    protocols = {row.protocol for row in rows}
    run_ids = {row.run_id for row in rows}
    generations = {row.worker_generation for row in rows}
    partitions = set()
    for row in rows:
        received = datetime.fromtimestamp(row.received_at_ns / 1_000_000_000, tz=UTC)
        partitions.add(f"{received.date().isoformat()}/hour={received.hour:02d}")
    if any(len(values) != 1 for values in (protocols, run_ids, generations, partitions)):
        raise SegmentedIngestError(
            "SEGMENT_CONTEXT_MIXED",
            "one segment cannot mix protocol, run, generation or UTC partition",
        )
    return (
        next(iter(protocols)),
        next(iter(run_ids)),
        next(iter(generations)),
        next(iter(partitions)),
    )


def _require_same_rows(
    expected: CanonicalRowSetEvidence,
    actual_rows: Iterable[CanonicalObservationRow],
) -> None:
    actual = summarize_canonical_rows(actual_rows)
    if actual != expected:
        raise SegmentedIngestError(
            "SEGMENT_ROWSET_MISMATCH",
            "segment contents differ from the prepared canonical row set",
        )


def _record_from_row(row: sqlite3.Row) -> SegmentRecord:
    try:
        primary_keys = tuple(json.loads(row["primary_keys_json"]))
        preparation = SegmentPreparation(
            segment_id=row["id"],
            protocol=IngestProtocol(row["protocol"]),
            partition=row["partition_key"],
            schema_version=int(row["schema_version"]),
            row_count=int(row["row_count"]),
            min_received_at_ns=int(row["min_received_at_ns"]),
            max_received_at_ns=int(row["max_received_at_ns"]),
            run_id=row["run_id"],
            worker_generation=int(row["worker_generation"]),
            relative_path=row["relative_path"],
            temp_relative_path=row["temp_relative_path"],
            codec_format=row["codec_format"],
            semantic_sha256=row["semantic_sha256"],
            primary_key_sha256=row["primary_key_sha256"],
            primary_keys=primary_keys,
            created_at_ns=int(row["created_at_ns"]),
        )
        state = SegmentState(row["state"])
    except (TypeError, ValueError, json.JSONDecodeError) as cause:
        raise SegmentedIngestError(
            "SEGMENT_CATALOG_RECORD_INVALID",
            "segment catalog record is invalid",
        ) from cause
    return SegmentRecord(
        preparation=preparation,
        state=state,
        byte_count=None if row["byte_count"] is None else int(row["byte_count"]),
        content_sha256=row["content_sha256"],
        committed_at_ns=(None if row["committed_at_ns"] is None else int(row["committed_at_ns"])),
        recovery_reason=row["recovery_reason"],
    )


def _measure(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _preparation_identity(preparation: SegmentPreparation) -> tuple[object, ...]:
    return (
        preparation.segment_id,
        preparation.protocol,
        preparation.partition,
        preparation.schema_version,
        preparation.row_count,
        preparation.min_received_at_ns,
        preparation.max_received_at_ns,
        preparation.run_id,
        preparation.worker_generation,
        preparation.relative_path,
        preparation.temp_relative_path,
        preparation.codec_format,
        preparation.semantic_sha256,
        preparation.primary_key_sha256,
        preparation.primary_keys,
    )


def _fsync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _call_fault(hook: Callable[[str], None] | None, phase: str) -> None:
    if hook is not None:
        hook(phase)


def _lock_stream(stream: object) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_stream(stream: object) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _relative_path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} is required")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts or "\\" in value:
        raise ValueError(f"{label} must be a normalized relative POSIX path")
    if str(path) != value:
        raise ValueError(f"{label} must be normalized")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > 4096:
        raise ValueError(f"{label} must be bounded non-empty text")
    return value


def _uuid7(value: object, label: str) -> str:
    if not isinstance(value, str) or _UUID7.fullmatch(value) is None:
        raise ValueError(f"{label} must be a canonical UUIDv7")
    return value


def _sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _non_negative(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value
