"""Recoverable, reference-safe retention for committed bulk segments."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from .segment_writer import StorageWriterLease
from .segmented_ingest import SegmentedIngestError
from .workspace_policy import validate_local_workspace

_RETENTION_SCHEMA_VERSION = 1
_SHA256_LENGTH = 64


class RetentionItemState(str, Enum):
    MARKED = "MARKED"
    TOMBSTONED = "TOMBSTONED"
    FILES_DELETED = "FILES_DELETED"
    AUDITED = "AUDITED"
    FAILED = "FAILED"


class RetentionGuardKind(str, Enum):
    LOCKED = "LOCKED"
    OPEN = "OPEN"
    LEGAL_HOLD = "LEGAL_HOLD"


class RetentionReferenceKind(str, Enum):
    SEGMENT = "SEGMENT"
    ARTIFACT = "ARTIFACT"


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    days: int
    byte_quota: int

    def __post_init__(self) -> None:
        if isinstance(self.days, bool) or not isinstance(self.days, int) or self.days < 1:
            raise ValueError("days must be a positive integer")
        if (
            isinstance(self.byte_quota, bool)
            or not isinstance(self.byte_quota, int)
            or self.byte_quota < 1
        ):
            raise ValueError("byte_quota must be a positive integer")


@dataclass(frozen=True, slots=True)
class RetentionQueryLease:
    lease_id: str
    segment_ids: tuple[str, ...]
    process_id: int
    acquired_at_ns: int
    expires_at_ns: int


@dataclass(frozen=True, slots=True)
class RetentionAuditRecord:
    sequence: int
    sweep_id: str
    segment_id: str
    reason: str
    relative_path: str
    content_sha256: str
    byte_count: int
    marked_at_ns: int
    tombstoned_at_ns: int
    deleted_at_ns: int
    audited_at_ns: int
    previous_sha256: str
    entry_sha256: str


@dataclass(frozen=True, slots=True)
class RetentionSweepReport:
    sweep_id: str | None
    resumed_sweep_ids: tuple[str, ...]
    selected_segment_ids: tuple[str, ...]
    protected_segment_ids: tuple[str, ...]
    deleted_segment_ids: tuple[str, ...]
    deleted_bytes: int
    retained_bytes: int
    quota_satisfied: bool


@dataclass(frozen=True, slots=True)
class RetentionSweepCandidate:
    segment_id: str
    run_id: str
    relative_path: str
    content_sha256: str
    byte_count: int
    committed_at_ns: int
    reason: str
    source: str
    state: str


@dataclass(frozen=True, slots=True)
class RetentionSweepPreview:
    policy: RetentionPolicy
    previewed_at_ns: int
    candidates: tuple[RetentionSweepCandidate, ...]
    protected_segment_ids: tuple[str, ...]
    retained_bytes: int
    projected_retained_bytes: int
    quota_satisfied: bool
    preview_sha256: str


@dataclass(frozen=True, slots=True)
class RetentionDiskPreflight:
    expected_output_bytes: int
    required_free_bytes: int
    actual_free_bytes: int
    sufficient: bool


@dataclass(frozen=True, slots=True)
class _Candidate:
    segment_id: str
    run_id: str
    relative_path: str
    content_sha256: str
    byte_count: int
    committed_at_ns: int
    reason: str


class RetentionStore:
    """Small SQLite control plane shared by queries and the retention sweeper."""

    def __init__(self, catalog_path: Path | str) -> None:
        self.path = Path(catalog_path)
        if not self.path.is_absolute() or not self.path.parent.is_dir():
            raise SegmentedIngestError(
                "RETENTION_CATALOG_PATH_INVALID",
                "retention requires an absolute segment catalog in an existing workspace",
            )
        validate_local_workspace(self.path.parent)
        self._initialize_schema()

    def set_run_guard(
        self,
        run_id: str,
        kind: RetentionGuardKind,
        *,
        enabled: bool,
        now_ns: int | None = None,
    ) -> None:
        _uuid_text(run_id, "run_id")
        if not isinstance(kind, RetentionGuardKind):
            raise TypeError("kind must be RetentionGuardKind")
        timestamp = _timestamp(now_ns)
        with self._transaction() as connection:
            if enabled:
                active = connection.execute(
                    """
                    SELECT 1 FROM retention_item
                    WHERE run_id = ? AND state IN ('MARKED','TOMBSTONED','FILES_DELETED')
                    """,
                    (run_id,),
                ).fetchone()
                if active is not None:
                    raise SegmentedIngestError(
                        "RETENTION_GUARD_TOO_LATE",
                        "run guard cannot be added after retention mark",
                    )
                connection.execute(
                    """
                    INSERT INTO retention_run_guard(run_id, kind, created_at_ns)
                    VALUES (?, ?, ?)
                    ON CONFLICT(run_id, kind) DO NOTHING
                    """,
                    (run_id, kind.value, timestamp),
                )
            else:
                connection.execute(
                    "DELETE FROM retention_run_guard WHERE run_id = ? AND kind = ?",
                    (run_id, kind.value),
                )

    def add_reference(
        self,
        reference_id: str,
        segment_id: str,
        kind: RetentionReferenceKind,
        *,
        owner_id: str,
        now_ns: int | None = None,
    ) -> None:
        _nonempty(reference_id, "reference_id")
        _uuid_text(segment_id, "segment_id")
        if not isinstance(kind, RetentionReferenceKind):
            raise TypeError("kind must be RetentionReferenceKind")
        _nonempty(owner_id, "owner_id")
        timestamp = _timestamp(now_ns)
        with self._transaction() as connection:
            segment = connection.execute(
                "SELECT state FROM segment_index WHERE id = ?",
                (segment_id,),
            ).fetchone()
            marked = connection.execute(
                """
                SELECT 1 FROM retention_item
                WHERE segment_id = ? AND state IN ('MARKED','TOMBSTONED','FILES_DELETED')
                """,
                (segment_id,),
            ).fetchone()
            if segment is None or segment["state"] != "COMMITTED" or marked is not None:
                raise SegmentedIngestError(
                    "RETENTION_REFERENCE_TARGET_UNAVAILABLE",
                    "reference target is not an available committed segment",
                )
            connection.execute(
                """
                INSERT INTO retention_reference(
                    reference_id, segment_id, kind, owner_id, created_at_ns
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (reference_id, segment_id, kind.value, owner_id, timestamp),
            )

    def remove_reference(self, reference_id: str) -> None:
        _nonempty(reference_id, "reference_id")
        with self._transaction() as connection:
            connection.execute(
                "DELETE FROM retention_reference WHERE reference_id = ?",
                (reference_id,),
            )

    def set_benchmark_active(self, active: bool, *, now_ns: int | None = None) -> None:
        if not isinstance(active, bool):
            raise TypeError("active must be bool")
        timestamp = _timestamp(now_ns)
        with self._transaction() as connection:
            if active:
                sweep = connection.execute(
                    "SELECT 1 FROM retention_sweep WHERE state = 'ACTIVE' LIMIT 1"
                ).fetchone()
                if sweep is not None:
                    raise SegmentedIngestError(
                        "RETENTION_BENCHMARK_TOO_LATE",
                        "benchmark cannot start during an active retention sweep",
                    )
                connection.execute(
                    """
                    INSERT INTO retention_pause(kind, created_at_ns)
                    VALUES ('BENCHMARK', ?)
                    ON CONFLICT(kind) DO NOTHING
                    """,
                    (timestamp,),
                )
            else:
                connection.execute("DELETE FROM retention_pause WHERE kind = 'BENCHMARK'")

    def list_audit(self) -> tuple[RetentionAuditRecord, ...]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM retention_audit ORDER BY sequence").fetchall()
        return tuple(RetentionAuditRecord(**dict(row)) for row in rows)

    def verify_audit_chain(self) -> tuple[RetentionAuditRecord, ...]:
        records = self.list_audit()
        previous = "0" * _SHA256_LENGTH
        for record in records:
            if record.previous_sha256 != previous:
                raise SegmentedIngestError(
                    "RETENTION_AUDIT_CHAIN_BROKEN",
                    "retention audit previous hash is invalid",
                )
            expected = _audit_hash(record, previous)
            if record.entry_sha256 != expected:
                raise SegmentedIngestError(
                    "RETENTION_AUDIT_CHAIN_BROKEN",
                    "retention audit entry hash is invalid",
                )
            previous = record.entry_sha256
        return records

    def _initialize_schema(self) -> None:
        with self._connect() as connection:
            catalog = connection.execute(
                "SELECT version FROM segment_catalog_schema WHERE singleton = 1"
            ).fetchone()
            if catalog is None:
                raise SegmentedIngestError(
                    "RETENTION_SEGMENT_CATALOG_MISSING",
                    "retention requires an initialized segment catalog",
                )
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS retention_schema (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    version INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS retention_run_guard (
                    run_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('LOCKED','OPEN','LEGAL_HOLD')),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    PRIMARY KEY(run_id, kind)
                );
                CREATE TABLE IF NOT EXISTS retention_reference (
                    reference_id TEXT PRIMARY KEY,
                    segment_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('SEGMENT','ARTIFACT')),
                    owner_id TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0)
                );
                CREATE INDEX IF NOT EXISTS retention_reference_segment
                    ON retention_reference(segment_id);
                CREATE TABLE IF NOT EXISTS retention_query_lease (
                    lease_id TEXT NOT NULL,
                    segment_id TEXT NOT NULL,
                    process_id INTEGER NOT NULL CHECK (process_id >= 1),
                    acquired_at_ns INTEGER NOT NULL CHECK (acquired_at_ns >= 0),
                    expires_at_ns INTEGER NOT NULL CHECK (expires_at_ns > acquired_at_ns),
                    PRIMARY KEY(lease_id, segment_id)
                );
                CREATE INDEX IF NOT EXISTS retention_query_lease_segment
                    ON retention_query_lease(segment_id, expires_at_ns);
                CREATE TABLE IF NOT EXISTS retention_sweep (
                    sweep_id TEXT PRIMARY KEY,
                    policy_days INTEGER NOT NULL CHECK (policy_days >= 1),
                    byte_quota INTEGER NOT NULL CHECK (byte_quota >= 1),
                    started_at_ns INTEGER NOT NULL CHECK (started_at_ns >= 0),
                    completed_at_ns INTEGER CHECK (completed_at_ns >= 0),
                    state TEXT NOT NULL CHECK (state IN ('ACTIVE','COMPLETE','FAILED'))
                );
                CREATE TABLE IF NOT EXISTS retention_item (
                    sweep_id TEXT NOT NULL REFERENCES retention_sweep(sweep_id),
                    segment_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    relative_path TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
                    committed_at_ns INTEGER NOT NULL CHECK (committed_at_ns >= 0),
                    reason TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN (
                        'MARKED','TOMBSTONED','FILES_DELETED','AUDITED','FAILED'
                    )),
                    marked_at_ns INTEGER NOT NULL CHECK (marked_at_ns >= 0),
                    tombstoned_at_ns INTEGER,
                    deleted_at_ns INTEGER,
                    audited_at_ns INTEGER,
                    failure_reason TEXT
                );
                CREATE INDEX IF NOT EXISTS retention_item_sweep
                    ON retention_item(sweep_id, state, segment_id);
                CREATE TABLE IF NOT EXISTS retention_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    sweep_id TEXT NOT NULL,
                    segment_id TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    relative_path TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
                    marked_at_ns INTEGER NOT NULL,
                    tombstoned_at_ns INTEGER NOT NULL,
                    deleted_at_ns INTEGER NOT NULL,
                    audited_at_ns INTEGER NOT NULL,
                    previous_sha256 TEXT NOT NULL,
                    entry_sha256 TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS retention_pause (
                    kind TEXT PRIMARY KEY CHECK (kind = 'BENCHMARK'),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0)
                );
                """
            )
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT version FROM retention_schema WHERE singleton = 1"
            ).fetchone()
            if row is None:
                connection.execute(
                    "INSERT INTO retention_schema(singleton, version) VALUES (1, ?)",
                    (_RETENTION_SCHEMA_VERSION,),
                )
            elif int(row["version"]) != _RETENTION_SCHEMA_VERSION:
                raise SegmentedIngestError(
                    "RETENTION_SCHEMA_UNSUPPORTED",
                    "retention schema version is unsupported",
                )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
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


class QueryLeaseRegistry:
    """Cross-process SQLite leases protecting exact segment snapshots."""

    def __init__(self, catalog_path: Path | str, *, lease_ttl_ns: int = 600_000_000_000) -> None:
        if (
            isinstance(lease_ttl_ns, bool)
            or not isinstance(lease_ttl_ns, int)
            or lease_ttl_ns < 1_000_000_000
        ):
            raise ValueError("lease_ttl_ns must be at least one second")
        self._store = RetentionStore(catalog_path)
        self._ttl_ns = lease_ttl_ns

    @contextmanager
    def acquire(
        self,
        segment_ids: Sequence[str],
        *,
        now_ns: int | None = None,
    ) -> Iterator[RetentionQueryLease]:
        identifiers = tuple(segment_ids)
        if not identifiers or len(set(identifiers)) != len(identifiers):
            raise ValueError("segment_ids must be non-empty and unique")
        for identifier in identifiers:
            _uuid_text(identifier, "segment_id")
        acquired = _timestamp(now_ns)
        lease = RetentionQueryLease(
            lease_id=str(uuid.uuid4()),
            segment_ids=identifiers,
            process_id=os.getpid(),
            acquired_at_ns=acquired,
            expires_at_ns=acquired + self._ttl_ns,
        )
        with self._store._transaction() as connection:
            _reap_stale_query_leases(connection, acquired)
            placeholders = ",".join("?" for _ in identifiers)
            available = connection.execute(
                f"""
                SELECT id FROM segment_index
                WHERE id IN ({placeholders}) AND state = 'COMMITTED'
                """,
                identifiers,
            ).fetchall()
            marked = connection.execute(
                f"""
                SELECT segment_id FROM retention_item
                WHERE segment_id IN ({placeholders})
                  AND state IN ('MARKED','TOMBSTONED','FILES_DELETED')
                """,
                identifiers,
            ).fetchall()
            if len(available) != len(identifiers) or marked:
                raise SegmentedIngestError(
                    "QUERY_LEASE_SEGMENT_UNAVAILABLE",
                    "query snapshot contains a retired or unavailable segment",
                )
            connection.executemany(
                """
                INSERT INTO retention_query_lease(
                    lease_id, segment_id, process_id, acquired_at_ns, expires_at_ns
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    (
                        lease.lease_id,
                        segment_id,
                        lease.process_id,
                        lease.acquired_at_ns,
                        lease.expires_at_ns,
                    )
                    for segment_id in identifiers
                ),
            )
        try:
            yield lease
        finally:
            with self._store._transaction() as connection:
                connection.execute(
                    "DELETE FROM retention_query_lease WHERE lease_id = ?",
                    (lease.lease_id,),
                )


class RetentionManager:
    """Execute and recover mark, drain, tombstone, delete and audit phases."""

    def __init__(self, workspace_root: Path | str, *, catalog_path: Path | str) -> None:
        requested_root = Path(workspace_root)
        validate_local_workspace(requested_root)
        self._root = requested_root.resolve()
        self._store = RetentionStore(catalog_path)
        if self._store.path.parent.resolve() != self._root:
            raise SegmentedIngestError(
                "RETENTION_CATALOG_OUTSIDE_WORKSPACE",
                "retention catalog must be directly inside the workspace",
            )

    @property
    def store(self) -> RetentionStore:
        return self._store

    def preflight_expected_output(self, expected_output_bytes: int) -> RetentionDiskPreflight:
        if (
            isinstance(expected_output_bytes, bool)
            or not isinstance(expected_output_bytes, int)
            or expected_output_bytes < 0
        ):
            raise ValueError("expected_output_bytes must be a non-negative integer")
        actual = shutil.disk_usage(self._root).free
        required = expected_output_bytes * 2
        return RetentionDiskPreflight(
            expected_output_bytes=expected_output_bytes,
            required_free_bytes=required,
            actual_free_bytes=actual,
            sufficient=actual >= required,
        )

    def sweep(
        self,
        policy: RetentionPolicy,
        *,
        now_ns: int | None = None,
        lease_drain_timeout_ms: int = 5_000,
        fault_hook: Callable[[str], None] | None = None,
        expected_preview_sha256: str | None = None,
    ) -> RetentionSweepReport:
        if not isinstance(policy, RetentionPolicy):
            raise TypeError("policy must be RetentionPolicy")
        if (
            isinstance(lease_drain_timeout_ms, bool)
            or not isinstance(lease_drain_timeout_ms, int)
            or lease_drain_timeout_ms < 1
        ):
            raise ValueError("lease_drain_timeout_ms must be a positive integer")
        timestamp = _timestamp(now_ns)
        writer_lease = StorageWriterLease(self._root / ".storage-writer.lock")
        with writer_lease:
            self._assert_not_paused()
            if expected_preview_sha256 is not None:
                _nonempty(expected_preview_sha256, "expected_preview_sha256")
                preview = self._preview_locked(policy, timestamp)
                if preview.preview_sha256 != expected_preview_sha256:
                    raise SegmentedIngestError(
                        "RETENTION_PREVIEW_CHANGED",
                        "retention candidates changed after approval; run preflight again",
                    )
            resumed = self._recover_unfinished(
                timestamp,
                lease_drain_timeout_ms=lease_drain_timeout_ms,
                fault_hook=fault_hook,
            )
            sweep_id, selected, protected = self._mark_candidates(policy, timestamp)
            if not selected:
                retained = self._retained_bytes()
                return RetentionSweepReport(
                    sweep_id=None,
                    resumed_sweep_ids=resumed,
                    selected_segment_ids=(),
                    protected_segment_ids=protected,
                    deleted_segment_ids=(),
                    deleted_bytes=0,
                    retained_bytes=retained,
                    quota_satisfied=retained <= policy.byte_quota,
                )
            _call_fault(fault_hook, "after_mark")
            self._finish_sweep(
                sweep_id,
                timestamp,
                lease_drain_timeout_ms=lease_drain_timeout_ms,
                fault_hook=fault_hook,
            )
            retained = self._retained_bytes()
            return RetentionSweepReport(
                sweep_id=sweep_id,
                resumed_sweep_ids=resumed,
                selected_segment_ids=tuple(candidate.segment_id for candidate in selected),
                protected_segment_ids=protected,
                deleted_segment_ids=tuple(candidate.segment_id for candidate in selected),
                deleted_bytes=sum(candidate.byte_count for candidate in selected),
                retained_bytes=retained,
                quota_satisfied=retained <= policy.byte_quota,
            )

    def preview(
        self,
        policy: RetentionPolicy,
        *,
        now_ns: int | None = None,
    ) -> RetentionSweepPreview:
        """Return the exact destructive set without changing catalog or files."""

        if not isinstance(policy, RetentionPolicy):
            raise TypeError("policy must be RetentionPolicy")
        timestamp = _timestamp(now_ns)
        writer_lease = StorageWriterLease(self._root / ".storage-writer.lock")
        with writer_lease:
            self._assert_not_paused()
            return self._preview_locked(policy, timestamp)

    def _preview_locked(
        self,
        policy: RetentionPolicy,
        now_ns: int,
    ) -> RetentionSweepPreview:
        with self._store._connect() as connection:
            pending_rows = connection.execute(
                """
                SELECT segment_id AS id, run_id, relative_path, content_sha256,
                       byte_count, committed_at_ns, reason, state
                FROM retention_item
                WHERE state IN ('MARKED','TOMBSTONED','FILES_DELETED')
                ORDER BY committed_at_ns, segment_id
                """
            ).fetchall()
            selected, protected, retained = self._select_candidates(
                connection,
                policy,
                now_ns,
                excluded_segment_ids={str(row["id"]) for row in pending_rows},
            )
            committed_ids = {
                str(row["id"])
                for row in connection.execute(
                    "SELECT id FROM segment_index WHERE state = 'COMMITTED'"
                ).fetchall()
            }
        candidates = tuple(
            RetentionSweepCandidate(
                segment_id=str(row["id"]),
                run_id=str(row["run_id"]),
                relative_path=str(row["relative_path"]),
                content_sha256=str(row["content_sha256"]),
                byte_count=int(row["byte_count"]),
                committed_at_ns=int(row["committed_at_ns"]),
                reason=str(row["reason"]),
                source="PENDING_RECOVERY",
                state=str(row["state"]),
            )
            for row in pending_rows
        ) + tuple(
            RetentionSweepCandidate(
                segment_id=item.segment_id,
                run_id=item.run_id,
                relative_path=item.relative_path,
                content_sha256=item.content_sha256,
                byte_count=item.byte_count,
                committed_at_ns=item.committed_at_ns,
                reason=item.reason,
                source="POLICY",
                state="COMMITTED",
            )
            for item in selected
        )
        projected = retained - sum(
            item.byte_count for item in candidates if item.segment_id in committed_ids
        )
        document = {
            "schema_version": "netverify-retention-preview/v1",
            "policy": {"days": policy.days, "byte_quota": policy.byte_quota},
            "previewed_at_ns": now_ns,
            "candidates": [
                {
                    "segment_id": item.segment_id,
                    "run_id": item.run_id,
                    "relative_path": item.relative_path,
                    "content_sha256": item.content_sha256,
                    "byte_count": item.byte_count,
                    "committed_at_ns": item.committed_at_ns,
                    "reason": item.reason,
                    "source": item.source,
                    "state": item.state,
                }
                for item in candidates
            ],
            "protected_segment_ids": list(protected),
            "retained_bytes": retained,
            "projected_retained_bytes": projected,
            "quota_satisfied": projected <= policy.byte_quota,
        }
        return RetentionSweepPreview(
            policy=policy,
            previewed_at_ns=now_ns,
            candidates=candidates,
            protected_segment_ids=protected,
            retained_bytes=retained,
            projected_retained_bytes=projected,
            quota_satisfied=projected <= policy.byte_quota,
            preview_sha256=_hash_document(document),
        )

    def _assert_not_paused(self) -> None:
        with self._store._connect() as connection:
            paused = connection.execute("SELECT 1 FROM retention_pause LIMIT 1").fetchone()
        if paused is not None:
            raise SegmentedIngestError(
                "RETENTION_BENCHMARK_ACTIVE",
                "retention purge is paused during benchmark execution",
            )

    def _recover_unfinished(
        self,
        now_ns: int,
        *,
        lease_drain_timeout_ms: int,
        fault_hook: Callable[[str], None] | None,
    ) -> tuple[str, ...]:
        with self._store._connect() as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT sweep_id FROM retention_item
                WHERE state IN ('MARKED','TOMBSTONED','FILES_DELETED')
                ORDER BY sweep_id
                """
            ).fetchall()
        identifiers = tuple(str(row["sweep_id"]) for row in rows)
        for sweep_id in identifiers:
            self._finish_sweep(
                sweep_id,
                now_ns,
                lease_drain_timeout_ms=lease_drain_timeout_ms,
                fault_hook=fault_hook,
            )
        return identifiers

    def _mark_candidates(
        self,
        policy: RetentionPolicy,
        now_ns: int,
    ) -> tuple[str, tuple[_Candidate, ...], tuple[str, ...]]:
        with self._store._transaction() as connection:
            candidates, protected, _ = self._select_candidates(
                connection, policy, now_ns
            )
            if not candidates:
                return "", (), protected
            for candidate in candidates:
                self._verify_candidate_file(candidate)
            sweep_id = str(uuid.uuid4())
            connection.execute(
                """
                INSERT INTO retention_sweep(
                    sweep_id, policy_days, byte_quota, started_at_ns, state
                ) VALUES (?, ?, ?, ?, 'ACTIVE')
                """,
                (sweep_id, policy.days, policy.byte_quota, now_ns),
            )
            connection.executemany(
                """
                INSERT INTO retention_item(
                    sweep_id, segment_id, run_id, relative_path, content_sha256,
                    byte_count, committed_at_ns, reason, state, marked_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'MARKED', ?)
                """,
                (
                    (
                        sweep_id,
                        candidate.segment_id,
                        candidate.run_id,
                        candidate.relative_path,
                        candidate.content_sha256,
                        candidate.byte_count,
                        candidate.committed_at_ns,
                        candidate.reason,
                        now_ns,
                    )
                    for candidate in candidates
                ),
            )
        return sweep_id, candidates, protected

    def _select_candidates(
        self,
        connection: sqlite3.Connection,
        policy: RetentionPolicy,
        now_ns: int,
        *,
        excluded_segment_ids: set[str] | None = None,
    ) -> tuple[tuple[_Candidate, ...], tuple[str, ...], int]:
        excluded = excluded_segment_ids or set()
        cutoff = max(0, now_ns - policy.days * 86_400_000_000_000)
        rows = connection.execute(
            """
            SELECT s.id, s.run_id, s.relative_path, s.content_sha256,
                   s.byte_count, s.committed_at_ns,
                   EXISTS(
                       SELECT 1 FROM retention_run_guard g WHERE g.run_id = s.run_id
                   ) AS guarded,
                   EXISTS(
                       SELECT 1 FROM retention_reference r WHERE r.segment_id = s.id
                   ) AS referenced
            FROM segment_index s
            WHERE s.state = 'COMMITTED'
            ORDER BY s.committed_at_ns, s.id
            """
        ).fetchall()
        protected = tuple(
            str(row["id"])
            for row in rows
            if str(row["id"]) not in excluded and (row["guarded"] or row["referenced"])
        )
        eligible = [
            row
            for row in rows
            if str(row["id"]) not in excluded and not row["guarded"] and not row["referenced"]
        ]
        age_ids = {
            str(row["id"])
            for row in eligible
            if int(row["committed_at_ns"]) <= cutoff
        }
        selected_ids = set(age_ids)
        total_bytes = sum(int(row["byte_count"] or 0) for row in rows)
        removed_ids = selected_ids | excluded
        remaining_bytes = total_bytes - sum(
            int(row["byte_count"] or 0)
            for row in rows
            if str(row["id"]) in removed_ids
        )
        for row in eligible:
            identifier = str(row["id"])
            if remaining_bytes <= policy.byte_quota:
                break
            if identifier in selected_ids:
                continue
            selected_ids.add(identifier)
            remaining_bytes -= int(row["byte_count"] or 0)
        candidates = tuple(
            _candidate_from_row(
                row,
                age=identifier in age_ids,
                quota=identifier in selected_ids and identifier not in age_ids,
            )
            for row in eligible
            if (identifier := str(row["id"])) in selected_ids
        )
        return candidates, protected, total_bytes

    def _finish_sweep(
        self,
        sweep_id: str,
        now_ns: int,
        *,
        lease_drain_timeout_ms: int,
        fault_hook: Callable[[str], None] | None,
    ) -> None:
        marked = self._items(sweep_id, RetentionItemState.MARKED)
        if marked:
            self._drain_query_leases(
                tuple(candidate.segment_id for candidate in marked),
                now_ns,
                timeout_ms=lease_drain_timeout_ms,
            )
            _call_fault(fault_hook, "after_lease_drain")
            for candidate in marked:
                self._verify_candidate_file(candidate)
            with self._store._transaction() as connection:
                for candidate in marked:
                    active_reference = connection.execute(
                        "SELECT 1 FROM retention_reference WHERE segment_id = ?",
                        (candidate.segment_id,),
                    ).fetchone()
                    if active_reference is not None:
                        raise SegmentedIngestError(
                            "RETENTION_REFERENCE_APPEARED_AFTER_MARK",
                            "a reference appeared after retention mark",
                        )
                    connection.execute(
                        "DELETE FROM segment_recovery_event WHERE segment_id = ?",
                        (candidate.segment_id,),
                    )
                    connection.execute(
                        "DELETE FROM segment_artifact WHERE segment_id = ?",
                        (candidate.segment_id,),
                    )
                    deleted = connection.execute(
                        "DELETE FROM segment_index WHERE id = ? AND state = 'COMMITTED'",
                        (candidate.segment_id,),
                    )
                    if deleted.rowcount != 1:
                        raise SegmentedIngestError(
                            "RETENTION_TOMBSTONE_CONFLICT",
                            "retention candidate is no longer committed",
                        )
                    connection.execute(
                        """
                        UPDATE retention_item
                        SET state = 'TOMBSTONED', tombstoned_at_ns = ?
                        WHERE segment_id = ? AND state = 'MARKED'
                        """,
                        (now_ns, candidate.segment_id),
                    )
            _call_fault(fault_hook, "after_tombstone")

        tombstoned = self._items(sweep_id, RetentionItemState.TOMBSTONED)
        if tombstoned:
            for candidate in tombstoned:
                path = _workspace_path(self._root, candidate.relative_path)
                if path.exists():
                    self._verify_candidate_file(candidate)
                    path.unlink()
            with self._store._transaction() as connection:
                connection.execute(
                    """
                    UPDATE retention_item
                    SET state = 'FILES_DELETED', deleted_at_ns = ?
                    WHERE sweep_id = ? AND state = 'TOMBSTONED'
                    """,
                    (now_ns, sweep_id),
                )
            _call_fault(fault_hook, "after_file_delete")

        deleted = self._items(sweep_id, RetentionItemState.FILES_DELETED)
        if deleted:
            with self._store._transaction() as connection:
                for candidate in deleted:
                    row = connection.execute(
                        "SELECT * FROM retention_item WHERE segment_id = ?",
                        (candidate.segment_id,),
                    ).fetchone()
                    assert row is not None
                    previous_row = connection.execute(
                        "SELECT entry_sha256 FROM retention_audit ORDER BY sequence DESC LIMIT 1"
                    ).fetchone()
                    previous = (
                        "0" * _SHA256_LENGTH
                        if previous_row is None
                        else str(previous_row["entry_sha256"])
                    )
                    document = _audit_document(row, now_ns)
                    entry_hash = _hash_document({**document, "previous_sha256": previous})
                    connection.execute(
                        """
                        INSERT INTO retention_audit(
                            sweep_id, segment_id, reason, relative_path, content_sha256,
                            byte_count, marked_at_ns, tombstoned_at_ns, deleted_at_ns,
                            audited_at_ns, previous_sha256, entry_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            document["sweep_id"],
                            document["segment_id"],
                            document["reason"],
                            document["relative_path"],
                            document["content_sha256"],
                            document["byte_count"],
                            document["marked_at_ns"],
                            document["tombstoned_at_ns"],
                            document["deleted_at_ns"],
                            document["audited_at_ns"],
                            previous,
                            entry_hash,
                        ),
                    )
                    connection.execute(
                        """
                        UPDATE retention_item
                        SET state = 'AUDITED', audited_at_ns = ?
                        WHERE segment_id = ? AND state = 'FILES_DELETED'
                        """,
                        (now_ns, candidate.segment_id),
                    )
                connection.execute(
                    """
                    UPDATE retention_sweep
                    SET state = 'COMPLETE', completed_at_ns = ?
                    WHERE sweep_id = ?
                    """,
                    (now_ns, sweep_id),
                )
            _call_fault(fault_hook, "after_audit")

    def _drain_query_leases(
        self,
        segment_ids: tuple[str, ...],
        now_ns: int,
        *,
        timeout_ms: int,
    ) -> None:
        deadline = time.monotonic() + timeout_ms / 1000
        placeholders = ",".join("?" for _ in segment_ids)
        while True:
            with self._store._transaction() as connection:
                _reap_stale_query_leases(connection, now_ns)
                row = connection.execute(
                    f"""
                    SELECT COUNT(*) AS active FROM retention_query_lease
                    WHERE segment_id IN ({placeholders})
                    """,
                    segment_ids,
                ).fetchone()
                active = int(row["active"])
            if active == 0:
                return
            if time.monotonic() >= deadline:
                raise SegmentedIngestError(
                    "RETENTION_QUERY_LEASE_TIMEOUT",
                    "active analytics query leases did not drain before timeout",
                )
            time.sleep(0.01)

    def _items(self, sweep_id: str, state: RetentionItemState) -> tuple[_Candidate, ...]:
        with self._store._connect() as connection:
            rows = connection.execute(
                """
                SELECT segment_id AS id, run_id, relative_path, content_sha256,
                       byte_count, committed_at_ns, reason
                FROM retention_item
                WHERE sweep_id = ? AND state = ?
                ORDER BY committed_at_ns, segment_id
                """,
                (sweep_id, state.value),
            ).fetchall()
        return tuple(
            _Candidate(
                segment_id=str(row["id"]),
                run_id=str(row["run_id"]),
                relative_path=str(row["relative_path"]),
                content_sha256=str(row["content_sha256"]),
                byte_count=int(row["byte_count"]),
                committed_at_ns=int(row["committed_at_ns"]),
                reason=str(row["reason"]),
            )
            for row in rows
        )

    def _verify_candidate_file(self, candidate: _Candidate) -> None:
        path = _workspace_path(self._root, candidate.relative_path)
        if not path.is_file():
            raise SegmentedIngestError(
                "RETENTION_CANDIDATE_MISSING",
                "retention candidate file is missing before tombstone",
            )
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
        if size != candidate.byte_count or digest.hexdigest() != candidate.content_sha256:
            raise SegmentedIngestError(
                "RETENTION_CANDIDATE_CHANGED",
                "retention candidate bytes differ from committed metadata",
            )

    def _retained_bytes(self) -> int:
        with self._store._connect() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(SUM(byte_count), 0) AS total
                FROM segment_index WHERE state = 'COMMITTED'
                """
            ).fetchone()
        return int(row["total"])


def _candidate_from_row(row: sqlite3.Row, *, age: bool, quota: bool) -> _Candidate:
    reason = "AGE_AND_QUOTA" if age and quota else "AGE" if age else "QUOTA"
    return _Candidate(
        segment_id=str(row["id"]),
        run_id=str(row["run_id"]),
        relative_path=str(row["relative_path"]),
        content_sha256=str(row["content_sha256"]),
        byte_count=int(row["byte_count"]),
        committed_at_ns=int(row["committed_at_ns"]),
        reason=reason,
    )


def _workspace_path(root: Path, relative_path: str) -> Path:
    pure = PurePosixPath(relative_path)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise SegmentedIngestError(
            "RETENTION_PATH_INVALID",
            "retention candidate path is not workspace-relative",
        )
    candidate = root.joinpath(*pure.parts).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as cause:
        raise SegmentedIngestError(
            "RETENTION_PATH_OUTSIDE_WORKSPACE",
            "retention candidate path escapes the workspace",
        ) from cause
    return candidate


def _reap_stale_query_leases(connection: sqlite3.Connection, now_ns: int) -> None:
    rows = connection.execute(
        "SELECT DISTINCT lease_id, process_id, expires_at_ns FROM retention_query_lease"
    ).fetchall()
    stale = tuple(
        str(row["lease_id"])
        for row in rows
        if int(row["expires_at_ns"]) <= now_ns or not _process_alive(int(row["process_id"]))
    )
    connection.executemany(
        "DELETE FROM retention_query_lease WHERE lease_id = ?",
        ((lease_id,) for lease_id in stale),
    )


def _process_alive(process_id: int) -> bool:
    if process_id == os.getpid():
        return True
    try:
        os.kill(process_id, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _audit_document(row: sqlite3.Row, audited_at_ns: int) -> dict[str, object]:
    return {
        "sweep_id": str(row["sweep_id"]),
        "segment_id": str(row["segment_id"]),
        "reason": str(row["reason"]),
        "relative_path": str(row["relative_path"]),
        "content_sha256": str(row["content_sha256"]),
        "byte_count": int(row["byte_count"]),
        "marked_at_ns": int(row["marked_at_ns"]),
        "tombstoned_at_ns": int(row["tombstoned_at_ns"]),
        "deleted_at_ns": int(row["deleted_at_ns"]),
        "audited_at_ns": audited_at_ns,
    }


def _audit_hash(record: RetentionAuditRecord, previous: str) -> str:
    return _hash_document(
        {
            "sweep_id": record.sweep_id,
            "segment_id": record.segment_id,
            "reason": record.reason,
            "relative_path": record.relative_path,
            "content_sha256": record.content_sha256,
            "byte_count": record.byte_count,
            "marked_at_ns": record.marked_at_ns,
            "tombstoned_at_ns": record.tombstoned_at_ns,
            "deleted_at_ns": record.deleted_at_ns,
            "audited_at_ns": record.audited_at_ns,
            "previous_sha256": previous,
        }
    )


def _hash_document(document: object) -> str:
    encoded = json.dumps(
        document,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _timestamp(value: int | None) -> int:
    selected = time.time_ns() if value is None else value
    if isinstance(selected, bool) or not isinstance(selected, int) or selected < 0:
        raise ValueError("timestamp must be a non-negative integer")
    return selected


def _uuid_text(value: str, label: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string UUID")
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError) as cause:
        raise ValueError(f"{label} must be a UUID") from cause


def _nonempty(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{label} must be non-empty trimmed text")


def _call_fault(hook: Callable[[str], None] | None, phase: str) -> None:
    if hook is not None:
        hook(phase)
