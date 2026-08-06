"""Bounded typed analytics over a SQLite segment snapshot and committed Parquet."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import duckdb
import pyarrow as pa

from .parquet_codec import ParquetSegmentCodec
from .retention import QueryLeaseRegistry
from .segment_writer import SegmentCatalog, SegmentRecord, SegmentState
from .segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    SegmentedIngestError,
    canonical_row_from_bytes,
    summarize_canonical_rows,
)

_UUID7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_PARQUET_COLUMNS = (
    "event_id",
    "project_id",
    "run_id",
    "device_id",
    "listener_id",
    "worker_instance_id",
    "protocol",
    "schema_version",
    "worker_generation",
    "received_at_ns",
    "source_at_ns",
    "monotonic_ns",
    "source_sequence",
    "segment_sequence",
    "payload_json",
)
_SNAPSHOT_SCHEMA = pa.schema(
    (
        pa.field("file_path", pa.string(), nullable=False),
        pa.field("segment_id", pa.string(), nullable=False),
        pa.field("segment_content_sha256", pa.string(), nullable=False),
        pa.field("segment_partition", pa.string(), nullable=False),
        pa.field("segment_protocol", pa.string(), nullable=False),
        pa.field("segment_schema_version", pa.uint32(), nullable=False),
        pa.field("segment_row_count", pa.uint64(), nullable=False),
        pa.field("segment_byte_count", pa.uint64(), nullable=False),
        pa.field("segment_min_received_at_ns", pa.uint64(), nullable=False),
        pa.field("segment_max_received_at_ns", pa.uint64(), nullable=False),
        pa.field("segment_run_id", pa.string(), nullable=False),
        pa.field("segment_worker_generation", pa.uint32(), nullable=False),
    )
)


@dataclass(frozen=True, slots=True)
class DuckDbQueryLimits:
    max_segments: int = 128
    max_scan_rows: int = 2_000_000
    max_scan_bytes: int = 2 * 1024 * 1024 * 1024
    max_result_rows: int = 10_000
    max_filter_values: int = 200
    memory_limit_bytes: int = 256 * 1024 * 1024

    def __post_init__(self) -> None:
        for label, value, minimum in (
            ("max_segments", self.max_segments, 1),
            ("max_scan_rows", self.max_scan_rows, 1),
            ("max_scan_bytes", self.max_scan_bytes, 1024),
            ("max_result_rows", self.max_result_rows, 1),
            ("max_filter_values", self.max_filter_values, 1),
            ("memory_limit_bytes", self.memory_limit_bytes, 64 * 1024 * 1024),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{label} must be an integer of at least {minimum}")


@dataclass(frozen=True, slots=True)
class ObservationQueryCursor:
    received_at_ns: int
    event_id: str

    def __post_init__(self) -> None:
        _non_negative(self.received_at_ns, "cursor received_at_ns")
        _uuid7(self.event_id, "cursor event_id")


@dataclass(frozen=True, slots=True)
class ObservationAnalyticsQuery:
    project_id: str
    run_ids: tuple[str, ...] = ()
    protocols: tuple[IngestProtocol, ...] = ()
    device_ids: tuple[str, ...] = ()
    schema_versions: tuple[int, ...] = ()
    received_at_start_ns: int | None = None
    received_at_end_ns: int | None = None
    after: ObservationQueryCursor | None = None
    limit: int = 200

    def __post_init__(self) -> None:
        _uuid7(self.project_id, "project_id")
        _unique_uuid7(self.run_ids, "run_ids")
        _unique_uuid7(self.device_ids, "device_ids")
        if not isinstance(self.protocols, tuple) or any(
            not isinstance(protocol, IngestProtocol) for protocol in self.protocols
        ):
            raise TypeError("protocols must be a tuple of IngestProtocol values")
        if len(set(self.protocols)) != len(self.protocols):
            raise ValueError("protocols must be unique")
        if not isinstance(self.schema_versions, tuple) or any(
            isinstance(version, bool) or not isinstance(version, int) or version < 1
            for version in self.schema_versions
        ):
            raise ValueError("schema_versions must contain positive integers")
        if len(set(self.schema_versions)) != len(self.schema_versions):
            raise ValueError("schema_versions must be unique")
        if self.received_at_start_ns is not None:
            _non_negative(self.received_at_start_ns, "received_at_start_ns")
        if self.received_at_end_ns is not None:
            _non_negative(self.received_at_end_ns, "received_at_end_ns")
        if (
            self.received_at_start_ns is not None
            and self.received_at_end_ns is not None
            and self.received_at_end_ns <= self.received_at_start_ns
        ):
            raise ValueError("received_at_end_ns must be greater than start")
        if self.after is not None and not isinstance(self.after, ObservationQueryCursor):
            raise TypeError("after must be ObservationQueryCursor or None")
        if isinstance(self.limit, bool) or not isinstance(self.limit, int) or self.limit < 1:
            raise ValueError("limit must be a positive integer")


@dataclass(frozen=True, slots=True)
class AnalyticsObservation:
    segment_id: str
    segment_content_sha256: str
    segment_partition: str
    row: CanonicalObservationRow


@dataclass(frozen=True, slots=True)
class ObservationQueryEvidence:
    query_sha256: str
    sqlite_snapshot_sha256: str
    segment_ids: tuple[str, ...]
    scanned_segment_count: int
    scanned_row_count: int
    scanned_byte_count: int
    returned_row_count: int
    truncated: bool
    next_cursor: ObservationQueryCursor | None
    duckdb_access_mode: str
    query_lease_id: str | None


@dataclass(frozen=True, slots=True)
class ObservationAnalyticsResult:
    observations: tuple[AnalyticsObservation, ...]
    evidence: ObservationQueryEvidence


class DuckDbObservationQueryService:
    """Expose finite filters only; caller-supplied SQL is intentionally absent."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        catalog: SegmentCatalog,
        limits: DuckDbQueryLimits | None = None,
    ) -> None:
        root = Path(workspace_root).resolve()
        if not root.is_dir():
            raise SegmentedIngestError(
                "DUCKDB_QUERY_WORKSPACE_INVALID",
                "analytics query requires an existing workspace",
            )
        if not isinstance(catalog, SegmentCatalog):
            raise TypeError("catalog must be SegmentCatalog")
        selected_limits = DuckDbQueryLimits() if limits is None else limits
        if not isinstance(selected_limits, DuckDbQueryLimits):
            raise TypeError("limits must be DuckDbQueryLimits")
        self._root = root
        self._catalog = catalog
        self._limits = selected_limits
        self._codec = ParquetSegmentCodec()
        self._query_leases = QueryLeaseRegistry(catalog.path)

    def query(self, request: ObservationAnalyticsQuery) -> ObservationAnalyticsResult:
        if not isinstance(request, ObservationAnalyticsQuery):
            raise TypeError("request must be ObservationAnalyticsQuery")
        self._validate_request_limits(request)
        selected = tuple(
            record
            for record in self._catalog.list_segments()
            if record.state is SegmentState.COMMITTED and self._metadata_matches(record, request)
        )
        query_sha256 = _sha256_json(_query_document(request))
        snapshot_sha256 = _sha256_json([_snapshot_document(record) for record in selected])
        scan_rows = sum(record.preparation.row_count for record in selected)
        scan_bytes = sum(record.byte_count or 0 for record in selected)
        if len(selected) > self._limits.max_segments:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SEGMENT_LIMIT",
                "analytics segment selection exceeds its hard limit",
            )
        if scan_rows > self._limits.max_scan_rows:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SCAN_ROW_LIMIT",
                "analytics scan row count exceeds its hard limit",
            )
        if scan_bytes > self._limits.max_scan_bytes:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SCAN_BYTE_LIMIT",
                "analytics scan byte count exceeds its hard limit",
            )
        if not selected:
            evidence = self._evidence(
                request,
                query_sha256=query_sha256,
                snapshot_sha256=snapshot_sha256,
                selected=selected,
                scan_rows=scan_rows,
                scan_bytes=scan_bytes,
                observations=(),
                truncated=False,
                query_lease_id=None,
            )
            return ObservationAnalyticsResult((), evidence)

        segment_ids = tuple(record.preparation.segment_id for record in selected)
        with self._query_leases.acquire(segment_ids) as query_lease:
            records = [self._validated_snapshot_record(record) for record in selected]
            snapshot = pa.Table.from_pylist(records, schema=_SNAPSHOT_SCHEMA)
            paths = [record["file_path"] for record in records]
            sql, parameters = _select_statement(request, paths)
            fetched = self._execute_read_only(snapshot, sql, parameters)
            truncated = len(fetched) > request.limit
            materialized = fetched[: request.limit]
            observations = tuple(_analytics_observation(values) for values in materialized)
            evidence = self._evidence(
                request,
                query_sha256=query_sha256,
                snapshot_sha256=snapshot_sha256,
                selected=selected,
                scan_rows=scan_rows,
                scan_bytes=scan_bytes,
                observations=observations,
                truncated=truncated,
                query_lease_id=query_lease.lease_id,
            )
        return ObservationAnalyticsResult(observations, evidence)

    def _validate_request_limits(self, request: ObservationAnalyticsQuery) -> None:
        if request.limit > self._limits.max_result_rows:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_RESULT_LIMIT",
                "analytics result limit exceeds its hard limit",
            )
        for label, values in (
            ("run", request.run_ids),
            ("protocol", request.protocols),
            ("device", request.device_ids),
            ("schema", request.schema_versions),
        ):
            if len(values) > self._limits.max_filter_values:
                raise SegmentedIngestError(
                    "DUCKDB_QUERY_FILTER_LIMIT",
                    f"analytics {label} filter exceeds its hard limit",
                )

    def _metadata_matches(
        self,
        record: SegmentRecord,
        request: ObservationAnalyticsQuery,
    ) -> bool:
        preparation = record.preparation
        if request.run_ids and preparation.run_id not in request.run_ids:
            return False
        if request.protocols and preparation.protocol not in request.protocols:
            return False
        if request.schema_versions and preparation.schema_version not in request.schema_versions:
            return False
        if (
            request.received_at_start_ns is not None
            and preparation.max_received_at_ns < request.received_at_start_ns
        ):
            return False
        return not (
            request.received_at_end_ns is not None
            and preparation.min_received_at_ns >= request.received_at_end_ns
        )

    def _validated_snapshot_record(self, record: SegmentRecord) -> dict[str, object]:
        if record.preparation.codec_format != self._codec.format_id:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SEGMENT_FORMAT",
                "analytics selection contains a non-Parquet committed segment",
            )
        if not self._catalog.artifact_exists(record.preparation.segment_id):
            raise SegmentedIngestError(
                "DUCKDB_QUERY_ARTIFACT_MISSING",
                "analytics selection is missing its committed artifact index",
            )
        path = _workspace_path(self._root, record.preparation.relative_path)
        if not path.is_file() or path.suffix != ".parquet":
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SEGMENT_MISSING",
                "analytics selection contains a missing Parquet segment",
            )
        byte_count, content_sha256 = _measure(path)
        if byte_count != record.byte_count or content_sha256 != record.content_sha256:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_SEGMENT_CHANGED",
                "analytics segment does not match its SQLite snapshot hash",
            )
        self._codec.validate_footer(path)
        preparation = record.preparation
        rows = self._codec.read_rows(path)
        evidence = summarize_canonical_rows(rows)
        if (
            evidence.schema_version != preparation.schema_version
            or evidence.row_count != preparation.row_count
            or evidence.min_received_at_ns != preparation.min_received_at_ns
            or evidence.max_received_at_ns != preparation.max_received_at_ns
            or evidence.semantic_sha256 != preparation.semantic_sha256
            or evidence.primary_key_sha256 != preparation.primary_key_sha256
            or evidence.primary_keys != preparation.primary_keys
            or {row.protocol for row in rows} != {preparation.protocol}
            or {row.run_id for row in rows} != {preparation.run_id}
            or {row.worker_generation for row in rows} != {preparation.worker_generation}
        ):
            raise SegmentedIngestError(
                "DUCKDB_QUERY_CATALOG_MISMATCH",
                "analytics Parquet row set differs from its SQLite snapshot metadata",
            )
        return {
            "file_path": path.as_posix(),
            "segment_id": preparation.segment_id,
            "segment_content_sha256": content_sha256,
            "segment_partition": preparation.partition,
            "segment_protocol": preparation.protocol.value,
            "segment_schema_version": preparation.schema_version,
            "segment_row_count": preparation.row_count,
            "segment_byte_count": byte_count,
            "segment_min_received_at_ns": preparation.min_received_at_ns,
            "segment_max_received_at_ns": preparation.max_received_at_ns,
            "segment_run_id": preparation.run_id,
            "segment_worker_generation": preparation.worker_generation,
        }

    def _execute_read_only(
        self,
        snapshot: pa.Table,
        sql: str,
        parameters: list[object],
    ) -> list[tuple[object, ...]]:
        try:
            with tempfile.TemporaryDirectory(prefix="netverify-duckdb-query-") as temporary:
                database_path = Path(temporary) / "query.duckdb"
                duckdb.connect(str(database_path)).close()
                connection = duckdb.connect(
                    str(database_path),
                    read_only=True,
                    config={
                        "threads": "1",
                        "memory_limit": f"{self._limits.memory_limit_bytes}B",
                    },
                )
                try:
                    connection.register("sqlite_segment_snapshot", snapshot)
                    return connection.execute(sql, parameters).fetchall()
                finally:
                    connection.close()
        except (duckdb.Error, OSError, ValueError) as cause:
            raise SegmentedIngestError(
                "DUCKDB_QUERY_FAILED",
                "bounded read-only analytics query failed",
            ) from cause

    def _evidence(
        self,
        request: ObservationAnalyticsQuery,
        *,
        query_sha256: str,
        snapshot_sha256: str,
        selected: tuple[SegmentRecord, ...],
        scan_rows: int,
        scan_bytes: int,
        observations: tuple[AnalyticsObservation, ...],
        truncated: bool,
        query_lease_id: str | None,
    ) -> ObservationQueryEvidence:
        next_cursor = None
        if truncated and observations:
            last = observations[-1].row
            next_cursor = ObservationQueryCursor(last.received_at_ns, last.row_id)
        return ObservationQueryEvidence(
            query_sha256=query_sha256,
            sqlite_snapshot_sha256=snapshot_sha256,
            segment_ids=tuple(record.preparation.segment_id for record in selected),
            scanned_segment_count=len(selected),
            scanned_row_count=scan_rows,
            scanned_byte_count=scan_bytes,
            returned_row_count=len(observations),
            truncated=truncated,
            next_cursor=next_cursor,
            duckdb_access_mode="READ_ONLY",
            query_lease_id=query_lease_id,
        )


def _select_statement(
    request: ObservationAnalyticsQuery,
    paths: list[object],
) -> tuple[str, list[object]]:
    selected_columns = (
        "s.segment_id",
        "s.segment_content_sha256",
        "s.segment_partition",
        *(f"p.{column}" for column in _PARQUET_COLUMNS),
    )
    predicates = ["p.project_id = ?"]
    parameters: list[object] = [paths, request.project_id]
    if request.run_ids:
        predicates.append(f"p.run_id IN ({_placeholders(request.run_ids)})")
        parameters.extend(request.run_ids)
    if request.protocols:
        predicates.append(f"p.protocol IN ({_placeholders(request.protocols)})")
        parameters.extend(protocol.value for protocol in request.protocols)
    if request.device_ids:
        predicates.append(f"p.device_id IN ({_placeholders(request.device_ids)})")
        parameters.extend(request.device_ids)
    if request.schema_versions:
        predicates.append(f"p.schema_version IN ({_placeholders(request.schema_versions)})")
        parameters.extend(request.schema_versions)
    if request.received_at_start_ns is not None:
        predicates.append("p.received_at_ns >= ?")
        parameters.append(request.received_at_start_ns)
    if request.received_at_end_ns is not None:
        predicates.append("p.received_at_ns < ?")
        parameters.append(request.received_at_end_ns)
    if request.after is not None:
        predicates.append("(p.received_at_ns > ? OR (p.received_at_ns = ? AND p.event_id > ?))")
        parameters.extend(
            (
                request.after.received_at_ns,
                request.after.received_at_ns,
                request.after.event_id,
            )
        )
    parameters.append(request.limit + 1)
    statement = (
        "SELECT "
        + ", ".join(selected_columns)
        + " FROM read_parquet(?, union_by_name = false, hive_partitioning = false, "
        "filename = true) AS p JOIN sqlite_segment_snapshot AS s ON p.filename = s.file_path "
        "WHERE " + " AND ".join(predicates) + " ORDER BY p.received_at_ns, p.event_id LIMIT ?"
    )
    return statement, parameters


def _analytics_observation(values: tuple[object, ...]) -> AnalyticsObservation:
    expected = 3 + len(_PARQUET_COLUMNS)
    if len(values) != expected:
        raise SegmentedIngestError(
            "DUCKDB_QUERY_ROW_INVALID",
            "analytics result column count changed",
        )
    segment_id, segment_hash, partition, *parquet_values = values
    record = dict(zip(_PARQUET_COLUMNS, parquet_values, strict=True))
    row = _canonical_row(record)
    if not all(isinstance(value, str) for value in (segment_id, segment_hash, partition)):
        raise SegmentedIngestError(
            "DUCKDB_QUERY_ROW_INVALID",
            "analytics segment provenance is invalid",
        )
    return AnalyticsObservation(segment_id, segment_hash, partition, row)


def _canonical_row(record: Mapping[str, object]) -> CanonicalObservationRow:
    if set(record) != set(_PARQUET_COLUMNS):
        raise SegmentedIngestError("DUCKDB_QUERY_ROW_INVALID", "analytics row columns changed")
    payload_json = record["payload_json"]
    if not isinstance(payload_json, str):
        raise SegmentedIngestError(
            "DUCKDB_QUERY_ROW_INVALID",
            "analytics payload is not JSON text",
        )
    try:
        payload = json.loads(payload_json)
    except json.JSONDecodeError as cause:
        raise SegmentedIngestError(
            "DUCKDB_QUERY_ROW_INVALID",
            "analytics payload is not valid JSON",
        ) from cause
    if not isinstance(payload, dict) or _canonical_json(payload).decode("utf-8") != payload_json:
        raise SegmentedIngestError(
            "DUCKDB_QUERY_ROW_INVALID",
            "analytics payload JSON is not canonical",
        )
    return canonical_row_from_bytes(
        _canonical_json(
            {
                "device_id": record["device_id"],
                "event_id": record["event_id"],
                "listener_id": record["listener_id"],
                "monotonic_ns": record["monotonic_ns"],
                "payload": payload,
                "project_id": record["project_id"],
                "protocol": record["protocol"],
                "received_at_ns": record["received_at_ns"],
                "run_id": record["run_id"],
                "schema_version": record["schema_version"],
                "segment_sequence": record["segment_sequence"],
                "source_at_ns": record["source_at_ns"],
                "source_sequence": record["source_sequence"],
                "worker_generation": record["worker_generation"],
                "worker_instance_id": record["worker_instance_id"],
            }
        )
    )


def _query_document(request: ObservationAnalyticsQuery) -> dict[str, object]:
    return {
        "after": (
            None
            if request.after is None
            else {
                "event_id": request.after.event_id,
                "received_at_ns": request.after.received_at_ns,
            }
        ),
        "device_ids": list(request.device_ids),
        "limit": request.limit,
        "project_id": request.project_id,
        "protocols": [protocol.value for protocol in request.protocols],
        "received_at_end_ns": request.received_at_end_ns,
        "received_at_start_ns": request.received_at_start_ns,
        "run_ids": list(request.run_ids),
        "schema_versions": list(request.schema_versions),
        "schema": "netverify-observation-query/v1",
    }


def _snapshot_document(record: SegmentRecord) -> dict[str, object]:
    preparation = record.preparation
    return {
        "byte_count": record.byte_count,
        "content_sha256": record.content_sha256,
        "max_received_at_ns": preparation.max_received_at_ns,
        "min_received_at_ns": preparation.min_received_at_ns,
        "partition": preparation.partition,
        "protocol": preparation.protocol.value,
        "relative_path": preparation.relative_path,
        "row_count": preparation.row_count,
        "run_id": preparation.run_id,
        "schema_version": preparation.schema_version,
        "segment_id": preparation.segment_id,
        "state": record.state.value,
        "worker_generation": preparation.worker_generation,
    }


def _workspace_path(root: Path, relative_path: str) -> Path:
    path = PurePosixPath(relative_path)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise SegmentedIngestError(
            "DUCKDB_QUERY_SEGMENT_PATH_INVALID",
            "analytics segment path is invalid",
        )
    candidate = (root / Path(*path.parts)).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as cause:
        raise SegmentedIngestError(
            "DUCKDB_QUERY_SEGMENT_PATH_INVALID",
            "analytics segment path escapes the workspace",
        ) from cause
    return candidate


def _measure(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    byte_count = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            byte_count += len(chunk)
            digest.update(chunk)
    return byte_count, digest.hexdigest()


def _placeholders(values: tuple[object, ...]) -> str:
    return ", ".join("?" for _ in values)


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _unique_uuid7(values: tuple[str, ...], label: str) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{label} must be a tuple")
    if len(set(values)) != len(values):
        raise ValueError(f"{label} must be unique")
    for value in values:
        _uuid7(value, label)


def _uuid7(value: object, label: str) -> str:
    if not isinstance(value, str) or _UUID7.fullmatch(value) is None:
        raise ValueError(f"{label} must contain canonical UUIDv7 values")
    return value


def _non_negative(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value
