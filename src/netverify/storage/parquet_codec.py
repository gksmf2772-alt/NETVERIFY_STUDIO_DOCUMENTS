"""PyArrow Parquet codec and generated read-only DuckDB parity query."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from .segment_writer import SegmentCatalog, SegmentState
from .segmented_ingest import (
    CanonicalObservationRow,
    SegmentedIngestError,
    canonical_row_bytes,
    canonical_row_from_bytes,
    summarize_canonical_rows,
)

_FORMAT_ID = "parquet/netverify-observation/v2+zstd"
_ROW_SCHEMA = "netverify-observation/v2"
_METADATA_KEYS = {
    b"netverify.format",
    b"netverify.row_schema",
    b"netverify.schema_version",
    b"netverify.row_count",
    b"netverify.min_received_at_ns",
    b"netverify.max_received_at_ns",
    b"netverify.payload_encoding",
}
_BASE_SCHEMA = pa.schema(
    (
        pa.field("event_id", pa.string(), nullable=False),
        pa.field("project_id", pa.string(), nullable=False),
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("device_id", pa.string(), nullable=False),
        pa.field("listener_id", pa.string(), nullable=False),
        pa.field("worker_instance_id", pa.string(), nullable=False),
        pa.field("protocol", pa.string(), nullable=False),
        pa.field("schema_version", pa.uint32(), nullable=False),
        pa.field("worker_generation", pa.uint32(), nullable=False),
        pa.field("received_at_ns", pa.uint64(), nullable=False),
        pa.field("source_at_ns", pa.uint64(), nullable=True),
        pa.field("monotonic_ns", pa.uint64(), nullable=False),
        pa.field("source_sequence", pa.uint64(), nullable=False),
        pa.field("segment_sequence", pa.uint64(), nullable=False),
        pa.field("payload_json", pa.string(), nullable=False),
    )
)
_COLUMNS = tuple(_BASE_SCHEMA.names)


@dataclass(frozen=True, slots=True)
class ParquetCodecLimits:
    max_rows_per_segment: int = 250_000
    max_row_groups: int = 256

    def __post_init__(self) -> None:
        for label, value in (
            ("max_rows_per_segment", self.max_rows_per_segment),
            ("max_row_groups", self.max_row_groups),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{label} must be a positive integer")


class ParquetSegmentCodec:
    """Store canonical observation rows in immutable ZSTD Parquet segments."""

    def __init__(self, *, limits: ParquetCodecLimits | None = None) -> None:
        self._limits = ParquetCodecLimits() if limits is None else limits
        if not isinstance(self._limits, ParquetCodecLimits):
            raise TypeError("limits must be ParquetCodecLimits")

    @property
    def format_id(self) -> str:
        return _FORMAT_ID

    @property
    def file_extension(self) -> str:
        return ".parquet"

    def write_rows(self, path: Path, rows: tuple[CanonicalObservationRow, ...]) -> None:
        if not isinstance(path, Path):
            raise TypeError("path must be Path")
        if not isinstance(rows, tuple):
            raise TypeError("rows must be a tuple")
        evidence = summarize_canonical_rows(rows)
        if evidence.row_count > self._limits.max_rows_per_segment:
            raise SegmentedIngestError(
                "PARQUET_ROW_LIMIT",
                "Parquet segment row count exceeds its hard limit",
            )
        metadata = {
            b"netverify.format": _FORMAT_ID.encode("ascii"),
            b"netverify.row_schema": _ROW_SCHEMA.encode("ascii"),
            b"netverify.schema_version": str(evidence.schema_version).encode("ascii"),
            b"netverify.row_count": str(evidence.row_count).encode("ascii"),
            b"netverify.min_received_at_ns": str(evidence.min_received_at_ns).encode("ascii"),
            b"netverify.max_received_at_ns": str(evidence.max_received_at_ns).encode("ascii"),
            b"netverify.payload_encoding": b"canonical-json/utf-8",
        }
        records = [_parquet_record(row) for row in rows]
        try:
            table = pa.Table.from_pylist(records, schema=_BASE_SCHEMA.with_metadata(metadata))
            pq.write_table(
                table,
                path,
                compression="zstd",
                compression_level=3,
                use_dictionary=False,
                write_statistics=True,
                version="2.6",
                data_page_version="2.0",
                write_page_checksum=True,
                row_group_size=min(evidence.row_count, 65_536),
                store_schema=True,
            )
        except (pa.ArrowException, OSError, ValueError) as cause:
            raise SegmentedIngestError(
                "PARQUET_WRITE_FAILED",
                "Parquet segment could not be written",
            ) from cause

    def read_rows(self, path: Path) -> tuple[CanonicalObservationRow, ...]:
        self.validate_footer(path)
        try:
            table = pq.read_table(
                path,
                columns=list(_COLUMNS),
                memory_map=False,
                pre_buffer=False,
                use_threads=False,
            )
            records = table.to_pylist()
            return tuple(_canonical_row(record) for record in records)
        except SegmentedIngestError:
            raise
        except (pa.ArrowException, OSError, TypeError, ValueError) as cause:
            raise SegmentedIngestError(
                "PARQUET_READ_FAILED",
                "Parquet segment rows could not be read",
            ) from cause

    def validate_footer(self, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("path must be Path")
        try:
            if not path.is_file() or path.stat().st_size < 12:
                raise ValueError("file is missing or too small")
            with path.open("rb") as stream:
                if stream.read(4) != b"PAR1":
                    raise ValueError("Parquet header is missing")
                stream.seek(-4, 2)
                if stream.read(4) != b"PAR1":
                    raise ValueError("Parquet footer is missing")
            parquet = pq.ParquetFile(path, memory_map=False)
            arrow_schema = parquet.schema_arrow
            if not arrow_schema.equals(_BASE_SCHEMA, check_metadata=False):
                raise ValueError("Parquet Arrow schema changed")
            metadata = arrow_schema.metadata or {}
            if not _METADATA_KEYS.issubset(metadata):
                raise ValueError("Parquet NetVerify metadata is incomplete")
            if metadata[b"netverify.format"] != _FORMAT_ID.encode("ascii"):
                raise ValueError("Parquet format metadata changed")
            if metadata[b"netverify.row_schema"] != _ROW_SCHEMA.encode("ascii"):
                raise ValueError("Parquet row schema metadata changed")
            if metadata[b"netverify.payload_encoding"] != b"canonical-json/utf-8":
                raise ValueError("Parquet payload encoding changed")
            file_metadata = parquet.metadata
            row_count = _metadata_integer(metadata, b"netverify.row_count", minimum=1)
            schema_version = _metadata_integer(
                metadata,
                b"netverify.schema_version",
                minimum=1,
            )
            minimum = _metadata_integer(
                metadata,
                b"netverify.min_received_at_ns",
                minimum=0,
            )
            maximum = _metadata_integer(
                metadata,
                b"netverify.max_received_at_ns",
                minimum=minimum,
            )
            if row_count != file_metadata.num_rows or row_count > self._limits.max_rows_per_segment:
                raise ValueError("Parquet row count metadata changed")
            if (
                file_metadata.num_row_groups < 1
                or file_metadata.num_row_groups > self._limits.max_row_groups
            ):
                raise ValueError("Parquet row-group count is outside its bound")
            _validate_row_group_metadata(
                parquet,
                row_count=row_count,
                schema_version=schema_version,
                minimum=minimum,
                maximum=maximum,
            )
        except SegmentedIngestError:
            raise
        except (pa.ArrowException, OSError, KeyError, TypeError, ValueError) as cause:
            raise SegmentedIngestError(
                "PARQUET_FOOTER_INVALID",
                "Parquet footer, schema or statistics validation failed",
            ) from cause


def read_committed_parquet_rows_duckdb(
    workspace_root: Path | str,
    catalog: SegmentCatalog,
    segment_ids: Iterable[str],
) -> tuple[CanonicalObservationRow, ...]:
    """Read only exact COMMITTED catalog segments through generated DuckDB SQL."""

    root = Path(workspace_root).resolve()
    if not root.is_dir():
        raise SegmentedIngestError(
            "DUCKDB_WORKSPACE_INVALID",
            "DuckDB query requires an existing workspace",
        )
    if not isinstance(catalog, SegmentCatalog):
        raise TypeError("catalog must be SegmentCatalog")
    if isinstance(segment_ids, str | bytes):
        raise TypeError("segment_ids must be an iterable of segment IDs")
    identifiers = tuple(segment_ids)
    if not identifiers or len(identifiers) != len(set(identifiers)):
        raise SegmentedIngestError(
            "DUCKDB_SEGMENT_SELECTION_INVALID",
            "DuckDB query requires a non-empty unique segment selection",
        )
    paths: list[Path] = []
    codec = ParquetSegmentCodec()
    for segment_id in identifiers:
        record = catalog.get_segment(segment_id)
        if record is None or record.state is not SegmentState.COMMITTED:
            raise SegmentedIngestError(
                "DUCKDB_SEGMENT_NOT_COMMITTED",
                "DuckDB query can read only catalog COMMITTED segments",
            )
        if record.preparation.codec_format != _FORMAT_ID:
            raise SegmentedIngestError(
                "DUCKDB_SEGMENT_FORMAT_INVALID",
                "DuckDB query segment is not the approved Parquet format",
            )
        path = (root / Path(*PurePosixPath(record.preparation.relative_path).parts)).resolve()
        try:
            path.relative_to(root)
        except ValueError as cause:
            raise SegmentedIngestError(
                "DUCKDB_SEGMENT_PATH_INVALID",
                "DuckDB segment path escapes the workspace",
            ) from cause
        if not path.is_file() or path.suffix != ".parquet":
            raise SegmentedIngestError(
                "DUCKDB_SEGMENT_PATH_INVALID",
                "DuckDB query requires existing .parquet segment paths",
            )
        byte_count, digest = _measure(path)
        if byte_count != record.byte_count or digest != record.content_sha256:
            raise SegmentedIngestError(
                "DUCKDB_SEGMENT_CONTENT_CHANGED",
                "DuckDB segment no longer matches its committed catalog hash",
            )
        codec.validate_footer(path)
        paths.append(path)
    return _read_parquet_rows_duckdb(paths)


def _read_parquet_rows_duckdb(
    paths: Iterable[Path | str],
) -> tuple[CanonicalObservationRow, ...]:
    """Run one generated SELECT over Parquet without accepting caller SQL."""

    if isinstance(paths, str | bytes | Path):
        raise TypeError("paths must be an iterable of Parquet paths")
    resolved = tuple(Path(path).resolve() for path in paths)
    if not resolved or any(not path.is_file() or path.suffix != ".parquet" for path in resolved):
        raise SegmentedIngestError(
            "DUCKDB_SEGMENT_PATH_INVALID",
            "DuckDB query requires existing .parquet segment paths",
        )
    query = (
        "SELECT "
        + ", ".join(_COLUMNS)
        + " FROM read_parquet(?, union_by_name = false, hive_partitioning = false) "
        "ORDER BY event_id"
    )
    connection = None
    try:
        connection = duckdb.connect(database=":memory:")
        result = connection.execute(query, [[str(path) for path in resolved]])
        records = (dict(zip(_COLUMNS, values, strict=True)) for values in result.fetchall())
        return tuple(_canonical_row(record) for record in records)
    except SegmentedIngestError:
        raise
    except (duckdb.Error, OSError, TypeError, ValueError) as cause:
        raise SegmentedIngestError(
            "DUCKDB_PARQUET_QUERY_FAILED",
            "generated read-only DuckDB Parquet query failed",
        ) from cause
    finally:
        if connection is not None:
            connection.close()


def _parquet_record(row: CanonicalObservationRow) -> dict[str, object]:
    canonical = json.loads(canonical_row_bytes(row))
    return {
        "event_id": canonical["event_id"],
        "project_id": canonical["project_id"],
        "run_id": canonical["run_id"],
        "device_id": canonical["device_id"],
        "listener_id": canonical["listener_id"],
        "worker_instance_id": canonical["worker_instance_id"],
        "protocol": canonical["protocol"],
        "schema_version": canonical["schema_version"],
        "worker_generation": canonical["worker_generation"],
        "received_at_ns": canonical["received_at_ns"],
        "source_at_ns": canonical["source_at_ns"],
        "monotonic_ns": canonical["monotonic_ns"],
        "source_sequence": canonical["source_sequence"],
        "segment_sequence": canonical["segment_sequence"],
        "payload_json": _canonical_json(canonical["payload"]).decode("utf-8"),
    }


def _canonical_row(record: dict[str, object]) -> CanonicalObservationRow:
    if not isinstance(record, dict) or set(record) != set(_COLUMNS):
        raise SegmentedIngestError(
            "PARQUET_ROW_INVALID",
            "Parquet row columns changed",
        )
    payload_json = record["payload_json"]
    if not isinstance(payload_json, str):
        raise SegmentedIngestError("PARQUET_ROW_INVALID", "Parquet payload is not JSON text")
    try:
        payload = json.loads(payload_json)
    except json.JSONDecodeError as cause:
        raise SegmentedIngestError(
            "PARQUET_ROW_INVALID",
            "Parquet payload is not valid JSON",
        ) from cause
    if not isinstance(payload, dict) or _canonical_json(payload).decode("utf-8") != payload_json:
        raise SegmentedIngestError(
            "PARQUET_ROW_INVALID",
            "Parquet payload JSON is not canonical",
        )
    content = _canonical_json(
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
    return canonical_row_from_bytes(content)


def _validate_row_group_metadata(
    parquet: pq.ParquetFile,
    *,
    row_count: int,
    schema_version: int,
    minimum: int,
    maximum: int,
) -> None:
    received_index = _COLUMNS.index("received_at_ns")
    schema_index = _COLUMNS.index("schema_version")
    counted = 0
    minima: list[int] = []
    maxima: list[int] = []
    for group_index in range(parquet.metadata.num_row_groups):
        group = parquet.metadata.row_group(group_index)
        counted += group.num_rows
        for column_index in range(group.num_columns):
            if group.column(column_index).compression != "ZSTD":
                raise ValueError("Parquet column is not ZSTD-compressed")
        received = group.column(received_index).statistics
        schema = group.column(schema_index).statistics
        if received is None or not received.has_min_max or schema is None or not schema.has_min_max:
            raise ValueError("Parquet required statistics are missing")
        minima.append(int(received.min))
        maxima.append(int(received.max))
        if int(schema.min) != schema_version or int(schema.max) != schema_version:
            raise ValueError("Parquet schema-version statistics changed")
    if counted != row_count or min(minima) != minimum or max(maxima) != maximum:
        raise ValueError("Parquet row-group statistics changed")


def _metadata_integer(metadata: dict[bytes, bytes], key: bytes, *, minimum: int) -> int:
    value = metadata[key]
    if not isinstance(value, bytes) or not value.isdigit():
        raise ValueError("Parquet integer metadata is invalid")
    parsed = int(value)
    if parsed < minimum:
        raise ValueError("Parquet integer metadata is below its minimum")
    return parsed


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _measure(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    byte_count = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            byte_count += len(chunk)
            digest.update(chunk)
    return byte_count, digest.hexdigest()
