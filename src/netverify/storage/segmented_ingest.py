"""Canonical bulk rows and a bounded memory/disk ingress queue."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from .repository import BulkObservation

_ROW_SCHEMA = "netverify-observation/v2"
_SPILL_SCHEMA = "netverify-ingest-spill/v1"
_UUID7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_MAX_TEXT_BYTES = 4096
_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024


class SegmentedIngestError(RuntimeError):
    """Stable ingest error without observation payload content."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class IngestProtocol(str, Enum):
    SYSLOG = "SYSLOG"
    FLOW = "FLOW"
    METRIC = "METRIC"


class QueueOverflowPolicy(str, Enum):
    DROP_NEWEST = "DROP_NEWEST"
    SPILL_TO_DISK = "SPILL_TO_DISK"


@dataclass(frozen=True, slots=True)
class CanonicalObservationRow:
    row_id: str
    project_id: str
    run_id: str
    device_id: str
    listener_id: str
    worker_instance_id: str
    protocol: IngestProtocol
    schema_version: int
    worker_generation: int
    received_at_ns: int
    source_at_ns: int | None
    monotonic_ns: int
    source_sequence: int
    segment_sequence: int
    payload: Mapping[str, object]

    def __post_init__(self) -> None:
        for label, value in (
            ("row_id", self.row_id),
            ("project_id", self.project_id),
            ("run_id", self.run_id),
            ("device_id", self.device_id),
            ("listener_id", self.listener_id),
            ("worker_instance_id", self.worker_instance_id),
        ):
            _uuid7(value, label)
        if not isinstance(self.protocol, IngestProtocol):
            raise TypeError("protocol must be IngestProtocol")
        for label, value, minimum in (
            ("schema_version", self.schema_version, 1),
            ("worker_generation", self.worker_generation, 0),
            ("received_at_ns", self.received_at_ns, 0),
            ("monotonic_ns", self.monotonic_ns, 0),
            ("source_sequence", self.source_sequence, 0),
            ("segment_sequence", self.segment_sequence, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{label} must be an integer of at least {minimum}")
        if self.source_at_ns is not None and (
            isinstance(self.source_at_ns, bool)
            or not isinstance(self.source_at_ns, int)
            or self.source_at_ns < 0
        ):
            raise ValueError("source_at_ns must be None or a non-negative integer")
        if not isinstance(self.payload, Mapping):
            raise TypeError("payload must be a mapping")
        payload = _canonical_mapping(self.payload, label="observation payload")
        object.__setattr__(self, "payload", _freeze_json(payload))

    @classmethod
    def from_bulk_observation(
        cls,
        observation: BulkObservation,
        *,
        run_id: str,
        device_id: str,
        listener_id: str,
        worker_instance_id: str,
        worker_generation: int,
        source_at_ns: int | None,
        monotonic_ns: int,
        source_sequence: int,
        segment_sequence: int,
    ) -> CanonicalObservationRow:
        if not isinstance(observation, BulkObservation):
            raise TypeError("observation must be BulkObservation")
        try:
            protocol = IngestProtocol(observation.protocol.upper())
        except (AttributeError, ValueError) as cause:
            raise SegmentedIngestError(
                "INGEST_PROTOCOL_UNSUPPORTED",
                "bulk observation protocol is not segmentable",
            ) from cause
        try:
            payload = json.loads(observation.payload_json)
        except (TypeError, json.JSONDecodeError) as cause:
            raise SegmentedIngestError(
                "INGEST_PAYLOAD_INVALID",
                "bulk observation payload is not valid JSON",
            ) from cause
        if not isinstance(payload, dict):
            raise SegmentedIngestError(
                "INGEST_PAYLOAD_INVALID",
                "bulk observation payload must be an object",
            )
        return cls(
            row_id=observation.id,
            project_id=observation.project_id,
            run_id=run_id,
            device_id=device_id,
            listener_id=listener_id,
            worker_instance_id=worker_instance_id,
            protocol=protocol,
            schema_version=observation.schema_version,
            worker_generation=worker_generation,
            received_at_ns=observation.received_at_ns,
            source_at_ns=source_at_ns,
            monotonic_ns=monotonic_ns,
            source_sequence=source_sequence,
            segment_sequence=segment_sequence,
            payload=payload,
        )


@dataclass(frozen=True, slots=True)
class CanonicalRowSetEvidence:
    schema_version: int
    row_count: int
    semantic_sha256: str
    primary_key_sha256: str
    primary_keys: tuple[str, ...]
    min_received_at_ns: int
    max_received_at_ns: int


@dataclass(frozen=True, slots=True)
class IngestQueueLimits:
    max_memory_items: int
    max_memory_bytes: int
    max_spill_items: int
    max_spill_bytes: int

    def __post_init__(self) -> None:
        for label, value, minimum in (
            ("max_memory_items", self.max_memory_items, 1),
            ("max_memory_bytes", self.max_memory_bytes, 1024),
            ("max_spill_items", self.max_spill_items, 0),
            ("max_spill_bytes", self.max_spill_bytes, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{label} must be an integer of at least {minimum}")
        if (self.max_spill_items == 0) != (self.max_spill_bytes == 0):
            raise ValueError("spill item and byte bounds must both be zero or both be positive")


@dataclass(frozen=True, slots=True)
class IngestQueueEvidence:
    queue_id: str
    policy: QueueOverflowPolicy
    current_memory_items: int
    current_memory_bytes: int
    current_spill_items: int
    current_spill_bytes: int
    high_water_memory_items: int
    high_water_memory_bytes: int
    high_water_total_items: int
    accepted_items: int
    spilled_items: int
    spilled_bytes: int
    dropped_items: int
    dropped_bytes: int
    recovered_spill_items: int


@dataclass(frozen=True, slots=True)
class _QueueEntry:
    sequence: int
    size_bytes: int
    row: CanonicalObservationRow | None
    spill_path: Path | None


@runtime_checkable
class SegmentRowCodec(Protocol):
    """Backend contract implemented by the approved Parquet runtime."""

    @property
    def format_id(self) -> str: ...

    @property
    def file_extension(self) -> str: ...

    def write_rows(self, path: Path, rows: tuple[CanonicalObservationRow, ...]) -> None: ...

    def read_rows(self, path: Path) -> tuple[CanonicalObservationRow, ...]: ...

    def validate_footer(self, path: Path) -> None: ...


class BoundedIngestQueue:
    """FIFO queue with explicit bounded memory and optional bounded durable spill."""

    def __init__(
        self,
        queue_id: str,
        *,
        limits: IngestQueueLimits,
        policy: QueueOverflowPolicy,
        spill_directory: Path | str | None = None,
    ) -> None:
        _text(queue_id, "queue_id")
        if not isinstance(limits, IngestQueueLimits):
            raise TypeError("limits must be IngestQueueLimits")
        if not isinstance(policy, QueueOverflowPolicy):
            raise TypeError("policy must be QueueOverflowPolicy")
        if policy is QueueOverflowPolicy.SPILL_TO_DISK and limits.max_spill_items == 0:
            raise ValueError("SPILL_TO_DISK requires positive spill limits")
        if spill_directory is None:
            if policy is QueueOverflowPolicy.SPILL_TO_DISK:
                raise ValueError("SPILL_TO_DISK requires a spill directory")
            spill_root = None
        else:
            spill_root = Path(spill_directory).resolve()
            if not spill_root.is_dir():
                raise ValueError("spill directory must exist")
        self._queue_id = queue_id
        self._limits = limits
        self._policy = policy
        self._spill_root = spill_root
        self._entries: deque[_QueueEntry] = deque()
        self._next_sequence = 1
        self._memory_items = 0
        self._memory_bytes = 0
        self._spill_items = 0
        self._spill_bytes = 0
        self._high_water_memory_items = 0
        self._high_water_memory_bytes = 0
        self._high_water_total_items = 0
        self._accepted_items = 0
        self._spilled_items = 0
        self._spilled_bytes = 0
        self._dropped_items = 0
        self._dropped_bytes = 0
        self._recovered_spill_items = 0
        if self._spill_root is not None:
            self._restore_spills()

    @property
    def evidence(self) -> IngestQueueEvidence:
        return IngestQueueEvidence(
            queue_id=self._queue_id,
            policy=self._policy,
            current_memory_items=self._memory_items,
            current_memory_bytes=self._memory_bytes,
            current_spill_items=self._spill_items,
            current_spill_bytes=self._spill_bytes,
            high_water_memory_items=self._high_water_memory_items,
            high_water_memory_bytes=self._high_water_memory_bytes,
            high_water_total_items=self._high_water_total_items,
            accepted_items=self._accepted_items,
            spilled_items=self._spilled_items,
            spilled_bytes=self._spilled_bytes,
            dropped_items=self._dropped_items,
            dropped_bytes=self._dropped_bytes,
            recovered_spill_items=self._recovered_spill_items,
        )

    def enqueue(self, row: CanonicalObservationRow) -> bool:
        if not isinstance(row, CanonicalObservationRow):
            raise TypeError("row must be CanonicalObservationRow")
        content = canonical_row_bytes(row)
        size = len(content)
        if size > self._limits.max_memory_bytes and self._policy is QueueOverflowPolicy.DROP_NEWEST:
            self._drop(size)
            return False
        sequence = self._next_sequence
        self._next_sequence += 1
        if (
            self._memory_items < self._limits.max_memory_items
            and self._memory_bytes + size <= self._limits.max_memory_bytes
        ):
            self._entries.append(_QueueEntry(sequence, size, row, None))
            self._memory_items += 1
            self._memory_bytes += size
            self._accepted_items += 1
            self._update_high_water()
            return True
        if self._policy is QueueOverflowPolicy.SPILL_TO_DISK:
            assert self._spill_root is not None
            spill_content = _spill_bytes(self._queue_id, sequence, row)
            if not self._can_spill(len(spill_content)):
                self._drop(size)
                return False
            path = self._spill_path(sequence)
            _durable_create(path, spill_content)
            self._entries.append(_QueueEntry(sequence, len(spill_content), None, path))
            self._spill_items += 1
            self._spill_bytes += len(spill_content)
            self._accepted_items += 1
            self._spilled_items += 1
            self._spilled_bytes += len(spill_content)
            self._update_high_water()
            return True
        self._drop(size)
        return False

    def drain(self, *, max_items: int) -> tuple[CanonicalObservationRow, ...]:
        if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 1:
            raise ValueError("max_items must be a positive integer")
        rows: list[CanonicalObservationRow] = []
        while self._entries and len(rows) < max_items:
            entry = self._entries[0]
            if entry.row is not None:
                row = entry.row
                self._memory_items -= 1
                self._memory_bytes -= entry.size_bytes
            else:
                assert entry.spill_path is not None
                content = entry.spill_path.read_bytes()
                if len(content) != entry.size_bytes:
                    raise SegmentedIngestError(
                        "INGEST_SPILL_CHANGED",
                        "spill file changed after it entered the queue",
                    )
                row = _row_from_spill(content, queue_id=self._queue_id, sequence=entry.sequence)
                entry.spill_path.unlink()
                self._spill_items -= 1
                self._spill_bytes -= entry.size_bytes
            self._entries.popleft()
            rows.append(row)
        return tuple(rows)

    def _can_spill(self, spill_size: int) -> bool:
        if self._spill_root is None or self._spill_items >= self._limits.max_spill_items:
            return False
        return self._spill_bytes + spill_size <= self._limits.max_spill_bytes

    def _drop(self, size: int) -> None:
        self._dropped_items += 1
        self._dropped_bytes += size

    def _update_high_water(self) -> None:
        self._high_water_memory_items = max(self._high_water_memory_items, self._memory_items)
        self._high_water_memory_bytes = max(self._high_water_memory_bytes, self._memory_bytes)
        self._high_water_total_items = max(
            self._high_water_total_items,
            self._memory_items + self._spill_items,
        )

    def _spill_path(self, sequence: int) -> Path:
        assert self._spill_root is not None
        safe_queue = hashlib.sha256(self._queue_id.encode("utf-8")).hexdigest()[:16]
        return self._spill_root / f"ingest-{safe_queue}-{sequence:020d}.spill"

    def _restore_spills(self) -> None:
        assert self._spill_root is not None
        safe_queue = hashlib.sha256(self._queue_id.encode("utf-8")).hexdigest()[:16]
        candidates = sorted(self._spill_root.glob(f"ingest-{safe_queue}-*.spill"))
        if len(candidates) > self._limits.max_spill_items:
            raise SegmentedIngestError(
                "INGEST_SPILL_BOUND_EXCEEDED",
                "persisted spill count exceeds the configured bound",
            )
        for path in candidates:
            try:
                sequence = int(path.stem.rsplit("-", 1)[1])
            except (IndexError, ValueError) as cause:
                raise SegmentedIngestError(
                    "INGEST_SPILL_NAME_INVALID",
                    "persisted spill name is invalid",
                ) from cause
            size = path.stat().st_size
            if size <= 0 or self._spill_bytes + size > self._limits.max_spill_bytes:
                raise SegmentedIngestError(
                    "INGEST_SPILL_BOUND_EXCEEDED",
                    "persisted spill bytes exceed the configured bound",
                )
            content = path.read_bytes()
            if len(content) != size:
                raise SegmentedIngestError(
                    "INGEST_SPILL_CHANGED",
                    "persisted spill changed while being read",
                )
            _row_from_spill(content, queue_id=self._queue_id, sequence=sequence)
            self._entries.append(_QueueEntry(sequence, size, None, path))
            self._spill_items += 1
            self._spill_bytes += size
            self._recovered_spill_items += 1
            self._next_sequence = max(self._next_sequence, sequence + 1)
        self._update_high_water()


def canonical_row_bytes(row: CanonicalObservationRow) -> bytes:
    if not isinstance(row, CanonicalObservationRow):
        raise TypeError("row must be CanonicalObservationRow")
    return _canonical_json(
        {
            "device_id": row.device_id,
            "event_id": row.row_id,
            "listener_id": row.listener_id,
            "monotonic_ns": row.monotonic_ns,
            "payload": _thaw_json(row.payload),
            "project_id": row.project_id,
            "protocol": row.protocol.value,
            "received_at_ns": row.received_at_ns,
            "run_id": row.run_id,
            "schema_version": row.schema_version,
            "segment_sequence": row.segment_sequence,
            "source_at_ns": row.source_at_ns,
            "source_sequence": row.source_sequence,
            "worker_generation": row.worker_generation,
            "worker_instance_id": row.worker_instance_id,
        }
    )


def canonical_row_from_bytes(content: bytes) -> CanonicalObservationRow:
    if not isinstance(content, bytes) or not content or len(content) > _MAX_PAYLOAD_BYTES:
        raise SegmentedIngestError(
            "INGEST_ROW_INVALID",
            "canonical row bytes are empty or exceed the bound",
        )
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise SegmentedIngestError(
            "INGEST_ROW_INVALID",
            "canonical row is not valid UTF-8 JSON",
        ) from cause
    expected = {
        "device_id",
        "event_id",
        "listener_id",
        "monotonic_ns",
        "payload",
        "project_id",
        "protocol",
        "received_at_ns",
        "run_id",
        "schema_version",
        "segment_sequence",
        "source_at_ns",
        "source_sequence",
        "worker_generation",
        "worker_instance_id",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise SegmentedIngestError("INGEST_ROW_INVALID", "canonical row fields are invalid")
    try:
        row = CanonicalObservationRow(
            row_id=value["event_id"],
            project_id=value["project_id"],
            run_id=value["run_id"],
            device_id=value["device_id"],
            listener_id=value["listener_id"],
            worker_instance_id=value["worker_instance_id"],
            protocol=IngestProtocol(value["protocol"]),
            schema_version=value["schema_version"],
            worker_generation=value["worker_generation"],
            received_at_ns=value["received_at_ns"],
            source_at_ns=value["source_at_ns"],
            monotonic_ns=value["monotonic_ns"],
            source_sequence=value["source_sequence"],
            segment_sequence=value["segment_sequence"],
            payload=value["payload"],
        )
    except (TypeError, ValueError) as cause:
        raise SegmentedIngestError(
            "INGEST_ROW_INVALID",
            "canonical row violates the observation schema",
        ) from cause
    if canonical_row_bytes(row) != content:
        raise SegmentedIngestError(
            "INGEST_ROW_NOT_CANONICAL",
            "canonical row bytes are not normalized",
        )
    return row


def summarize_canonical_rows(
    rows: Iterable[CanonicalObservationRow],
) -> CanonicalRowSetEvidence:
    materialized = tuple(rows)
    if not materialized:
        raise SegmentedIngestError("INGEST_ROWS_EMPTY", "at least one row is required")
    if any(not isinstance(row, CanonicalObservationRow) for row in materialized):
        raise TypeError("rows must contain CanonicalObservationRow values")
    schema_versions = {row.schema_version for row in materialized}
    if len(schema_versions) != 1:
        raise SegmentedIngestError(
            "INGEST_SCHEMA_MIXED",
            "one segment cannot mix row schema versions",
        )
    ordered = sorted(materialized, key=lambda row: row.row_id)
    primary_keys = tuple(row.row_id for row in ordered)
    if len(set(primary_keys)) != len(primary_keys):
        raise SegmentedIngestError(
            "INGEST_PRIMARY_KEY_DUPLICATE",
            "row primary keys must be unique",
        )
    semantic = hashlib.sha256()
    for row in ordered:
        content = canonical_row_bytes(row)
        semantic.update(len(content).to_bytes(8, "big"))
        semantic.update(content)
    primary_key_content = _canonical_json({"primary_keys": list(primary_keys)})
    received = [row.received_at_ns for row in materialized]
    return CanonicalRowSetEvidence(
        schema_version=next(iter(schema_versions)),
        row_count=len(materialized),
        semantic_sha256=semantic.hexdigest(),
        primary_key_sha256=hashlib.sha256(primary_key_content).hexdigest(),
        primary_keys=primary_keys,
        min_received_at_ns=min(received),
        max_received_at_ns=max(received),
    )


def _spill_bytes(queue_id: str, sequence: int, row: CanonicalObservationRow) -> bytes:
    row_content = canonical_row_bytes(row)
    return _canonical_json(
        {
            "queue_id": queue_id,
            "row": json.loads(row_content),
            "row_sha256": hashlib.sha256(row_content).hexdigest(),
            "schema_version": _SPILL_SCHEMA,
            "sequence": sequence,
        }
    )


def _row_from_spill(content: bytes, *, queue_id: str, sequence: int) -> CanonicalObservationRow:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise SegmentedIngestError(
            "INGEST_SPILL_INVALID",
            "spill file is not valid UTF-8 JSON",
        ) from cause
    if not isinstance(value, dict) or set(value) != {
        "queue_id",
        "row",
        "row_sha256",
        "schema_version",
        "sequence",
    }:
        raise SegmentedIngestError("INGEST_SPILL_INVALID", "spill fields are invalid")
    if (
        value["schema_version"] != _SPILL_SCHEMA
        or value["queue_id"] != queue_id
        or value["sequence"] != sequence
    ):
        raise SegmentedIngestError("INGEST_SPILL_CONTEXT_INVALID", "spill context changed")
    row_content = _canonical_json(value["row"])
    if hashlib.sha256(row_content).hexdigest() != value["row_sha256"]:
        raise SegmentedIngestError("INGEST_SPILL_HASH_INVALID", "spill row hash changed")
    if _canonical_json(value) != content:
        raise SegmentedIngestError("INGEST_SPILL_NOT_CANONICAL", "spill bytes are not normalized")
    return canonical_row_from_bytes(row_content)


def _canonical_mapping(value: Mapping[str, object], *, label: str) -> dict[str, object]:
    try:
        content = _canonical_json(dict(value))
        normalized = json.loads(content)
    except (TypeError, ValueError, OverflowError) as cause:
        raise ValueError(f"{label} is not finite canonical JSON") from cause
    if not isinstance(normalized, dict) or len(content) > _MAX_PAYLOAD_BYTES:
        raise ValueError(f"{label} must be a bounded JSON object")
    return normalized


def _freeze_json(value: object) -> object:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


def _thaw_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _durable_create(path: Path, content: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} is required")
    if len(value.encode("utf-8")) > _MAX_TEXT_BYTES:
        raise ValueError(f"{label} exceeds its size bound")
    return value


def _uuid7(value: object, label: str) -> str:
    if not isinstance(value, str) or _UUID7.fullmatch(value) is None:
        raise ValueError(f"{label} must be a canonical UUIDv7")
    return value
