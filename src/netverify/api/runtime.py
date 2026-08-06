"""Durable Local API command, audit and event-stream services."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from netverify.storage import (
    ApiAuditRecord,
    ApiCommandRecord,
    ApiEventRecord,
    ApiRuntimeStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

_EVENT_CLASSES = frozenset({"control", "error", "assertion", "bulk"})
_MAX_EVENT_PAYLOAD_BYTES = 8192


class ApiRuntimeError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class StoredApiResponse:
    status: int
    body: Mapping[str, object]
    headers: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class ApiEvent:
    id: str
    sequence: int
    event_class: str
    kind: str
    payload: Mapping[str, object]
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class ApiEventBatch:
    events: tuple[ApiEvent, ...]
    dropped_bulk_count: int
    next_sequence: int


class RepositoryApiRuntime:
    """Coordinate API durability through one repository contract."""

    def __init__(
        self,
        store: ApiRuntimeStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, ApiRuntimeStore):
            raise TypeError("store must implement ApiRuntimeStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("runtime factories must be callable")
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns
        self._event_condition = threading.Condition()

    def reserve_command(
        self,
        *,
        idempotency_key: str,
        command_hash: str,
    ) -> tuple[ApiCommandRecord, bool]:
        record = ApiCommandRecord(
            idempotency_key=idempotency_key,
            command_hash=command_hash,
            state="IN_PROGRESS",
            response_status=None,
            response_body_json=None,
            response_headers_json=None,
            created_at_ns=self._clock_ns(),
            completed_at_ns=None,
        )
        return self._call(lambda: self._store.reserve_api_command(record))

    def complete_command(
        self,
        reservation: ApiCommandRecord,
        response: StoredApiResponse,
    ) -> ApiCommandRecord:
        body_json = _runtime_json(dict(response.body))
        headers_json = _runtime_json(dict(response.headers))
        completed = ApiCommandRecord(
            idempotency_key=reservation.idempotency_key,
            command_hash=reservation.command_hash,
            state="COMPLETED",
            response_status=response.status,
            response_body_json=body_json,
            response_headers_json=headers_json,
            created_at_ns=reservation.created_at_ns,
            completed_at_ns=max(self._clock_ns(), reservation.created_at_ns),
        )
        return self._call(lambda: self._store.complete_api_command(completed))

    @staticmethod
    def response_from_record(record: ApiCommandRecord) -> StoredApiResponse:
        if (
            record.state != "COMPLETED"
            or record.response_status is None
            or record.response_body_json is None
            or record.response_headers_json is None
        ):
            raise ApiRuntimeError(
                "API_COMMAND_IN_PROGRESS",
                "API command has no committed response",
            )
        body = json.loads(record.response_body_json)
        headers = json.loads(record.response_headers_json)
        if not isinstance(body, dict) or not isinstance(headers, dict):
            raise ApiRuntimeError(
                "API_COMMAND_CORRUPT",
                "stored API response is invalid",
            )
        return StoredApiResponse(
            status=record.response_status,
            body=body,
            headers=headers,
        )

    def append_audit(
        self,
        *,
        request_id: str,
        actor: str,
        action: str,
        target: str,
        outcome: str,
        status: int,
        error_code: str | None,
        details_redacted: Mapping[str, object],
    ) -> ApiAuditRecord:
        previous = self._call(self._store.get_latest_api_audit)
        previous_hash = "0" * 64 if previous is None else previous.entry_hash
        timestamp_ns = self._clock_ns()
        record_id = self._id_factory()
        payload = {
            "action": action,
            "actor": actor,
            "details_redacted": dict(details_redacted),
            "error_code": error_code,
            "id": record_id,
            "outcome": outcome,
            "prev_hash": previous_hash,
            "request_id": request_id,
            "status": status,
            "target": target,
            "timestamp_ns": timestamp_ns,
        }
        record = ApiAuditRecord(
            id=record_id,
            request_id=request_id,
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            status=status,
            error_code=error_code,
            details_redacted_json=_runtime_json(dict(details_redacted)),
            timestamp_ns=timestamp_ns,
            prev_hash=previous_hash,
            entry_hash=hashlib.sha256(_runtime_json(payload).encode()).hexdigest(),
        )
        self._call(lambda: self._store.append_api_audit(record))
        return record

    def list_audit(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ApiAuditRecord, ...]:
        return self._call(lambda: self._store.list_api_audit(after_id=after_id, limit=limit))

    def publish_event(
        self,
        *,
        event_class: str,
        kind: str,
        payload: Mapping[str, object],
    ) -> ApiEvent:
        if event_class not in _EVENT_CLASSES:
            raise ApiRuntimeError(
                "API_EVENT_CLASS_INVALID",
                "event class must be control, error, assertion, or bulk",
            )
        if not isinstance(payload, Mapping):
            raise ApiRuntimeError(
                "API_EVENT_PAYLOAD_INVALID",
                "event payload must be a mapping",
            )
        payload_json = _runtime_json(dict(payload))
        if len(payload_json.encode()) > _MAX_EVENT_PAYLOAD_BYTES:
            raise ApiRuntimeError(
                "API_EVENT_PAYLOAD_LIMIT",
                "event payload exceeds its 8 KiB live-stream limit",
            )
        pending = ApiEventRecord(
            id=self._id_factory(),
            sequence=0,
            event_class=event_class,
            kind=kind,
            payload_json=payload_json,
            created_at_ns=self._clock_ns(),
        )
        record = self._call(lambda: self._store.append_api_event(pending))
        with self._event_condition:
            self._event_condition.notify_all()
        return _event_from_record(record)

    def query_events(
        self,
        *,
        after_sequence: int = 0,
        event_classes: tuple[str, ...] | None = None,
        limit: int = 200,
    ) -> tuple[ApiEvent, ...]:
        records = self._call(
            lambda: self._store.list_api_events(
                after_sequence=after_sequence,
                event_classes=event_classes,
                limit=limit,
            )
        )
        return tuple(_event_from_record(record) for record in records)

    def open_stream(
        self,
        *,
        after_sequence: int = 0,
        max_buffer: int = 50,
    ) -> ApiEventStream:
        if (
            isinstance(after_sequence, bool)
            or not isinstance(after_sequence, int)
            or after_sequence < 0
        ):
            raise ApiRuntimeError(
                "API_EVENT_CURSOR_INVALID",
                "event sequence must be a non-negative integer",
            )
        if (
            isinstance(max_buffer, bool)
            or not isinstance(max_buffer, int)
            or not 1 <= max_buffer <= 50
        ):
            raise ApiRuntimeError(
                "API_EVENT_BUFFER_INVALID",
                "event stream buffer must be between 1 and 50",
            )
        return ApiEventStream(self, after_sequence=after_sequence, max_buffer=max_buffer)

    def _wait_for_event(self, timeout: float) -> None:
        with self._event_condition:
            self._event_condition.wait(timeout)

    def _call[ResultT](self, operation: Callable[[], ResultT]) -> ResultT:
        try:
            return operation()
        except RepositoryError as cause:
            raise ApiRuntimeError(
                "API_RUNTIME_STORE_ERROR",
                "API runtime store operation failed",
                cause_code=cause.code,
            ) from cause


class ApiEventStream:
    def __init__(
        self,
        runtime: RepositoryApiRuntime,
        *,
        after_sequence: int,
        max_buffer: int,
    ) -> None:
        self._runtime = runtime
        self._sequence = after_sequence
        self._max_buffer = max_buffer
        self._closed = False

    @property
    def sequence(self) -> int:
        return self._sequence

    def close(self) -> None:
        self._closed = True

    def next_batch(self, *, timeout: float = 0.0) -> ApiEventBatch:
        if self._closed:
            raise ApiRuntimeError("API_EVENT_STREAM_CLOSED", "event stream is closed")
        records = self._runtime.query_events(after_sequence=self._sequence, limit=200)
        if not records and timeout > 0:
            self._runtime._wait_for_event(timeout)
            records = self._runtime.query_events(after_sequence=self._sequence, limit=200)
        if not records:
            return ApiEventBatch((), 0, self._sequence)

        priority = [event for event in records if event.event_class != "bulk"]
        if len(priority) >= self._max_buffer:
            selected = priority[: self._max_buffer]
            next_sequence = selected[-1].sequence
            dropped = sum(
                event.event_class == "bulk" for event in records if event.sequence <= next_sequence
            )
        else:
            capacity = self._max_buffer - len(priority)
            bulk = [event for event in records if event.event_class == "bulk"]
            selected_bulk = _sample_events(bulk, capacity)
            selected = sorted((*priority, *selected_bulk), key=lambda event: event.sequence)
            dropped = len(bulk) - len(selected_bulk)
            next_sequence = records[-1].sequence
        self._sequence = next_sequence
        return ApiEventBatch(tuple(selected), dropped, next_sequence)


def _sample_events(events: list[ApiEvent], capacity: int) -> list[ApiEvent]:
    if capacity <= 0 or not events:
        return []
    if len(events) <= capacity:
        return events
    if capacity == 1:
        return [events[-1]]
    indexes = {round(index * (len(events) - 1) / (capacity - 1)) for index in range(capacity)}
    return [events[index] for index in sorted(indexes)]


def _event_from_record(record: ApiEventRecord) -> ApiEvent:
    payload = json.loads(record.payload_json)
    if not isinstance(payload, dict):
        raise ApiRuntimeError("API_EVENT_CORRUPT", "stored event payload is invalid")
    return ApiEvent(
        id=record.id,
        sequence=record.sequence,
        event_class=record.event_class,
        kind=record.kind,
        payload=payload,
        created_at_ns=record.created_at_ns,
    )


def _runtime_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise ApiRuntimeError(
            "API_RUNTIME_JSON_INVALID",
            "API runtime value is not canonical JSON",
            cause_code=cause.code,
        ) from cause
