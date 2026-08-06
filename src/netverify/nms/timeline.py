"""Run/event timeline with explicit clock scope and ordering uncertainty."""

from __future__ import annotations

import hashlib
import heapq
import json
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from netverify.evidence.runtime_clock import RuntimeClockIdentity

from .alarm import NmsAlarmRecord
from .status import NmsKpiStatusView


class NmsTimelineKind(str, Enum):
    DEVICE_STATUS = "device_status"
    ALARM = "alarm"
    COLLECTOR_HEALTH = "collector_health"
    RUN_ACTION = "run_action"


class NmsTimelineLinkKind(str, Enum):
    RAW_EVENT = "raw_event"
    RUN = "run"
    ALARM = "alarm"
    STATUS = "status"


class NmsTimelineOrderBasis(str, Enum):
    FIRST = "first"
    MONOTONIC = "receive_monotonic"
    UTC_CERTAIN = "receive_utc_certain"
    UTC_UNCERTAIN = "receive_utc_uncertain"


@dataclass(frozen=True, slots=True)
class NmsTimelineClock:
    host_id: str
    engine_instance_id: str
    monotonic_epoch_id: str
    receive_monotonic_ns: int
    received_at_utc_ns: int
    clock_uncertainty_ns: int
    wall_clock_source: str
    monotonic_source: str
    source_wall_time_ns: int | None = None

    def __post_init__(self) -> None:
        for label, value in (
            ("host_id", self.host_id),
            ("engine_instance_id", self.engine_instance_id),
            ("monotonic_epoch_id", self.monotonic_epoch_id),
            ("wall_clock_source", self.wall_clock_source),
            ("monotonic_source", self.monotonic_source),
        ):
            _trimmed(value, label)
        _non_negative(self.receive_monotonic_ns, "receive_monotonic_ns")
        _non_negative(self.received_at_utc_ns, "received_at_utc_ns")
        _non_negative(self.clock_uncertainty_ns, "clock_uncertainty_ns")
        if self.source_wall_time_ns is not None:
            _non_negative(self.source_wall_time_ns, "source_wall_time_ns")

    @property
    def scope(self) -> tuple[str, str, str]:
        return self.host_id, self.engine_instance_id, self.monotonic_epoch_id

    @property
    def earliest_utc_ns(self) -> int:
        return max(0, self.received_at_utc_ns - self.clock_uncertainty_ns)

    @property
    def latest_utc_ns(self) -> int:
        return self.received_at_utc_ns + self.clock_uncertainty_ns


@dataclass(frozen=True, slots=True)
class NmsTimelineLink:
    kind: NmsTimelineLinkKind
    target_id: str
    target_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, NmsTimelineLinkKind):
            raise TypeError("timeline link kind must be NmsTimelineLinkKind")
        _trimmed(self.target_id, "timeline link target_id")
        if self.target_sha256 is not None:
            _sha256(self.target_sha256, "timeline link target_sha256")


@dataclass(frozen=True, slots=True)
class NmsTimelineEvent:
    timeline_event_id: str
    source_event_id: str
    project_id: str
    kind: NmsTimelineKind
    event_code: str
    clock: NmsTimelineClock
    links: tuple[NmsTimelineLink, ...]
    device_id: str | None = None
    collector_id: str | None = None
    run_id: str | None = None

    def __post_init__(self) -> None:
        for label, value in (
            ("timeline_event_id", self.timeline_event_id),
            ("source_event_id", self.source_event_id),
            ("project_id", self.project_id),
            ("event_code", self.event_code),
        ):
            _trimmed(value, label)
        if not isinstance(self.kind, NmsTimelineKind):
            raise TypeError("kind must be NmsTimelineKind")
        if not isinstance(self.clock, NmsTimelineClock):
            raise TypeError("clock must be NmsTimelineClock")
        if self.device_id is not None:
            _trimmed(self.device_id, "device_id")
        if self.collector_id is not None:
            _trimmed(self.collector_id, "collector_id")
        if self.run_id is not None:
            _trimmed(self.run_id, "run_id")
        if not self.links or any(not isinstance(link, NmsTimelineLink) for link in self.links):
            raise ValueError("timeline event must contain typed drill-down links")
        if not any(
            link.kind in {NmsTimelineLinkKind.RAW_EVENT, NmsTimelineLinkKind.RUN}
            for link in self.links
        ):
            raise ValueError("timeline event must drill down to a raw event or run")
        if self.kind is NmsTimelineKind.RUN_ACTION and self.run_id is None:
            raise ValueError("run action timeline event requires run_id")


@dataclass(frozen=True, slots=True)
class NmsTimelineItem:
    event: NmsTimelineEvent
    stable_sequence: int
    scope_sequence: int
    order_from_previous: NmsTimelineOrderBasis
    order_uncertain: bool


@dataclass(frozen=True, slots=True)
class NmsTimelineQuery:
    kinds: tuple[NmsTimelineKind, ...] = ()
    device_ids: tuple[str, ...] = ()
    collector_ids: tuple[str, ...] = ()
    run_ids: tuple[str, ...] = ()
    received_from_utc_ns: int | None = None
    received_to_utc_ns: int | None = None
    after_timeline_event_id: str | None = None
    expected_snapshot_sha256: str | None = None
    limit: int = 200

    def __post_init__(self) -> None:
        for value, label in (
            (self.received_from_utc_ns, "received_from_utc_ns"),
            (self.received_to_utc_ns, "received_to_utc_ns"),
        ):
            if value is not None:
                _non_negative(value, label)
        if (
            self.received_from_utc_ns is not None
            and self.received_to_utc_ns is not None
            and self.received_to_utc_ns < self.received_from_utc_ns
        ):
            raise ValueError("timeline UTC range is reversed")
        if self.after_timeline_event_id is not None:
            _trimmed(self.after_timeline_event_id, "after_timeline_event_id")
        if self.expected_snapshot_sha256 is not None:
            _sha256(self.expected_snapshot_sha256, "expected_snapshot_sha256")
        if (
            isinstance(self.limit, bool)
            or not isinstance(self.limit, int)
            or not 1 <= self.limit <= 200
        ):
            raise ValueError("timeline query limit must be between 1 and 200")


@dataclass(frozen=True, slots=True)
class NmsTimelinePage:
    items: tuple[NmsTimelineItem, ...]
    source_snapshot_sha256: str
    total_matched_events: int
    next_after_timeline_event_id: str | None


class NmsTimelineError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@runtime_checkable
class NmsTimelineQueryService(Protocol):
    def list_project_timeline(
        self,
        project_id: str,
        query: NmsTimelineQuery,
    ) -> NmsTimelinePage: ...


class InMemoryNmsTimelineStore(NmsTimelineQueryService):
    """Bounded idempotent timeline store with scope-aware merge ordering."""

    def __init__(
        self,
        *,
        max_events: int = 100_000,
        id_factory: Callable[[], str] = lambda: str(uuid.uuid4()),
    ) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        if not callable(id_factory):
            raise TypeError("id_factory must be callable")
        self._max_events = max_events
        self._id_factory = id_factory
        self._events: dict[str, NmsTimelineEvent] = {}
        self._source_index: dict[tuple[str, str, str], str] = {}
        self._stable_sequence: dict[str, int] = {}
        self._next_sequence = 1
        self._lock = threading.RLock()

    def append(
        self,
        *,
        source_event_id: str,
        project_id: str,
        kind: NmsTimelineKind,
        event_code: str,
        clock: NmsTimelineClock,
        links: tuple[NmsTimelineLink, ...],
        device_id: str | None = None,
        collector_id: str | None = None,
        run_id: str | None = None,
    ) -> NmsTimelineEvent:
        identity = (project_id, kind.value, source_event_id)
        with self._lock:
            existing_id = self._source_index.get(identity)
            if existing_id is not None:
                return self._events[existing_id]
            if len(self._events) >= self._max_events:
                raise NmsTimelineError(
                    "NMS_TIMELINE_CAPACITY_EXCEEDED",
                    "timeline event capacity was exceeded",
                )
            event_id = self._id_factory()
            event = NmsTimelineEvent(
                timeline_event_id=event_id,
                source_event_id=source_event_id,
                project_id=project_id,
                kind=kind,
                event_code=event_code,
                clock=clock,
                links=links,
                device_id=device_id,
                collector_id=collector_id,
                run_id=run_id,
            )
            if event_id in self._events:
                raise NmsTimelineError(
                    "NMS_TIMELINE_ID_COLLISION",
                    "timeline ID factory returned a duplicate",
                )
            self._events[event_id] = event
            self._source_index[identity] = event_id
            self._stable_sequence[event_id] = self._next_sequence
            self._next_sequence += 1
            return event

    def list_project_timeline(
        self,
        project_id: str,
        query: NmsTimelineQuery,
    ) -> NmsTimelinePage:
        _trimmed(project_id, "project_id")
        if not isinstance(query, NmsTimelineQuery):
            raise TypeError("query must be NmsTimelineQuery")
        with self._lock:
            project_events = tuple(
                event for event in self._events.values() if event.project_id == project_id
            )
            snapshot = _timeline_snapshot(project_events, self._stable_sequence)
            if (
                query.expected_snapshot_sha256 is not None
                and query.expected_snapshot_sha256 != snapshot
            ):
                raise NmsTimelineError(
                    "NMS_TIMELINE_SNAPSHOT_CHANGED",
                    "timeline changed while the result page was being read",
                )
            filtered = tuple(event for event in project_events if _matches(event, query))
            ordered = _order_events(filtered, self._stable_sequence)
            start = 0
            if query.after_timeline_event_id is not None:
                for index, item in enumerate(ordered):
                    if item.event.timeline_event_id == query.after_timeline_event_id:
                        start = index + 1
                        break
                else:
                    raise NmsTimelineError(
                        "NMS_TIMELINE_CURSOR_NOT_FOUND",
                        "timeline cursor target is not present in this result",
                    )
            page = ordered[start : start + query.limit]
            next_id = page[-1].event.timeline_event_id if start + len(page) < len(ordered) else None
            return NmsTimelinePage(page, snapshot, len(ordered), next_id)


def timeline_clock_from_runtime_identity(
    identity: RuntimeClockIdentity,
    *,
    host_id: str,
    receive_monotonic_ns: int,
    received_at_utc_ns: int,
    clock_uncertainty_ns: int,
    source_wall_time_ns: int | None = None,
) -> NmsTimelineClock:
    if not isinstance(identity, RuntimeClockIdentity):
        raise TypeError("identity must be RuntimeClockIdentity")
    return NmsTimelineClock(
        host_id=host_id,
        engine_instance_id=identity.engine_instance_id,
        monotonic_epoch_id=identity.monotonic_epoch_id,
        receive_monotonic_ns=receive_monotonic_ns,
        received_at_utc_ns=received_at_utc_ns,
        clock_uncertainty_ns=clock_uncertainty_ns,
        wall_clock_source=identity.wall_clock_source,
        monotonic_source=identity.monotonic_source,
        source_wall_time_ns=source_wall_time_ns,
    )


def append_alarm_timeline_event(
    store: InMemoryNmsTimelineStore,
    alarm: NmsAlarmRecord,
    *,
    clock: NmsTimelineClock,
) -> NmsTimelineEvent:
    if not isinstance(store, InMemoryNmsTimelineStore):
        raise TypeError("store must be InMemoryNmsTimelineStore")
    if not isinstance(alarm, NmsAlarmRecord):
        raise TypeError("alarm must be NmsAlarmRecord")
    raw = alarm.raw_links[-1]
    return store.append(
        source_event_id=f"alarm:{alarm.alarm_id}:{alarm.state_version}",
        project_id=alarm.project_id,
        kind=NmsTimelineKind.ALARM,
        event_code=f"{alarm.alarm_code}.{alarm.state.value}",
        clock=clock,
        links=(
            NmsTimelineLink(NmsTimelineLinkKind.ALARM, alarm.alarm_id),
            NmsTimelineLink(
                NmsTimelineLinkKind.RAW_EVENT,
                raw.source_event_id,
                raw.raw_event_sha256,
            ),
        ),
        device_id=alarm.device_id,
    )


def append_status_timeline_event(
    store: InMemoryNmsTimelineStore,
    status: NmsKpiStatusView,
    *,
    project_id: str,
    source_event_id: str,
    source_event_sha256: str,
    clock: NmsTimelineClock,
) -> NmsTimelineEvent:
    if not isinstance(store, InMemoryNmsTimelineStore):
        raise TypeError("store must be InMemoryNmsTimelineStore")
    if not isinstance(status, NmsKpiStatusView):
        raise TypeError("status must be NmsKpiStatusView")
    if status.series_id is None:
        raise NmsTimelineError(
            "NMS_TIMELINE_STATUS_SERIES_REQUIRED",
            "status timeline event requires a source series",
        )
    return store.append(
        source_event_id=source_event_id,
        project_id=project_id,
        kind=NmsTimelineKind.DEVICE_STATUS,
        event_code=f"{status.kpi_id}.{status.state.value}",
        clock=clock,
        links=(
            NmsTimelineLink(NmsTimelineLinkKind.STATUS, status.series_id),
            NmsTimelineLink(
                NmsTimelineLinkKind.RAW_EVENT,
                source_event_id,
                source_event_sha256,
            ),
        ),
        device_id=status.device_id,
    )


def append_collector_health_timeline_event(
    store: InMemoryNmsTimelineStore,
    *,
    project_id: str,
    collector_id: str,
    health: str,
    source_event_id: str,
    source_event_sha256: str,
    clock: NmsTimelineClock,
) -> NmsTimelineEvent:
    _trimmed(collector_id, "collector_id")
    _trimmed(health, "health")
    return store.append(
        source_event_id=source_event_id,
        project_id=project_id,
        kind=NmsTimelineKind.COLLECTOR_HEALTH,
        event_code=f"collector.{health}",
        clock=clock,
        links=(
            NmsTimelineLink(
                NmsTimelineLinkKind.RAW_EVENT,
                source_event_id,
                source_event_sha256,
            ),
        ),
        collector_id=collector_id,
    )


def append_run_action_timeline_event(
    store: InMemoryNmsTimelineStore,
    *,
    project_id: str,
    run_id: str,
    action: str,
    source_event_id: str,
    clock: NmsTimelineClock,
) -> NmsTimelineEvent:
    _trimmed(action, "action")
    return store.append(
        source_event_id=source_event_id,
        project_id=project_id,
        kind=NmsTimelineKind.RUN_ACTION,
        event_code=f"run.{action}",
        clock=clock,
        links=(NmsTimelineLink(NmsTimelineLinkKind.RUN, run_id),),
        run_id=run_id,
    )


def _order_events(
    events: tuple[NmsTimelineEvent, ...],
    stable_sequences: dict[str, int],
) -> tuple[NmsTimelineItem, ...]:
    chains: dict[tuple[str, str, str], list[NmsTimelineEvent]] = {}
    for event in events:
        chains.setdefault(event.clock.scope, []).append(event)
    sorted_chains: list[list[NmsTimelineEvent]] = []
    for chain in chains.values():
        chain.sort(
            key=lambda event: (
                event.clock.receive_monotonic_ns,
                stable_sequences[event.timeline_event_id],
                event.timeline_event_id,
            )
        )
        sorted_chains.append(chain)

    heap: list[tuple[int, int, str, int, int]] = []
    for chain_index, chain in enumerate(sorted_chains):
        event = chain[0]
        heapq.heappush(
            heap,
            (
                event.clock.received_at_utc_ns,
                stable_sequences[event.timeline_event_id],
                event.timeline_event_id,
                chain_index,
                0,
            ),
        )
    merged: list[NmsTimelineEvent] = []
    scope_ranks: dict[tuple[str, str, str], int] = {}
    rank_by_id: dict[str, int] = {}
    while heap:
        _, _, _, chain_index, item_index = heapq.heappop(heap)
        event = sorted_chains[chain_index][item_index]
        merged.append(event)
        rank = scope_ranks.get(event.clock.scope, 0) + 1
        scope_ranks[event.clock.scope] = rank
        rank_by_id[event.timeline_event_id] = rank
        next_index = item_index + 1
        if next_index < len(sorted_chains[chain_index]):
            next_event = sorted_chains[chain_index][next_index]
            heapq.heappush(
                heap,
                (
                    next_event.clock.received_at_utc_ns,
                    stable_sequences[next_event.timeline_event_id],
                    next_event.timeline_event_id,
                    chain_index,
                    next_index,
                ),
            )

    items: list[NmsTimelineItem] = []
    previous: NmsTimelineEvent | None = None
    for event in merged:
        basis, uncertain = _order_basis(previous, event)
        items.append(
            NmsTimelineItem(
                event=event,
                stable_sequence=stable_sequences[event.timeline_event_id],
                scope_sequence=rank_by_id[event.timeline_event_id],
                order_from_previous=basis,
                order_uncertain=uncertain,
            )
        )
        previous = event
    return tuple(items)


def _order_basis(
    previous: NmsTimelineEvent | None,
    current: NmsTimelineEvent,
) -> tuple[NmsTimelineOrderBasis, bool]:
    if previous is None:
        return NmsTimelineOrderBasis.FIRST, False
    if previous.clock.scope == current.clock.scope:
        return NmsTimelineOrderBasis.MONOTONIC, False
    if previous.clock.latest_utc_ns < current.clock.earliest_utc_ns:
        return NmsTimelineOrderBasis.UTC_CERTAIN, False
    return NmsTimelineOrderBasis.UTC_UNCERTAIN, True


def _matches(event: NmsTimelineEvent, query: NmsTimelineQuery) -> bool:
    received = event.clock.received_at_utc_ns
    return (
        (not query.kinds or event.kind in query.kinds)
        and (not query.device_ids or event.device_id in query.device_ids)
        and (not query.collector_ids or event.collector_id in query.collector_ids)
        and (not query.run_ids or event.run_id in query.run_ids)
        and (query.received_from_utc_ns is None or received >= query.received_from_utc_ns)
        and (query.received_to_utc_ns is None or received <= query.received_to_utc_ns)
    )


def _timeline_snapshot(
    events: tuple[NmsTimelineEvent, ...],
    stable_sequences: dict[str, int],
) -> str:
    return hashlib.sha256(
        _canonical_json(
            [
                {
                    "clock_scope": event.clock.scope,
                    "receive_monotonic_ns": event.clock.receive_monotonic_ns,
                    "received_at_utc_ns": event.clock.received_at_utc_ns,
                    "stable_sequence": stable_sequences[event.timeline_event_id],
                    "timeline_event_id": event.timeline_event_id,
                }
                for event in sorted(
                    events,
                    key=lambda item: stable_sequences[item.timeline_event_id],
                )
            ]
        )
    ).hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _trimmed(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty trimmed string")


def _sha256(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")


def _non_negative(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
