"""Viewer-only pause and bounded live-render cursor state."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum


class ViewerStateError(RuntimeError):
    pass


class ViewerSourceState(str, Enum):
    LIVE = "live"
    STOPPED = "stopped"
    STALE = "stale"
    DISCONNECTED = "disconnected"

    @property
    def label(self) -> str:
        return {
            self.LIVE: "Live",
            self.STOPPED: "수집 중지",
            self.STALE: "Stale",
            self.DISCONNECTED: "연결 끊김",
        }[self]


@dataclass(frozen=True, slots=True)
class ViewerRow:
    sequence: int
    received_at_ns: int
    source: str
    message: str

    def __post_init__(self) -> None:
        if (
            isinstance(self.sequence, bool)
            or not isinstance(self.sequence, int)
            or self.sequence < 1
        ):
            raise ValueError("viewer row sequence must be a positive integer")
        if (
            isinstance(self.received_at_ns, bool)
            or not isinstance(self.received_at_ns, int)
            or self.received_at_ns < 0
        ):
            raise ValueError("viewer row received_at_ns must be a non-negative integer")
        if (
            not isinstance(self.source, str)
            or not self.source
            or self.source != self.source.strip()
        ):
            raise ValueError("viewer row source must be non-empty and trimmed")
        if not isinstance(self.message, str):
            raise TypeError("viewer row message must be text")


@dataclass(frozen=True, slots=True)
class ViewerSnapshot:
    source_state: ViewerSourceState
    paused_display: bool
    follow_enabled: bool
    collector_received_count: int
    storage_committed_count: int
    source_cursor: int
    render_cursor: int
    pending_display_count: int
    unseen_count: int
    displayed_count: int
    display_buffer_evicted_count: int
    dropped_count: int
    sampled_display_count: int
    last_received_at_ns: int | None

    @property
    def display_state_label(self) -> str:
        return "표시 일시정지" if self.paused_display else "Live"


class LiveViewerController:
    """Keeps viewer rendering independent from collector and durable storage counters."""

    def __init__(
        self,
        *,
        max_visible_rows: int = 200,
        max_pending_rows: int = 1_000,
        catch_up_limit: int = 50,
        max_batch_rows: int = 200,
    ) -> None:
        for value, label in (
            (max_visible_rows, "max_visible_rows"),
            (max_pending_rows, "max_pending_rows"),
            (catch_up_limit, "catch_up_limit"),
            (max_batch_rows, "max_batch_rows"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{label} must be a positive integer")
        if catch_up_limit > max_pending_rows or catch_up_limit > max_visible_rows:
            raise ValueError("catch_up_limit cannot exceed pending or visible row bounds")
        self.max_visible_rows = max_visible_rows
        self.max_pending_rows = max_pending_rows
        self.catch_up_limit = catch_up_limit
        self.max_batch_rows = max_batch_rows
        self._source_state = ViewerSourceState.LIVE
        self._paused_display = False
        self._follow_enabled = True
        self._collector_received_count = 0
        self._storage_committed_count = 0
        self._source_cursor = 0
        self._render_cursor = 0
        self._pending_display_count = 0
        self._unseen_count = 0
        self._display_buffer_evicted_count = 0
        self._dropped_count = 0
        self._sampled_display_count = 0
        self._last_received_at_ns: int | None = None
        self._rendered: deque[ViewerRow] = deque(maxlen=max_visible_rows)
        self._pending: deque[ViewerRow] = deque(maxlen=max_pending_rows)

    @property
    def rendered_rows(self) -> tuple[ViewerRow, ...]:
        return tuple(self._rendered)

    @property
    def snapshot(self) -> ViewerSnapshot:
        return ViewerSnapshot(
            source_state=self._source_state,
            paused_display=self._paused_display,
            follow_enabled=self._follow_enabled,
            collector_received_count=self._collector_received_count,
            storage_committed_count=self._storage_committed_count,
            source_cursor=self._source_cursor,
            render_cursor=self._render_cursor,
            pending_display_count=self._pending_display_count,
            unseen_count=self._unseen_count,
            displayed_count=len(self._rendered),
            display_buffer_evicted_count=self._display_buffer_evicted_count,
            dropped_count=self._dropped_count,
            sampled_display_count=self._sampled_display_count,
            last_received_at_ns=self._last_received_at_ns,
        )

    def set_source_state(self, state: ViewerSourceState) -> ViewerSnapshot:
        if not isinstance(state, ViewerSourceState):
            raise TypeError("state must be ViewerSourceState")
        self._source_state = state
        return self.snapshot

    def pause_display(self) -> ViewerSnapshot:
        self._paused_display = True
        return self.snapshot

    def resume_display(self) -> tuple[ViewerRow, ...]:
        if not self._paused_display:
            return ()
        selected = tuple(self._pending)[-self.catch_up_limit :]
        self._sampled_display_count += self._pending_display_count - len(selected)
        self._pending.clear()
        self._pending_display_count = 0
        self._paused_display = False
        self._append_rendered(selected)
        self._render_cursor = self._source_cursor
        if not self._follow_enabled:
            self._unseen_count += len(selected)
        return selected

    def set_follow(self, enabled: bool) -> ViewerSnapshot:
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be bool")
        self._follow_enabled = enabled
        if enabled:
            self._unseen_count = 0
        return self.snapshot

    def ingest(
        self,
        rows: tuple[ViewerRow, ...],
        *,
        collector_received_count: int,
        storage_committed_count: int,
        dropped_count: int = 0,
    ) -> tuple[ViewerRow, ...]:
        self._validate_batch(
            rows,
            collector_received_count=collector_received_count,
            storage_committed_count=storage_committed_count,
            dropped_count=dropped_count,
        )
        self._collector_received_count = collector_received_count
        self._storage_committed_count = storage_committed_count
        self._dropped_count = dropped_count
        if rows:
            self._source_cursor = rows[-1].sequence
            self._last_received_at_ns = rows[-1].received_at_ns
        if self._paused_display:
            self._pending.extend(rows)
            self._pending_display_count += len(rows)
            return ()
        self._append_rendered(rows)
        if rows:
            self._render_cursor = rows[-1].sequence
            if not self._follow_enabled:
                self._unseen_count += len(rows)
        return rows

    def _append_rendered(self, rows: tuple[ViewerRow, ...]) -> None:
        overflow = max(0, len(self._rendered) + len(rows) - self.max_visible_rows)
        self._display_buffer_evicted_count += overflow
        self._rendered.extend(rows)

    def _validate_batch(
        self,
        rows: tuple[ViewerRow, ...],
        *,
        collector_received_count: int,
        storage_committed_count: int,
        dropped_count: int,
    ) -> None:
        if not isinstance(rows, tuple) or any(not isinstance(row, ViewerRow) for row in rows):
            raise TypeError("rows must be a tuple of ViewerRow values")
        if len(rows) > self.max_batch_rows:
            raise ViewerStateError("viewer batch exceeds its configured row bound")
        sequences = tuple(row.sequence for row in rows)
        if sequences != tuple(sorted(set(sequences))) or (
            sequences and sequences[0] <= self._source_cursor
        ):
            raise ViewerStateError("viewer row sequences must be unique and increasing")
        for value, previous, label in (
            (collector_received_count, self._collector_received_count, "collector count"),
            (storage_committed_count, self._storage_committed_count, "storage count"),
            (dropped_count, self._dropped_count, "dropped count"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < previous:
                raise ViewerStateError(f"{label} cannot regress")
        if storage_committed_count > collector_received_count:
            raise ViewerStateError("storage count cannot exceed collector count")
