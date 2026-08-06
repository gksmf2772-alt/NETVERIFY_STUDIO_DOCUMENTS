"""Bounded presentation state for server-paginated data tables."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


class DataTableStateError(RuntimeError):
    """Raised when a page or live update violates the UI boundary contract."""


@dataclass(frozen=True, slots=True)
class TableColumn:
    key: str
    header: str
    compact_visible: bool = True

    def __post_init__(self) -> None:
        for value, label in ((self.key, "key"), (self.header, "header")):
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise ValueError(f"table column {label} must be non-empty and trimmed")


@dataclass(frozen=True, slots=True)
class TableRow:
    """One already-redacted presentation row returned by the local Engine API."""

    row_id: str
    cells: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.row_id, str)
            or not self.row_id.strip()
            or self.row_id != self.row_id.strip()
        ):
            raise ValueError("table row_id must be non-empty and trimmed")
        if not isinstance(self.cells, tuple) or any(
            not isinstance(value, str) for value in self.cells
        ):
            raise TypeError("table cells must be a tuple of presentation strings")


@dataclass(frozen=True, slots=True)
class TableQuery:
    search: str = ""
    sort_key: str | None = None
    descending: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.search, str):
            raise TypeError("table search must be text")
        if len(self.search) > 512:
            raise ValueError("table search cannot exceed 512 characters")
        if self.sort_key is not None and (
            not isinstance(self.sort_key, str)
            or not self.sort_key.strip()
            or self.sort_key != self.sort_key.strip()
        ):
            raise ValueError("table sort_key must be non-empty and trimmed")
        if not isinstance(self.descending, bool):
            raise TypeError("table descending must be bool")


@dataclass(frozen=True, slots=True)
class PageRequest:
    request_id: str
    query_revision: int
    query: TableQuery
    cursor: str | None
    limit: int


@dataclass(frozen=True, slots=True)
class CursorPage:
    request_id: str
    query_revision: int
    snapshot_id: str
    total_rows: int
    rows: tuple[TableRow, ...]
    next_cursor: str | None


@dataclass(frozen=True, slots=True)
class DataTableSnapshot:
    query_revision: int
    snapshot_id: str | None
    total_rows: int | None
    cached_rows: int
    cache_capacity: int
    cache_evicted_rows: int
    next_cursor: str | None
    page_request_pending: bool
    exhausted: bool
    live_source_received: int
    live_pending_rows: int
    live_displayed_rows: int
    live_sampled_rows: int


class BoundedDataTableController:
    """Owns cursor sequencing and bounded display state, but performs no I/O."""

    HARD_PAGE_LIMIT = 200

    def __init__(
        self,
        columns: tuple[TableColumn, ...],
        *,
        page_size: int = 200,
        cache_capacity: int = 600,
        live_pending_capacity: int = 400,
        live_sample_limit: int = 20,
    ) -> None:
        if not columns or any(not isinstance(column, TableColumn) for column in columns):
            raise ValueError("columns must contain TableColumn values")
        keys = tuple(column.key for column in columns)
        if len(keys) != len(set(keys)):
            raise ValueError("table column keys must be unique")
        self._positive_bound(page_size, "page_size")
        self._positive_bound(cache_capacity, "cache_capacity")
        self._positive_bound(live_pending_capacity, "live_pending_capacity")
        self._positive_bound(live_sample_limit, "live_sample_limit")
        if page_size > self.HARD_PAGE_LIMIT:
            raise ValueError("page_size cannot exceed the hard limit of 200")
        if cache_capacity < page_size:
            raise ValueError("cache_capacity cannot be smaller than page_size")
        if live_sample_limit > live_pending_capacity:
            raise ValueError("live_sample_limit cannot exceed live_pending_capacity")

        self.columns = columns
        self.page_size = page_size
        self.cache_capacity = cache_capacity
        self.live_pending_capacity = live_pending_capacity
        self.live_sample_limit = live_sample_limit
        self._rows: deque[TableRow] = deque()
        self._live_pending: deque[TableRow] = deque(maxlen=live_pending_capacity)
        self._query = TableQuery()
        self._query_revision = 0
        self._request_sequence = 0
        self._pending_request: PageRequest | None = None
        self._snapshot_id: str | None = None
        self._total_rows: int | None = None
        self._next_cursor: str | None = None
        self._seen_cursors: set[str] = set()
        self._exhausted = False
        self._cache_evicted_rows = 0
        self._live_source_received = 0
        self._live_displayed_rows = 0

    @property
    def rows(self) -> tuple[TableRow, ...]:
        return tuple(self._rows)

    @property
    def snapshot(self) -> DataTableSnapshot:
        return DataTableSnapshot(
            query_revision=self._query_revision,
            snapshot_id=self._snapshot_id,
            total_rows=self._total_rows,
            cached_rows=len(self._rows),
            cache_capacity=self.cache_capacity,
            cache_evicted_rows=self._cache_evicted_rows,
            next_cursor=self._next_cursor,
            page_request_pending=self._pending_request is not None,
            exhausted=self._exhausted,
            live_source_received=self._live_source_received,
            live_pending_rows=len(self._live_pending),
            live_displayed_rows=self._live_displayed_rows,
            live_sampled_rows=max(
                0,
                self._live_source_received - self._live_displayed_rows - len(self._live_pending),
            ),
        )

    def begin_query(self, query: TableQuery) -> PageRequest:
        if not isinstance(query, TableQuery):
            raise TypeError("query must be TableQuery")
        if query.sort_key is not None and query.sort_key not in {
            column.key for column in self.columns
        }:
            raise DataTableStateError("query sort_key is not a declared column")
        self._query = query
        self._query_revision += 1
        self._pending_request = None
        self._snapshot_id = None
        self._total_rows = None
        self._next_cursor = None
        self._seen_cursors.clear()
        self._exhausted = False
        self._rows.clear()
        self._cache_evicted_rows = 0
        return self._make_request(None)

    def request_next_page(self) -> PageRequest:
        if self._query_revision == 0:
            raise DataTableStateError("begin_query must be called first")
        if self._pending_request is not None:
            raise DataTableStateError("a page request is already pending")
        if self._exhausted or self._next_cursor is None:
            raise DataTableStateError("the current result has no next page")
        return self._make_request(self._next_cursor)

    def apply_page(self, page: CursorPage) -> tuple[TableRow, ...]:
        if not isinstance(page, CursorPage):
            raise TypeError("page must be CursorPage")
        request = self._pending_request
        if request is None:
            raise DataTableStateError("no page request is pending")
        if page.request_id != request.request_id or page.query_revision != request.query_revision:
            raise DataTableStateError("stale or unrelated page response")
        self._validate_text(page.snapshot_id, "snapshot_id")
        if (
            isinstance(page.total_rows, bool)
            or not isinstance(page.total_rows, int)
            or page.total_rows < 0
        ):
            raise DataTableStateError("page total_rows must be a non-negative integer")
        if not isinstance(page.rows, tuple) or any(
            not isinstance(row, TableRow) for row in page.rows
        ):
            raise DataTableStateError("page rows must be a tuple of TableRow values")
        if len(page.rows) > request.limit or len(page.rows) > self.HARD_PAGE_LIMIT:
            raise DataTableStateError("page exceeds the requested or hard row limit")
        self._validate_rows(page.rows)
        cached_ids = {row.row_id for row in self._rows}
        if any(row.row_id in cached_ids for row in page.rows):
            raise DataTableStateError("server page repeats a row in the bounded cache")
        if self._snapshot_id is not None and page.snapshot_id != self._snapshot_id:
            raise DataTableStateError("server snapshot changed during cursor pagination")
        if self._total_rows is not None and page.total_rows != self._total_rows:
            raise DataTableStateError("server total changed within a cursor snapshot")
        if page.total_rows < len(page.rows):
            raise DataTableStateError("page total_rows is smaller than the returned page")
        next_cursor = self._validated_cursor(page.next_cursor)
        if next_cursor is not None and (
            next_cursor == request.cursor or next_cursor in self._seen_cursors
        ):
            raise DataTableStateError("server cursor did not advance")

        self._snapshot_id = page.snapshot_id
        self._total_rows = page.total_rows
        if request.cursor is not None:
            self._seen_cursors.add(request.cursor)
        self._next_cursor = next_cursor
        self._exhausted = next_cursor is None
        self._pending_request = None
        self._append_bounded(page.rows)
        return page.rows

    def offer_live_rows(
        self,
        rows: tuple[TableRow, ...],
        *,
        source_received_count: int,
    ) -> None:
        if not isinstance(rows, tuple) or any(not isinstance(row, TableRow) for row in rows):
            raise TypeError("live rows must be a tuple of TableRow values")
        self._validate_rows(rows)
        if (
            isinstance(source_received_count, bool)
            or not isinstance(source_received_count, int)
            or source_received_count < self._live_source_received
        ):
            raise DataTableStateError("live source received count cannot regress")
        delta = source_received_count - self._live_source_received
        if len(rows) > delta:
            raise DataTableStateError("live rows cannot exceed the source counter delta")
        self._live_source_received = source_received_count
        self._live_pending.extend(rows)

    def flush_live_sample(self) -> tuple[TableRow, ...]:
        selected = tuple(self._live_pending)[-self.live_sample_limit :]
        self._live_pending.clear()
        existing = {row.row_id for row in self._rows}
        unique = tuple(row for row in selected if row.row_id not in existing)
        self._append_bounded(unique)
        self._live_displayed_rows += len(unique)
        return unique

    def _make_request(self, cursor: str | None) -> PageRequest:
        self._request_sequence += 1
        request = PageRequest(
            request_id=f"table-{self._query_revision}-{self._request_sequence}",
            query_revision=self._query_revision,
            query=self._query,
            cursor=cursor,
            limit=min(self.page_size, self.HARD_PAGE_LIMIT),
        )
        self._pending_request = request
        return request

    def _append_bounded(self, rows: tuple[TableRow, ...]) -> None:
        overflow = max(0, len(self._rows) + len(rows) - self.cache_capacity)
        for _ in range(min(overflow, len(self._rows))):
            self._rows.popleft()
        self._cache_evicted_rows += overflow
        remaining_capacity = self.cache_capacity - len(self._rows)
        if remaining_capacity:
            self._rows.extend(rows[-remaining_capacity:])

    def _validate_rows(self, rows: tuple[TableRow, ...]) -> None:
        ids = tuple(row.row_id for row in rows)
        if len(ids) != len(set(ids)):
            raise DataTableStateError("row IDs must be unique within a batch")
        if any(len(row.cells) != len(self.columns) for row in rows):
            raise DataTableStateError("row cell count does not match the table schema")

    @staticmethod
    def _positive_bound(value: int, label: str) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{label} must be a positive integer")

    @staticmethod
    def _validate_text(value: str, label: str) -> None:
        if not isinstance(value, str) or not value.strip() or value != value.strip():
            raise DataTableStateError(f"{label} must be non-empty and trimmed")

    def _validated_cursor(self, value: str | None) -> str | None:
        if value is None:
            return None
        self._validate_text(value, "next_cursor")
        if len(value) > 4_096:
            raise DataTableStateError("next_cursor exceeds the UI transport bound")
        return value
