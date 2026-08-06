from __future__ import annotations

import inspect
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QAbstractTableModel
from PySide6.QtWidgets import QApplication, QTableView

import netverify.ui.data_table as data_table_module
from netverify.ui import (
    BoundedDataTableController,
    BoundedDataTableWidget,
    CursorPage,
    DataTableStateError,
    TableColumn,
    TableQuery,
    TableRow,
    apply_theme,
    load_design_tokens,
)

_COLUMNS = (
    TableColumn("sequence", "순서"),
    TableColumn("time", "수신 시각 (UTC)", compact_visible=False),
    TableColumn("source", "Source", compact_visible=False),
    TableColumn("message", "Message"),
)


class TenMillionRowServer:
    """Generates only requested slices; the 10M-row fixture is never materialized."""

    total_rows = 10_000_000
    snapshot_id = "fixture-snapshot-10m"

    def fetch(self, request) -> CursorPage:
        offset = 0 if request.cursor is None else int(request.cursor.removeprefix("opaque:"))
        stop = min(offset + request.limit, self.total_rows)
        rows = tuple(
            TableRow(
                row_id=f"event-{value}",
                cells=(
                    str(value),
                    "2026-08-05 12:00:00.000",
                    "collector-1",
                    f"verification event {value}",
                ),
            )
            for value in range(offset, stop)
        )
        next_cursor = None if stop == self.total_rows else f"opaque:{stop}"
        return CursorPage(
            request_id=request.request_id,
            query_revision=request.query_revision,
            snapshot_id=self.snapshot_id,
            total_rows=self.total_rows,
            rows=rows,
            next_cursor=next_cursor,
        )


class BoundedDataTableControllerTest(unittest.TestCase):
    def test_ten_million_row_cursor_pages_keep_only_bounded_cache(self) -> None:
        controller = BoundedDataTableController(
            _COLUMNS,
            page_size=200,
            cache_capacity=400,
        )
        server = TenMillionRowServer()
        request = controller.begin_query(
            TableQuery(search="error", sort_key="time", descending=True)
        )

        for page_number in range(4):
            self.assertLessEqual(request.limit, 200)
            self.assertEqual(request.query.search, "error")
            self.assertEqual(request.query.sort_key, "time")
            controller.apply_page(server.fetch(request))
            if page_number < 3:
                request = controller.request_next_page()

        snapshot = controller.snapshot
        self.assertEqual(snapshot.total_rows, 10_000_000)
        self.assertEqual(snapshot.cached_rows, 400)
        self.assertEqual(snapshot.cache_evicted_rows, 400)
        self.assertEqual(controller.rows[0].row_id, "event-400")
        self.assertEqual(controller.rows[-1].row_id, "event-799")
        self.assertEqual(snapshot.next_cursor, "opaque:800")

    def test_stale_snapshot_oversized_page_and_repeated_cursor_fail_closed(self) -> None:
        controller = BoundedDataTableController(_COLUMNS, page_size=2, cache_capacity=4)
        request = controller.begin_query(TableQuery())
        page = CursorPage(
            request_id=request.request_id,
            query_revision=request.query_revision,
            snapshot_id="snapshot-a",
            total_rows=5,
            rows=self._rows(0, 2),
            next_cursor="opaque:2",
        )
        controller.apply_page(page)

        next_request = controller.request_next_page()
        with self.assertRaises(DataTableStateError):
            controller.apply_page(
                CursorPage(
                    request_id=next_request.request_id,
                    query_revision=next_request.query_revision,
                    snapshot_id="snapshot-b",
                    total_rows=5,
                    rows=self._rows(2, 4),
                    next_cursor="opaque:4",
                )
            )

        controller = BoundedDataTableController(_COLUMNS, page_size=2, cache_capacity=4)
        request = controller.begin_query(TableQuery())
        with self.assertRaises(DataTableStateError):
            controller.apply_page(
                CursorPage(
                    request_id=request.request_id,
                    query_revision=request.query_revision,
                    snapshot_id="snapshot-a",
                    total_rows=5,
                    rows=self._rows(0, 3),
                    next_cursor="opaque:3",
                )
            )

        controller = BoundedDataTableController(_COLUMNS, page_size=2, cache_capacity=4)
        request = controller.begin_query(TableQuery())
        controller.apply_page(
            CursorPage(
                request_id=request.request_id,
                query_revision=request.query_revision,
                snapshot_id="snapshot-a",
                total_rows=5,
                rows=self._rows(0, 2),
                next_cursor="opaque:2",
            )
        )
        next_request = controller.request_next_page()
        with self.assertRaises(DataTableStateError):
            controller.apply_page(
                CursorPage(
                    request_id=next_request.request_id,
                    query_revision=next_request.query_revision,
                    snapshot_id="snapshot-a",
                    total_rows=5,
                    rows=self._rows(2, 4),
                    next_cursor="opaque:2",
                )
            )

    def test_live_updates_are_sampled_without_changing_source_counter(self) -> None:
        controller = BoundedDataTableController(
            _COLUMNS,
            page_size=20,
            cache_capacity=30,
            live_pending_capacity=50,
            live_sample_limit=10,
        )
        controller.offer_live_rows(self._rows(900, 1_000), source_received_count=1_000)

        pending = controller.snapshot
        self.assertEqual(pending.live_source_received, 1_000)
        self.assertEqual(pending.live_pending_rows, 50)
        self.assertEqual(pending.live_sampled_rows, 950)
        displayed = controller.flush_live_sample()

        self.assertEqual(
            tuple(row.row_id for row in displayed),
            tuple(f"event-{value}" for value in range(990, 1_000)),
        )
        snapshot = controller.snapshot
        self.assertEqual(snapshot.live_source_received, 1_000)
        self.assertEqual(snapshot.live_displayed_rows, 10)
        self.assertEqual(snapshot.live_sampled_rows, 990)
        self.assertEqual(snapshot.cached_rows, 10)

        smaller_cache = BoundedDataTableController(
            _COLUMNS,
            page_size=10,
            cache_capacity=20,
            live_pending_capacity=50,
            live_sample_limit=50,
        )
        smaller_cache.offer_live_rows(self._rows(0, 50), source_received_count=50)
        smaller_cache.flush_live_sample()
        self.assertEqual(smaller_cache.snapshot.cached_rows, 20)
        self.assertEqual(smaller_cache.snapshot.cache_evicted_rows, 30)
        self.assertEqual(smaller_cache.rows[0].row_id, "event-30")

    @staticmethod
    def _rows(first: int, last: int) -> tuple[TableRow, ...]:
        return tuple(
            TableRow(
                row_id=f"event-{value}",
                cells=(str(value), "2026-08-05 12:00:00.000", "source", f"event {value}"),
            )
            for value in range(first, last)
        )


class BoundedDataTableWidgetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False)

    def test_widget_emits_page_requests_and_uses_no_cell_widgets_or_io(self) -> None:
        widget = BoundedDataTableWidget(
            self.tokens,
            _COLUMNS,
            page_size=200,
            cache_capacity=400,
        )
        requests = []
        widget.pageRequested.connect(requests.append)
        widget.resize(1_280, 720)
        widget.show()
        request = widget.load()
        self.application.processEvents()

        self.assertEqual(requests, [request])
        self.assertLessEqual(request.limit, 200)
        self.assertIsInstance(widget.model, QAbstractTableModel)
        self.assertIsInstance(widget.table_view, QTableView)

        page = TenMillionRowServer().fetch(request)
        widget.apply_page(page)
        self.application.processEvents()
        self.assertEqual(widget.model.rowCount(), 200)
        self.assertIsNone(widget.table_view.indexWidget(widget.model.index(0, 0)))
        self.assertIn("10,000,000", widget._status.text())

        source = inspect.getsource(data_table_module)
        for forbidden in ("sqlite3", "duckdb", "open(", "csv", "export"):
            self.assertNotIn(forbidden, source.lower())
        widget.close()

    def test_widget_exposes_loading_empty_no_result_error_and_responsive_columns(self) -> None:
        widget = BoundedDataTableWidget(self.tokens, _COLUMNS, page_size=20)
        self.assertIn("아직", widget._state.text())
        request = widget.load()
        self.assertIn("불러오는 중", widget._state.text())
        widget.apply_page(
            CursorPage(
                request_id=request.request_id,
                query_revision=request.query_revision,
                snapshot_id="empty-snapshot",
                total_rows=0,
                rows=(),
                next_cursor=None,
            )
        )
        self.assertIn("표시할 데이터", widget._state.text())

        widget._search.setText("missing")
        request = widget.load()
        widget.apply_page(
            CursorPage(
                request_id=request.request_id,
                query_revision=request.query_revision,
                snapshot_id="no-result-snapshot",
                total_rows=0,
                rows=(),
                next_cursor=None,
            )
        )
        self.assertIn("검색 결과", widget._state.text())
        widget.show_error("서버 페이지를 불러오지 못했습니다")
        self.assertIn("불러오지 못했습니다", widget._state.text())

        widget.resize(390, 500)
        widget.show()
        self.application.processEvents()
        self.assertTrue(widget.table_view.isColumnHidden(1))
        self.assertTrue(widget.table_view.isColumnHidden(2))
        self.assertFalse(widget.table_view.isColumnHidden(0))
        self.assertFalse(widget.table_view.isColumnHidden(3))
        widget.close()


if __name__ == "__main__":
    unittest.main()
