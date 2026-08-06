from __future__ import annotations

import argparse
from pathlib import Path

from PySide6.QtWidgets import QApplication, QMainWindow

from netverify.ui import (
    BoundedDataTableWidget,
    CursorPage,
    TableColumn,
    TableRow,
    apply_theme,
    load_design_tokens,
)

_COLUMNS = (
    TableColumn("sequence", "순서"),
    TableColumn("time", "수신 시각 (UTC)", compact_visible=False),
    TableColumn("source", "Source", compact_visible=False),
    TableColumn("severity", "심각도", compact_visible=False),
    TableColumn("message", "Message"),
)


def main() -> int:
    parser = argparse.ArgumentParser(prog="capture-ui-data-table")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    application = QApplication.instance() or QApplication([])
    tokens = load_design_tokens()
    apply_theme(application, tokens, dark=False)

    for width, height in ((390, 700), (768, 720), (1280, 768)):
        window = QMainWindow()
        window.setWindowTitle("NetVerify Studio · Bounded data table")
        table = BoundedDataTableWidget(
            tokens,
            _COLUMNS,
            page_size=200,
            cache_capacity=400,
            live_pending_capacity=100,
            live_sample_limit=20,
        )
        window.setCentralWidget(table)
        request = table.load()
        table.apply_page(
            CursorPage(
                request_id=request.request_id,
                query_revision=request.query_revision,
                snapshot_id="ui-data-table-10m",
                total_rows=10_000_000,
                rows=_rows(0, 200),
                next_cursor="opaque:page:2:do-not-parse",
            )
        )
        table.offer_live_rows(_rows(9_999_900, 10_000_000), source_received_count=25_000)
        table.flush_live_sample()
        window.resize(width, height)
        window.show()
        application.processEvents()
        if not window.grab().save(str(output / f"data-table-{width}.png")):
            return 2
        window.close()
    return 0


def _rows(first: int, last: int) -> tuple[TableRow, ...]:
    severities = ("정보", "경고", "오류")
    return tuple(
        TableRow(
            row_id=f"event-{value}",
            cells=(
                f"{value:,}",
                f"2026-08-05 12:04:{value % 60:02d}.{value % 1_000:03d}",
                f"collector-{value % 4 + 1}",
                severities[value % len(severities)],
                f"interface xe-0/{value % 8}/{value % 48} verification event {value:,}",
            ),
        )
        for value in range(first, last)
    )


if __name__ == "__main__":
    raise SystemExit(main())
