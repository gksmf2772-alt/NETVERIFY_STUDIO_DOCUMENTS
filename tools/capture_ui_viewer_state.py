from __future__ import annotations

import argparse
from pathlib import Path

from PySide6.QtWidgets import QApplication, QMainWindow

from netverify.ui import (
    LiveViewerWidget,
    ViewerRow,
    ViewerSourceState,
    apply_theme,
    load_design_tokens,
)


def main() -> int:
    parser = argparse.ArgumentParser(prog="capture-ui-viewer-state")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    application = QApplication.instance() or QApplication([])
    tokens = load_design_tokens()
    apply_theme(application, tokens, dark=False)
    for width, height in ((390, 700), (768, 720), (1280, 768)):
        window = QMainWindow()
        window.setWindowTitle("NetVerify Studio Viewer State")
        viewer = LiveViewerWidget(
            tokens,
            max_visible_rows=20,
            max_pending_rows=20,
            catch_up_limit=4,
        )
        window.setCentralWidget(viewer)
        viewer.ingest(
            _rows(1, 5),
            collector_received_count=5,
            storage_committed_count=5,
        )
        viewer.pause_display()
        viewer.ingest(
            _rows(6, 12),
            collector_received_count=12,
            storage_committed_count=12,
        )
        viewer.resume_display()
        viewer.pause_display()
        viewer.set_source_state(ViewerSourceState.STALE)
        viewer.ingest(
            _rows(13, 17),
            collector_received_count=17,
            storage_committed_count=17,
            dropped_count=2,
        )
        window.resize(width, height)
        window.show()
        application.processEvents()
        if not window.grab().save(str(output / f"viewer-state-{width}.png")):
            return 2
        window.close()
    return 0


def _rows(first: int, last: int) -> tuple[ViewerRow, ...]:
    return tuple(
        ViewerRow(
            sequence=value,
            received_at_ns=1_780_000_000_000_000_000 + value * 1_000_000,
            source="syslog-loopback",
            message=f"collector event {value}: interface state changed",
        )
        for value in range(first, last + 1)
    )


if __name__ == "__main__":
    raise SystemExit(main())
