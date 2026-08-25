from __future__ import annotations

import os
import socket
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogUdpCollector,
)
from netverify.ui import (
    LiveViewerController,
    LiveViewerWidget,
    ViewerRow,
    ViewerSourceState,
    ViewerStateError,
    apply_theme,
    load_design_tokens,
)


def _rows(first: int, last: int) -> tuple[ViewerRow, ...]:
    return tuple(
        ViewerRow(
            sequence=value,
            received_at_ns=1_780_000_000_000_000_000 + value,
            source="collector-1",
            message=f"event {value}",
        )
        for value in range(first, last + 1)
    )


class LiveViewerControllerTest(unittest.TestCase):
    def test_pause_freezes_only_render_cursor_and_resume_is_bounded(self) -> None:
        controller = LiveViewerController(
            max_visible_rows=10,
            max_pending_rows=6,
            catch_up_limit=3,
        )
        controller.ingest(
            _rows(1, 2),
            collector_received_count=2,
            storage_committed_count=2,
        )
        controller.pause_display()
        rendered = controller.ingest(
            _rows(3, 8),
            collector_received_count=8,
            storage_committed_count=8,
            dropped_count=1,
        )

        self.assertEqual(rendered, ())
        paused = controller.snapshot
        self.assertTrue(paused.paused_display)
        self.assertEqual(paused.render_cursor, 2)
        self.assertEqual(paused.source_cursor, 8)
        self.assertEqual(paused.collector_received_count, 8)
        self.assertEqual(paused.storage_committed_count, 8)
        self.assertEqual(paused.pending_display_count, 6)

        catch_up = controller.resume_display()
        self.assertEqual(tuple(row.sequence for row in catch_up), (6, 7, 8))
        resumed = controller.snapshot
        self.assertFalse(resumed.paused_display)
        self.assertEqual(resumed.render_cursor, 8)
        self.assertEqual(resumed.sampled_display_count, 3)
        self.assertEqual(resumed.dropped_count, 1)

    def test_pending_buffer_and_counter_regression_are_bounded(self) -> None:
        controller = LiveViewerController(
            max_visible_rows=5,
            max_pending_rows=5,
            catch_up_limit=2,
        )
        controller.pause_display()
        controller.ingest(
            _rows(1, 20),
            collector_received_count=20,
            storage_committed_count=19,
        )
        self.assertEqual(
            tuple(row.sequence for row in controller.resume_display()),
            (19, 20),
        )
        self.assertEqual(controller.snapshot.sampled_display_count, 18)
        with self.assertRaises(ViewerStateError):
            controller.ingest(
                (),
                collector_received_count=19,
                storage_committed_count=19,
            )


class LiveViewerWidgetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False)

    def test_widget_distinguishes_display_pause_source_state_and_follow(self) -> None:
        viewer = LiveViewerWidget(
            self.tokens,
            max_visible_rows=10,
            max_pending_rows=10,
            catch_up_limit=2,
        )
        viewer.show()
        self.assertEqual(viewer._state.text(), "아직 수신된 항목이 없습니다")
        viewer.show_loading()
        self.assertIn("불러오는 중", viewer._state.text())
        viewer.show_error("Collector 데이터를 표시하지 못했습니다")
        self.assertIn("표시하지 못했습니다", viewer._state.text())
        viewer.ingest(
            _rows(1, 2),
            collector_received_count=2,
            storage_committed_count=2,
        )
        viewer.pause_display()
        viewer.ingest(
            _rows(3, 7),
            collector_received_count=7,
            storage_committed_count=7,
            dropped_count=1,
        )
        self.application.processEvents()

        self.assertIs(viewer._content.currentWidget(), viewer._table)
        self.assertEqual(viewer.model.rowCount(), 2)
        self.assertIn("정지 | 수신 7 | 저장 7 | 대기 5", viewer._status.text())
        self.assertEqual(viewer._source_label.text(), "수집: Live")
        self.assertEqual(viewer.snapshot.storage_committed_count, 7)
        viewer.set_source_state(ViewerSourceState.STOPPED)
        self.assertEqual(viewer._source_label.text(), "수집: 수집 중지")

        viewer.resume_display()
        self.application.processEvents()
        self.assertEqual(viewer.model.rowCount(), 4)
        self.assertIn("표본 제외 3", viewer._status.text())
        viewer.stop_follow()
        viewer.set_source_state(ViewerSourceState.STALE)
        viewer.ingest(
            _rows(8, 9),
            collector_received_count=9,
            storage_committed_count=9,
            dropped_count=1,
        )
        self.assertTrue(viewer._follow_button.isVisible())
        self.assertIn("새 항목 2개", viewer._follow_button.text())
        self.assertEqual(viewer._source_label.text(), "수집: Stale")
        viewer.resume_follow()
        self.assertFalse(viewer._follow_button.isVisible())
        self.assertEqual(viewer.snapshot.unseen_count, 0)
        self.assertNotIn("Run PAUSED", viewer._status.text())
        viewer.close()


class LiveViewerActualCollectorTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.application = QApplication.instance() or QApplication([])
        self.tokens = load_design_tokens()
        apply_theme(self.application, self.tokens, dark=False)
        self.temporary = tempfile.TemporaryDirectory()
        self.repository = SqliteRepository(Path(self.temporary.name) / "viewer.sqlite3")
        self.project_id = new_uuid7()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="viewer-state",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        service = SyslogIngestService(
            self.project_id,
            SyslogParser(SyslogParserProfile("UTC", 0)),
            self.repository,
        )
        self.collector = await SyslogUdpCollector.start(service)

    async def asyncTearDown(self) -> None:
        await self.collector.close()
        self.repository.close()
        self.temporary.cleanup()

    async def test_paused_viewer_does_not_stop_actual_collection_or_storage(self) -> None:
        viewer = LiveViewerWidget(
            self.tokens,
            max_visible_rows=10,
            max_pending_rows=10,
            catch_up_limit=2,
        )
        first = await self._send(1)
        viewer.ingest(
            (self._viewer_row(1, first),),
            collector_received_count=self.collector.stats.datagrams_received,
            storage_committed_count=len(self.repository.list_observations(self.project_id)),
        )
        viewer.pause_display()
        received = [await self._send(sequence) for sequence in range(2, 7)]
        viewer.ingest(
            tuple(
                self._viewer_row(sequence, result)
                for sequence, result in zip(range(2, 7), received, strict=True)
            ),
            collector_received_count=self.collector.stats.datagrams_received,
            storage_committed_count=len(self.repository.list_observations(self.project_id)),
        )

        self.assertEqual(self.collector.stats.datagrams_received, 6)
        self.assertEqual(self.collector.stats.observations_stored, 6)
        self.assertEqual(len(self.repository.list_observations(self.project_id)), 6)
        self.assertEqual(viewer.model.rowCount(), 1)
        self.assertEqual(viewer.snapshot.render_cursor, 1)
        self.assertEqual(viewer.snapshot.source_cursor, 6)
        viewer.resume_display()
        self.assertEqual(viewer.model.rowCount(), 3)
        self.assertEqual(viewer.snapshot.render_cursor, 6)
        self.assertEqual(viewer.snapshot.sampled_display_count, 3)
        viewer.close()

    async def _send(self, sequence: int):
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sender.sendto(
                f"<13>Oct 11 22:14:15 localhost nvs: viewer-{sequence}".encode(),
                self.collector.local_address,
            )
        finally:
            sender.close()
        return await self.collector.receive(timeout_seconds=2.0)

    @staticmethod
    def _viewer_row(sequence: int, result) -> ViewerRow:
        return ViewerRow(
            sequence=sequence,
            received_at_ns=result.event.received_at_ns,
            source=result.event.source_host,
            message=result.event.message,
        )


if __name__ == "__main__":
    unittest.main()
