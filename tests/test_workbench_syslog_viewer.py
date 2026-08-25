from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.ui.viewer_state import ViewerSourceState
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


class WorkbenchSyslogViewerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def test_display_pause_keeps_actual_syslog_collection_and_storage_live(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            client = runtime.client()
            project = client.request(
                "POST",
                "/v1/projects",
                payload={"name": "Viewer Lab", "owner": "local", "timezone": "Asia/Seoul"},
                mutation=True,
            ).body["project"]
            listener = client.request(
                "POST",
                "/v1/syslog/listeners/start",
                payload={
                    "project_id": project["id"],
                    "transport": "udp",
                    "port": 0,
                    "framing": "octet-counting",
                },
                mutation=True,
            ).body["listener"]
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                window.show()
                self._wait_for_tasks(window)
                window.syslog_live_timer.stop()
                self._wait_for_tasks(window)
                self.assertEqual(window.syslog_live_project_id, project["id"])
                self.assertEqual(
                    window.syslog_live_viewer.snapshot.source_state,
                    ViewerSourceState.LIVE,
                )

                window.syslog_live_viewer.pause_display()
                generated = client.request(
                    "POST",
                    "/v1/syslog/generate",
                    payload={
                        "listener_id": listener["listener_id"],
                        "replay_mode": "generate",
                        "source_event_id": "",
                        "count": 4,
                        "rate_per_second": 100,
                        "seed": 5277,
                        "malformed_fixture": "",
                        "malformed_every": None,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                self.assertEqual(generated.status, 200, generated.body)
                self._wait_for_events(client, project["id"], 4)

                window._poll_syslog_live_viewer()
                self._wait_for_tasks(window)
                snapshot = window.syslog_live_viewer.snapshot
                self.assertEqual(snapshot.collector_received_count, 4)
                self.assertEqual(snapshot.storage_committed_count, 4)
                self.assertEqual(snapshot.pending_display_count, 4)
                self.assertEqual(snapshot.render_cursor, 0)
                self.assertEqual(window.syslog_live_viewer.model.rowCount(), 0)

                window.syslog_live_viewer.resume_display()
                self.application.processEvents()
                resumed = window.syslog_live_viewer.snapshot
                self.assertEqual(resumed.render_cursor, 4)
                self.assertEqual(window.syslog_live_viewer.model.rowCount(), 4)

                stopped = client.request(
                    "POST",
                    f"/v1/syslog/listeners/{listener['listener_id']}/stop",
                    payload={},
                    mutation=True,
                )
                self.assertEqual(stopped.status, 200, stopped.body)
                window._poll_syslog_live_viewer()
                self._wait_for_tasks(window)
                self.assertEqual(
                    window.syslog_live_viewer.snapshot.source_state,
                    ViewerSourceState.STOPPED,
                )
            finally:
                window.syslog_live_timer.stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def _wait_for_tasks(self, window: object) -> None:
        deadline = time.monotonic() + 10
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")

    def _wait_for_events(self, client: object, project_id: str, expected: int) -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            items = client.request(  # type: ignore[attr-defined]
                "GET", f"/v1/syslog/events?project_id={project_id}&limit=100"
            ).body["items"]
            if len(items) >= expected:
                return
            time.sleep(0.02)
        self.fail("Syslog events were not stored before the deadline")


if __name__ == "__main__":
    unittest.main()
