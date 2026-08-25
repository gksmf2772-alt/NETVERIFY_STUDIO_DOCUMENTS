from __future__ import annotations

import socket
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


class WorkbenchWindowsPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def test_actual_windows_loopback_preflight_runs_from_gui_and_releases_socket(self) -> None:
        free_port = self._free_tcp_port()
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = self._runtime(directory)
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                window.show()
                self._wait_for_tasks(window)
                window.syslog_live_timer.stop()
                window._select_page(16)
                window.windows_preflight_endpoint_id.setText("gui-loopback")
                window.windows_preflight_port.setValue(free_port)
                window.windows_preflight_dynamic.setChecked(True)
                window._windows_preflight_add_endpoint()
                self.assertEqual(len(window.windows_preflight_endpoints), 1)

                window._run_windows_preflight()
                self._wait_for_tasks(window, timeout=45)

                self.assertIn("READY", window.windows_preflight_summary.text())
                self.assertIn("확인 socket 해제됨", window.windows_preflight_summary.text())
                self.assertEqual(len(window.windows_preflight_hash.text()), 64)
                states = {
                    window.windows_preflight_result.topLevelItem(row).text(0):
                    window.windows_preflight_result.topLevelItem(row).text(1)
                    for row in range(window.windows_preflight_result.topLevelItemCount())
                }
                self.assertEqual(states["Local"], "BOUND")
                self.assertEqual(states["Firewall"], "SCOPED")
                self.assertEqual(states["Remote"], "UNVERIFIED")

                rebound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    rebound.bind(("127.0.0.1", free_port))
                finally:
                    rebound.close()
            finally:
                window.syslog_live_timer.stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def test_lab_nic_plan_requires_explicit_confirmation_before_inspection(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = self._runtime(directory)
            try:
                response = runtime.client().request(
                    "POST",
                    "/v1/windows/preflights",
                    payload={
                        "external_listener_confirmed": False,
                        "endpoints": [
                            {
                                "endpoint_id": "lab-listener",
                                "family": "IPV4",
                                "protocol": "UDP",
                                "address": "192.0.2.10",
                                "port": 5514,
                                "scope": "LAB_NIC",
                                "dual_stack": False,
                                "selected_interface_index": 7,
                                "remote_cidrs": ["192.0.2.0/24"],
                                "firewall_rule_name": "NetVerify-Syslog",
                                "program_path": "",
                                "lease_id": "lease-001",
                                "lease_seconds": 300,
                                "allow_dynamic_port": True,
                            }
                        ],
                    },
                    mutation=True,
                )
                self.assertEqual(response.status, 400, response.body)
                self.assertEqual(
                    response.body["error"]["code"],
                    "WINDOWS_PREFLIGHT_EXTERNAL_CONFIRMATION_REQUIRED",
                )
            finally:
                runtime.close()

    @staticmethod
    def _runtime(directory: str) -> WorkbenchRuntime:
        return WorkbenchRuntime(
            WorkbenchRuntimeConfig(
                Path(directory),
                Path("docs/requirements/build-capability-manifest.json").resolve(),
            )
        )

    @staticmethod
    def _free_tcp_port() -> int:
        temporary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            temporary.bind(("127.0.0.1", 0))
            return int(temporary.getsockname()[1])
        finally:
            temporary.close()

    def _wait_for_tasks(self, window: object, *, timeout: float = 15) -> None:
        deadline = time.monotonic() + timeout
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")


if __name__ == "__main__":
    unittest.main()
