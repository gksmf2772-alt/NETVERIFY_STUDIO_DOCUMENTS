from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import asyncssh
from PySide6.QtWidgets import QApplication

from netverify.device_cli import CliHostKeyObservation
from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


@unittest.skipUnless(os.name == "nt", "Workbench quick target requires Windows")
class WorkbenchQuickTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    @patch("netverify.workbench.cli_service.observe_cli_host_key", new_callable=AsyncMock)
    def test_netconf_quick_target_creates_default_project_and_selects_endpoint(
        self, observe_host_key: AsyncMock
    ) -> None:
        observe_host_key.return_value = self._observation("192.0.2.10", 830)
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                self.assertEqual(window.projects, [])

                window._open_quick_target("netconf")
                self.application.processEvents()
                self.assertEqual(
                    window.quick_target_project.currentText(),
                    "로컬 테스트 (자동 생성)",
                )
                window.quick_target_host.setText("192.0.2.10")
                window.quick_target_username.setText("lab-user")
                window.quick_target_password.setText("test-password")
                with patch.object(
                    window, "_confirm_quick_target_host_key", return_value=True
                ), patch("netverify.ui.workbench_window.QMessageBox.warning") as warning:
                    window._save_quick_target()
                    self._wait_for_tasks(window)
                warning.assert_not_called()

                self.assertEqual(len(window.projects), 1)
                self.assertEqual(window.projects[0]["name"], "로컬 테스트")
                self.assertEqual(len(window.targets), 1)
                self.assertEqual(window.targets[0]["host"], "192.0.2.10")
                self.assertEqual(
                    window.target_combo.currentData(),
                    window.targets[0]["endpoint_id"],
                )
                self.assertIsNone(window.quick_target_dialog)
                observe_host_key.assert_awaited_once_with(
                    "192.0.2.10", 830, connect_timeout_seconds=15.0
                )
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def test_protocol_pages_expose_compact_quick_target_actions(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                for button in (
                    window.cli_quick_target_button,
                    window.snmp_quick_target_button,
                    window.netconf_quick_target_button,
                ):
                    self.assertEqual(button.text(), "빠른 대상 추가")

                window._open_quick_target("snmp-v2c")
                self.application.processEvents()
                self.assertEqual(window.quick_target_port.value(), 161)
                self.assertTrue(window.quick_target_host.isReadOnly())
                self.assertTrue(window.quick_target_community.isVisible())
                self.assertFalse(window.quick_target_username.isVisible())
                telnet_index = window.quick_target_protocol.findData("telnet")
                window.quick_target_protocol.setCurrentIndex(telnet_index)
                self.application.processEvents()
                self.assertEqual(window.quick_target_port.value(), 23)
                self.assertFalse(window.quick_target_host.isReadOnly())
                self.assertTrue(window.quick_target_username.isVisible())
                self.assertFalse(hasattr(window, "quick_target_host_key"))
                window.quick_target_dialog.close()
                self.application.processEvents()

                window.resize(390, 820)
                window.show()
                self.application.processEvents()
                for button in (
                    window.cli_quick_target_button,
                    window.snmp_quick_target_button,
                    window.netconf_quick_target_button,
                ):
                    self.assertEqual(button.text(), "대상 추가")
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @patch("netverify.workbench.cli_service.observe_cli_host_key", new_callable=AsyncMock)
    def test_cli_and_snmp_quick_targets_share_the_created_project(
        self, observe_host_key: AsyncMock
    ) -> None:
        observe_host_key.return_value = self._observation("192.0.2.20", 22)
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                window._open_quick_target("ssh")
                window.quick_target_host.setText("192.0.2.20")
                window.quick_target_username.setText("lab-user")
                window.quick_target_password.setText("test-password")
                with patch.object(
                    window, "_confirm_quick_target_host_key", return_value=True
                ), patch("netverify.ui.workbench_window.QMessageBox.warning") as warning:
                    window._save_quick_target()
                    self._wait_for_tasks(window)
                warning.assert_not_called()

                self.assertEqual(len(window.projects), 1)
                self.assertEqual(len(window.cli_targets), 1)
                self.assertEqual(window.cli_targets[0]["protocol"], "ssh")
                self.assertEqual(
                    window.cli_target_combo.currentData(),
                    window.cli_targets[0]["endpoint_id"],
                )

                window._open_quick_target("snmp-v2c")
                window.quick_target_community.setText("local-community")
                window._save_quick_target()
                self._wait_for_tasks(window)

                self.assertEqual(len(window.projects), 1)
                self.assertEqual(len(window.snmp_targets), 1)
                self.assertEqual(window.snmp_targets[0]["host"], "127.0.0.1")
                self.assertEqual(
                    window.snmp_target_combo.currentData(),
                    window.snmp_targets[0]["endpoint_id"],
                )
                observe_host_key.assert_awaited_once_with(
                    "192.0.2.20", 22, connect_timeout_seconds=15.0
                )
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @patch("netverify.workbench.cli_service.observe_cli_host_key", new_callable=AsyncMock)
    def test_rejected_ssh_host_key_does_not_create_target(
        self, observe_host_key: AsyncMock
    ) -> None:
        observe_host_key.return_value = self._observation("192.0.2.30", 22)
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                window._open_quick_target("ssh")
                window.quick_target_host.setText("192.0.2.30")
                window.quick_target_username.setText("lab-user")
                window.quick_target_password.setText("test-password")
                with patch.object(
                    window, "_confirm_quick_target_host_key", return_value=False
                ), patch("netverify.ui.workbench_window.QMessageBox.warning") as warning:
                    window._save_quick_target()
                    self._wait_for_tasks(window)
                warning.assert_not_called()

                self.assertEqual(window.projects, [])
                self.assertEqual(window.cli_targets, [])
                self.assertIn("저장을 취소", window.status_label.text())
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @patch("netverify.workbench.cli_service.observe_cli_host_key", new_callable=AsyncMock)
    def test_advanced_netconf_and_ssh_registration_observe_and_pin_keys(
        self, observe_host_key: AsyncMock
    ) -> None:
        observations = {
            ("192.0.2.40", 830): self._observation("192.0.2.40", 830),
            ("192.0.2.41", 22): self._observation("192.0.2.41", 22),
        }
        observe_host_key.side_effect = lambda host, port, **_: observations[(host, port)]
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                self._create_project(window, "고급 등록 테스트")

                window.device_name.setText("netconf-router")
                window.device_host.setText("192.0.2.40")
                window.device_username.setText("lab-user")
                window.device_password.setText("test-password")
                with patch.object(window, "_confirm_ssh_host_key", return_value=True):
                    window._create_target()
                    self._wait_for_tasks(window)

                self.assertFalse(hasattr(window, "host_key"))
                self.assertEqual(len(window.targets), 1)
                self.assertEqual(
                    window.targets[0]["trust_policy"]["pinned_sha256"],
                    observations[("192.0.2.40", 830)].sha256_fingerprint,
                )

                window.cli_device_name.setText("ssh-router")
                window.cli_device_host.setText("192.0.2.41")
                window.cli_device_username.setText("lab-user")
                window.cli_device_password.setText("test-password")
                with patch.object(window, "_confirm_ssh_host_key", return_value=True):
                    window._create_cli_target()
                    self._wait_for_tasks(window)

                self.assertFalse(hasattr(window, "cli_host_key"))
                self.assertEqual(len(window.cli_targets), 1)
                self.assertEqual(
                    window.cli_targets[0]["settings"]["pinned_sha256"],
                    observations[("192.0.2.41", 22)].sha256_fingerprint,
                )
                self.assertEqual(observe_host_key.await_count, 2)
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @patch("netverify.workbench.cli_service.observe_cli_host_key", new_callable=AsyncMock)
    def test_advanced_ssh_rejection_does_not_create_target(
        self, observe_host_key: AsyncMock
    ) -> None:
        observe_host_key.return_value = self._observation("192.0.2.50", 22)
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                self._create_project(window, "SSH 거부 테스트")
                window.cli_device_name.setText("rejected-router")
                window.cli_device_host.setText("192.0.2.50")
                window.cli_device_username.setText("lab-user")
                window.cli_device_password.setText("test-password")
                with patch.object(window, "_confirm_ssh_host_key", return_value=False):
                    window._create_cli_target()
                    self._wait_for_tasks(window)

                self.assertEqual(window.cli_targets, [])
                self.assertIn("저장을 취소", window.status_label.text())
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @staticmethod
    def _observation(host: str, port: int) -> CliHostKeyObservation:
        key = asyncssh.generate_private_key("ssh-ed25519")
        return CliHostKeyObservation(
            remote_host=host,
            remote_port=port,
            key_type=key.get_algorithm(),
            sha256_fingerprint=key.get_fingerprint("sha256"),
            public_key_openssh=key.export_public_key("openssh").strip(),
            observed_at_ns=1_700_000_000_000_000_000,
        )

    def _wait_for_tasks(self, window: object, *, timeout: float = 20) -> None:
        deadline = time.monotonic() + timeout
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")

    def _create_project(self, window: object, name: str) -> None:
        window.project_name.setText(name)  # type: ignore[attr-defined]
        window._create_project()  # type: ignore[attr-defined]
        self._wait_for_tasks(window)
        self.assertEqual(len(window.projects), 1)  # type: ignore[attr-defined]

    @staticmethod
    def _stop_timers(window: object) -> None:
        for timer_name in (
            "run_refresh_timer",
            "netconf_notification_timer",
            "syslog_live_timer",
            "analytics_backup_timer",
            "portability_timer",
        ):
            getattr(window, timer_name).stop()


if __name__ == "__main__":
    unittest.main()
