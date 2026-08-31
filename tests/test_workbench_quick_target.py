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
    def test_sftp_quick_target_selects_new_key_when_old_endpoint_exists(
        self, observe_host_key: AsyncMock
    ) -> None:
        new_observation = self._observation("192.0.2.60", 22)
        observe_host_key.return_value = new_observation
        old_key = asyncssh.generate_private_key("ssh-ed25519")
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            client = runtime.client()
            project = client.request(
                "POST",
                "/v1/projects",
                payload={"name": "SFTP Lab", "owner": "local", "timezone": "Asia/Seoul"},
                mutation=True,
            ).body["project"]
            old_credential = client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "kind": "CLI_PASSWORD",
                    "label": "old-login",
                    "username": "admin",
                    "password": "old-password",
                },
                mutation=True,
            ).body["credential"]
            device = client.request(
                "POST",
                f"/v1/projects/{project['id']}/devices",
                payload={"name": "SR12e", "mgmt_host": "192.0.2.60"},
                mutation=True,
            ).body["device"]
            old_endpoint = client.request(
                "POST",
                f"/v1/devices/{device['id']}/endpoints",
                payload={
                    "protocol": "ssh",
                    "role": "management",
                    "host": "192.0.2.60",
                    "port": 22,
                    "transport": "ssh",
                    "address_family": "auto",
                    "timeout_ms": 15000,
                    "trust_policy": {
                        "mode": "pinned-sha256",
                        "pinned_sha256": old_key.get_fingerprint("sha256"),
                        "prompt_pattern": "[>#] ?$",
                        "encoding": "utf-8",
                    },
                    "credential_ref_id": old_credential["credential_id"],
                },
                mutation=True,
            ).body["endpoint"]
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                self._wait_for_tasks(window)
                self.assertEqual(window.file_sftp_target.currentData(), old_endpoint["id"])

                window._open_quick_target("sftp")
                self.application.processEvents()
                self.assertEqual(window.quick_target_device.currentData(), device["id"])
                window.quick_target_username.setText("admin")
                window.quick_target_password.setText("new-password")
                with patch.object(
                    window, "_confirm_quick_target_host_key", return_value=True
                ):
                    window._save_quick_target()
                    self._wait_for_tasks(window)

                new_target = next(
                    item
                    for item in window.file_sftp_targets
                    if item.get("host_key_fingerprint")
                    == new_observation.sha256_fingerprint
                )
                self.assertEqual(window.file_sftp_target.currentData(), new_target["endpoint_id"])
                self.assertNotEqual(window.file_sftp_target.currentData(), old_endpoint["id"])
                self.assertIn(
                    new_observation.sha256_fingerprint.removeprefix("SHA256:")[:8],
                    window.file_sftp_target.currentText(),
                )
                self.assertIsNone(window._pending_quick_target)
            finally:
                self._stop_timers(window)
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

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
                self.assertEqual(window.netconf_write_mode.currentData(), "locked")
                self.assertTrue(window.global_shared_opt_in.isHidden())
                shared_index = window.netconf_write_mode.findData("global-shared")
                window.netconf_write_mode.setCurrentIndex(shared_index)
                self.assertFalse(window.global_shared_opt_in.isHidden())
                self.assertIn("candidate 잠금 없이", window.netconf_write_mode_note.text())
                window.preflight = {"approval_binding_hash": "approved"}
                window.lab_opt_in.setChecked(True)
                self.assertFalse(window.write_button.isEnabled())
                window.global_shared_opt_in.setChecked(True)
                self.assertTrue(window.write_button.isEnabled())
                window.netconf_write_mode.setCurrentIndex(
                    window.netconf_write_mode.findData("locked")
                )
                self.assertIsNone(window.preflight)
                self.assertFalse(window.write_button.isEnabled())
                window.results_project.addItem("test", "project-1")
                with patch.object(window, "_start") as start:
                    window._load_receipts()
                self.assertFalse(start.call_args.kwargs["announce"])
                with patch.object(window, "_start") as start:
                    window._load_receipts(announce=True)
                self.assertTrue(start.call_args.kwargs["announce"])
                self.assertEqual(window.netconf_read_example.currentData(), "custom")
                self.assertIn("ietf-netconf-monitoring", window.filter_xml.toPlainText())
                window.netconf_read_example.setCurrentIndex(
                    window.netconf_read_example.findData("nokia-version")
                )
                self.assertEqual(window.read_operation.currentText(), "get")
                self.assertIn("urn:nokia.com:sros:ns:yang:sr:state", window.filter_xml.toPlainText())
                self.assertIn("<version/>", window.filter_xml.toPlainText())
                window.filter_xml.setPlainText("<custom/>")
                self.assertEqual(window.netconf_read_example.currentData(), "custom")
                window.netconf_read_example.setCurrentIndex(
                    window.netconf_read_example.findData("nokia-full-config")
                )
                self.assertEqual(window.read_operation.currentText(), "get-config")
                self.assertEqual(window.read_datastore.currentText(), "running")
                self.assertEqual(window.filter_xml.toPlainText(), "")
                window.netconf_read_example.setCurrentIndex(0)
                window.read_operation.setCurrentText("get")
                self.assertFalse(window.read_datastore.isEnabled())
                window.read_operation.setCurrentText("get-config")
                self.assertTrue(window.read_datastore.isEnabled())
                self.assertEqual(window.read_datastore.currentText(), "running")
                self.assertEqual(window.filter_xml.toPlainText(), "")
                window.read_operation.setCurrentText("get")
                self.assertIn("ietf-netconf-monitoring", window.filter_xml.toPlainText())
                window._begin_netconf_read()
                self.assertIn("실행 중", window.netconf_response_state_label.text())
                self.assertIn("장비 응답을 기다리고 있습니다", window.response_text.toPlainText())

                receipt = {
                    "status": "PASSED",
                    "ended_at_ns": time.time_ns(),
                    "duration_ms": 12.5,
                    "response_xml": (
                        '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                        "<data><system><name>SR12e</name></system></data></rpc-reply>"
                    ),
                    "server_capability_count": 103,
                }
                with patch.object(window, "_load_receipts"):
                    window._show_receipt(receipt)
                self.assertEqual(window.netconf_result_tabs.currentIndex(), 0)
                self.assertEqual(
                    window.netconf_result_tree.topLevelItem(0).text(0), "rpc-reply"
                )
                self.assertIn("SR12e", window.netconf_xml_text.toPlainText())
                self.assertNotIn("response_xml", window.response_text.toPlainText())
                window.netconf_tree_search.setText("SR12e")
                self.assertFalse(window.netconf_result_tree.topLevelItem(0).isHidden())
                window.netconf_tree_search.setText("missing-value")
                self.assertTrue(window.netconf_result_tree.topLevelItem(0).isHidden())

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
    def test_cli_device_is_reused_when_adding_snmp_endpoint(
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
                device_id = window.cli_targets[0]["device_id"]
                self.assertIsNone(window.snmp_target_combo.currentData())
                self.assertEqual(
                    window._selected_combo_device_id(window.snmp_target_combo),
                    device_id,
                )
                self.assertIn("SNMP 연결 설정 필요", window.snmp_target_combo.currentText())

                window._open_quick_target("snmp-v2c")
                self.assertEqual(window.quick_target_device.currentData(), device_id)
                self.assertEqual(window.quick_target_host.text(), "192.0.2.20")
                self.assertTrue(window.quick_target_host.isReadOnly())
                window.quick_target_community.setText("local-community")
                window._save_quick_target()
                self._wait_for_tasks(window)

                self.assertEqual(len(window.projects), 1)
                self.assertEqual(len(window.snmp_targets), 1)
                self.assertEqual(window.snmp_targets[0]["host"], "192.0.2.20")
                self.assertEqual(window.snmp_targets[0]["device_id"], device_id)
                self.assertEqual(
                    window.snmp_target_combo.currentData(),
                    window.snmp_targets[0]["endpoint_id"],
                )
                snmp_endpoint_id = window.snmp_targets[0]["endpoint_id"]
                self.assertEqual(
                    runtime._snmp._target(snmp_endpoint_id).endpoint.host,
                    "192.0.2.20",
                )
                set_preflight = runtime._snmp.preflight_set(
                    endpoint_id=snmp_endpoint_id,
                    oid="1.3.6.1.2.1.1.5.0",
                    value_type="OCTET_STRING",
                    value="approved-remote-lab-write",
                )
                self.assertEqual(set_preflight["endpoint_id"], snmp_endpoint_id)
                self.assertIn("Lab device OID", set_preflight["impact_plan"])
                inventory = window.client.request(
                    "GET", f"/v1/projects/{window.projects[0]['id']}/devices?limit=200"
                )
                self.assertEqual(len(inventory.body.get("items", [])), 1)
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
