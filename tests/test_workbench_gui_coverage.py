from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QScrollArea

from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


_PAGE_CONTRACT = (
    ("개요", ()),
    ("장비", ("create_project_button", "inventory_import_preview_button", "create_target_button")),
    ("CLI", ("cli_execute_button",)),
    ("SNMP", ("snmp_read_button", "snmp_set_button", "snmp_agent_start_button")),
    ("Syslog", ("syslog_start_button", "syslog_generate_button")),
    ("파일 전송", ("file_execute_button", "file_server_start_button")),
    ("Flow/IPFIX", ("flow_start_button", "flow_generate_button", "flow_pcap_analyze_button")),
    ("NTP", ("ntp_start_button", "ntp_query_button")),
    ("RADIUS", ("radius_server_start_button", "radius_nas_run_button", "radius_coa_run_button")),
    ("TACACS+", ("tacacs_server_start_button", "tacacs_generator_run_button")),
    ("NMS", ("nms_status_refresh_button",)),
    ("NETCONF", ("read_button", "preflight_button", "netconf_subscribe_button")),
    ("시나리오", ("scenario_validate_button", "scenario_preflight_button", "scenario_run_button")),
    ("실행 모니터", ("run_refresh_button", "run_cancel_button", "run_export_button")),
    ("결과", ("results_evidence_button",)),
    ("저장 분석", ("analytics_query_button", "analytics_retention_button", "analytics_backup_button", "portability_button")),
    ("환경 점검", ("windows_preflight_run_button",)),
    ("성능 판정", ("performance_evaluate_button",)),
    ("자격 증명", ("vault_save_button", "vault_delete_button")),
)


@unittest.skipUnless(os.name == "nt", "Workbench desktop coverage requires Windows")
class WorkbenchGuiCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def test_all_local_user_workflows_have_real_workbench_pages_and_actions(self) -> None:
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
                labels = tuple(
                    window.navigation.item(index).text()
                    for index in range(window.navigation.count())
                )
                compact_labels = tuple(
                    window.compact_navigation.itemText(index)
                    for index in range(window.compact_navigation.count())
                )
                expected_labels = tuple(label for label, _ in _PAGE_CONTRACT)
                self.assertEqual(labels, expected_labels)
                self.assertEqual(compact_labels, expected_labels)
                self.assertEqual(window.pages.count(), len(_PAGE_CONTRACT))

                for index, (label, controls) in enumerate(_PAGE_CONTRACT):
                    self.assertIsNotNone(window.pages.widget(index), label)
                    for control_name in controls:
                        control = getattr(window, control_name, None)
                        self.assertIsInstance(control, QPushButton, f"{label}: {control_name}")
                        self.assertTrue(control.text().strip(), f"{label}: {control_name}")

                hidden_navigation = {
                    "Topology",
                    "Worker",
                    "Service Vault",
                    "Candidate regular commit",
                    "Writable running",
                    "SBOM",
                    "Windows MSI",
                }
                self.assertTrue(hidden_navigation.isdisjoint(labels))
            finally:
                for timer_name in (
                    "run_refresh_timer",
                    "netconf_notification_timer",
                    "syslog_live_timer",
                    "analytics_backup_timer",
                    "portability_timer",
                ):
                    getattr(window, timer_name).stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def test_all_pages_are_operable_from_desktop_and_compact_navigation(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                window.resize(1280, 820)
                window.show()
                self._wait_for_tasks(window)
                self.assertTrue(window.navigation.isVisible())
                self.assertFalse(window.compact_navigation.isVisible())

                for index, (label, _) in enumerate(_PAGE_CONTRACT):
                    item = window.navigation.item(index)
                    item_rect = window.navigation.visualItemRect(item)
                    QTest.mouseClick(
                        window.navigation.viewport(),
                        Qt.MouseButton.LeftButton,
                        pos=item_rect.center(),
                    )
                    self._wait_for_tasks(window)
                    self.assertEqual(window.pages.currentIndex(), index, label)
                    self.assertEqual(window.context_title.text(), label)
                    self.assertEqual(window.compact_navigation.currentIndex(), index)
                    self._assert_no_visible_horizontal_scroll(window, label)

                window.resize(390, 820)
                self.application.processEvents()
                self.assertFalse(window.navigation.isVisible())
                self.assertTrue(window.compact_navigation.isVisible())

                for index, (label, _) in enumerate(_PAGE_CONTRACT):
                    window.compact_navigation.setCurrentIndex(index)
                    self._wait_for_tasks(window)
                    self.assertEqual(window.pages.currentIndex(), index, label)
                    self.assertEqual(window.context_title.text(), label)
                    self.assertEqual(window.navigation.currentRow(), index)
                    self._assert_no_visible_horizontal_scroll(window, label)

                window.resize(768, 820)
                self.application.processEvents()
                self.assertTrue(window.navigation.isVisible())
                self.assertFalse(window.compact_navigation.isVisible())
            finally:
                for timer_name in (
                    "run_refresh_timer",
                    "netconf_notification_timer",
                    "syslog_live_timer",
                    "analytics_backup_timer",
                    "portability_timer",
                ):
                    getattr(window, timer_name).stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def _wait_for_tasks(self, window: object, *, timeout: float = 20) -> None:
        deadline = time.monotonic() + timeout
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")

    def _assert_no_visible_horizontal_scroll(self, window: object, label: str) -> None:
        page = window.pages.currentWidget()  # type: ignore[attr-defined]
        for scroll in page.findChildren(QScrollArea):
            self.assertFalse(
                scroll.horizontalScrollBar().isVisible(),
                f"{label}: visible horizontal scroll in {scroll.objectName() or 'page'}",
            )


if __name__ == "__main__":
    unittest.main()
