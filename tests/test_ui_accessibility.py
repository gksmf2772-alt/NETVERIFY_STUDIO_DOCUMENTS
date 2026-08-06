from __future__ import annotations

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from netverify.ui import (
    BoundedDataTableWidget,
    CapabilityRow,
    CapabilitySnapshot,
    LiveViewerWidget,
    MainWindow,
    TableColumn,
    apply_theme,
    audit_accessibility,
    audit_theme_contrast,
    load_design_tokens,
)
from netverify.ui.capabilities import CapabilityUiError

_COLUMNS = (
    TableColumn("sequence", "순서"),
    TableColumn("time", "수신 시각 (UTC)", compact_visible=False),
    TableColumn("message", "Message"),
)


def _snapshot() -> CapabilitySnapshot:
    return CapabilitySnapshot(
        "accessibility-fixture",
        (
            CapabilityRow(
                capability_id="CAP.UI.ACCESSIBILITY.GATE",
                role="accessible_ui_gate",
                target_release="V1.0",
                support_verdict="implemented",
                action_profile_id="default",
                group="결과",
            ),
        ),
    )


class UiAccessibilityGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def tearDown(self) -> None:
        apply_theme(self.application, self.tokens, dark=False, high_contrast=False)

    def test_shell_has_stable_unique_semantics_and_focus_return(self) -> None:
        window = MainWindow(_snapshot, self.tokens)
        window.resize(1_280, 720)
        window.show()
        self.application.processEvents()
        required = (
            "netverify.window.main",
            "netverify.shell.refresh",
            "netverify.shell.navigation",
            "netverify.shell.capability-table",
            "netverify.shell.capability-header",
            "netverify.shell.state-message",
            "netverify.shell.inspector",
        )
        audit = audit_accessibility(window, required_identifiers=required)
        self.assertTrue(audit.passed, audit.issues)

        window._refresh.setFocus()
        window.reload()
        self.application.processEvents()
        self.assertTrue(window._refresh.hasFocus())
        QTest.keyClick(window._refresh, Qt.Key.Key_Tab)
        self.application.processEvents()
        self.assertTrue(window._navigation.hasFocus())
        QTest.keyClick(window._navigation, Qt.Key.Key_Tab)
        self.application.processEvents()
        self.assertTrue(window._table.hasFocus())
        window.close()

    def test_error_summary_is_named_focusable_and_assertive_boundary(self) -> None:
        failed = False

        def provider() -> CapabilitySnapshot:
            if failed:
                raise CapabilityUiError("접근성 오류 fixture")
            return _snapshot()

        window = MainWindow(provider, self.tokens)
        window.show()
        self.application.processEvents()
        failed = True
        window.reload()
        self.application.processEvents()

        self.assertIs(window._content.currentWidget(), window._state)
        self.assertTrue(window._state.property("errorSummary"))
        self.assertEqual(window._state.focusPolicy(), Qt.FocusPolicy.StrongFocus)
        self.assertTrue(window._state.hasFocus())
        self.assertIn("오류 요약", window._state.accessibleDescription())
        window.close()

    def test_data_table_exposes_sort_state_and_keyboard_order(self) -> None:
        widget = BoundedDataTableWidget(self.tokens, _COLUMNS)
        widget.resize(1_280, 720)
        widget.show()
        self.application.processEvents()
        audit = audit_accessibility(
            widget,
            required_identifiers=(
                "netverify.table.search",
                "netverify.table.sort-column",
                "netverify.table.sort-direction",
                "netverify.table.apply-query",
                "netverify.table.next-page",
                "netverify.table.columns",
                "netverify.table.data",
                "netverify.table.header",
                "netverify.table.state-message",
            ),
        )
        self.assertTrue(audit.passed, audit.issues)
        widget._search.setFocus()
        QTest.keyClick(widget._search, Qt.Key.Key_Tab)
        self.application.processEvents()
        self.assertTrue(widget._sort.hasFocus())
        QTest.keyClick(widget._sort, Qt.Key.Key_Tab)
        self.application.processEvents()
        self.assertTrue(widget._direction.hasFocus())

        widget._sort.setCurrentIndex(1)
        widget._direction.setCurrentIndex(1)
        widget.load()
        accessible_header = widget.model.headerData(
            1,
            Qt.Orientation.Horizontal,
            Qt.ItemDataRole.AccessibleTextRole,
        )
        self.assertEqual(accessible_header, "수신 시각 (UTC), 내림차순 정렬됨")
        self.assertIn("내림차순", widget._table.accessibleDescription())

        widget.show_error("서버 응답을 검증하지 못했습니다")
        self.application.processEvents()
        self.assertTrue(widget._state.hasFocus())
        widget.close()

    def test_viewer_semantics_contrast_and_high_contrast_boundary(self) -> None:
        viewer = LiveViewerWidget(self.tokens)
        viewer.show()
        self.application.processEvents()
        audit = audit_accessibility(
            viewer,
            required_identifiers=(
                "netverify.viewer.source-state",
                "netverify.viewer.follow",
                "netverify.viewer.pause-display",
                "netverify.viewer.table",
                "netverify.viewer.header",
                "netverify.viewer.state-message",
                "netverify.viewer.status",
            ),
        )
        self.assertTrue(audit.passed, audit.issues)
        viewer._content.setCurrentWidget(viewer._table)
        viewer._pause_button.setFocus()
        QTest.keyClick(viewer._pause_button, Qt.Key.Key_Tab)
        self.application.processEvents()
        self.assertTrue(viewer._table.hasFocus())
        viewer.close()

        for dark in (False, True):
            checks = audit_theme_contrast(self.tokens, dark=dark)
            self.assertTrue(all(check.passed for check in checks), checks)

        apply_theme(self.application, self.tokens, dark=False, high_contrast=True)
        self.assertEqual(self.application.property("netverifyTheme"), "high-contrast")
        self.assertIn("QLabel#StateMessage", self.application.styleSheet())


if __name__ == "__main__":
    unittest.main()
