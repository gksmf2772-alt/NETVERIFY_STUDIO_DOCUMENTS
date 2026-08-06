from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from netverify.ui.capabilities import load_capability_snapshot
from netverify.ui.shell import MainWindow
from netverify.ui.tokens import apply_theme, load_design_tokens


def _manifest(path: Path) -> None:
    payload = {
        "build_id": "test-build",
        "capability_profiles": [
            {
                "action_profile_id": "default",
                "capability_id": "CAP.CORE.LOCAL.API",
                "role": "loopback_api",
                "support_verdict": "implemented",
                "target_release": "V1.0",
                "ui_commands": [],
            },
            {
                "action_profile_id": "default",
                "capability_id": "CAP.NMS.INVENTORY",
                "role": "inventory_view",
                "support_verdict": "interop-verified",
                "target_release": "V1.0",
                "ui_commands": [],
            },
            {
                "action_profile_id": "default",
                "capability_id": "CAP.NMS.TOPOLOGY",
                "role": "topology",
                "support_verdict": "unsupported",
                "target_release": "POST-V1",
                "ui_commands": [],
            },
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


class UiShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False)

    def test_capability_driven_shell_and_responsive_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            _manifest(path)
            snapshot = load_capability_snapshot(path)
            self.assertEqual(
                tuple(row.capability_id for row in snapshot.rows),
                ("CAP.NMS.INVENTORY", "CAP.CORE.LOCAL.API"),
            )
            window = MainWindow(lambda: snapshot, self.tokens)
            window.show()
            self.application.processEvents()
            self.assertEqual(window._model.rowCount(), 2)
            self.assertEqual(
                tuple(window._navigation.item(index).text() for index in range(3)),
                ("전체", "프로젝트", "NMS"),
            )
            window._table.selectRow(0)
            self.application.processEvents()
            self.assertIn("CAP.NMS.INVENTORY", window._inspector.toPlainText())
            self.assertNotIn("TOPOLOGY", window._inspector.toPlainText())

            window.resize(600, 700)
            self.application.processEvents()
            self.assertFalse(window._navigation.isVisible())
            self.assertTrue(window._compact_navigation.isVisible())
            self.assertFalse(window._inspector.isVisible())
            self.assertFalse(window._table.isColumnHidden(0))
            self.assertTrue(window._table.isColumnHidden(1))
            self.assertTrue(window._table.isColumnHidden(2))
            self.assertFalse(window._table.isColumnHidden(3))
            self.assertTrue(window._table.isColumnHidden(4))

            window.resize(1100, 700)
            self.application.processEvents()
            self.assertTrue(window._navigation.isVisible())
            self.assertFalse(window._compact_navigation.isVisible())
            self.assertTrue(window._inspector.isVisible())
            self.assertFalse(any(window._table.isColumnHidden(column) for column in range(5)))
            window.close()

    def test_empty_state_is_explicit(self) -> None:
        from netverify.ui.capabilities import CapabilitySnapshot

        window = MainWindow(lambda: CapabilitySnapshot("empty-build", ()), self.tokens)
        window.show()
        self.application.processEvents()
        self.assertEqual(
            window._state.text(),
            "현재 build에서 노출할 수 있는 구현 기능이 없습니다",
        )
        self.assertIs(window._content.currentWidget(), window._state)
        window.close()


if __name__ == "__main__":
    unittest.main()
