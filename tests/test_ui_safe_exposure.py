from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QPushButton

from netverify.ui import (
    ExposureReason,
    MainWindow,
    UiCommandBinding,
    apply_theme,
    load_capability_snapshot,
    load_design_tokens,
)


def _profile(
    capability_id: str,
    role: str,
    *,
    target: str = "V1.0",
    verdict: str = "implemented",
    action_profile: str = "default",
    commands: tuple[str, ...] = (),
) -> dict[str, object]:
    return {
        "action_profile_id": action_profile,
        "capability_id": capability_id,
        "role": role,
        "support_verdict": verdict,
        "target_release": target,
        "ui_commands": list(commands),
    }


def _write_fixture(path: Path) -> None:
    profiles = [
        _profile("CAP.NMS.INVENTORY", "inventory", commands=("nms.inventory.open",)),
        _profile("CAP.NMS.STATUS", "status", commands=("nms.status.open",)),
        _profile("CAP.NMS.ALARM", "alarm", commands=("nms.alarm.open",)),
        _profile("CAP.NMS.TIMELINE", "timeline", commands=("nms.timeline.open",)),
        _profile(
            "CAP.NMS.TOPOLOGY",
            "topology",
            target="POST-V1",
            commands=("nms.topology.open",),
        ),
        _profile(
            "CAP.NMS.ASSIGNMENT",
            "assignment",
            commands=("nms.alarm.assign",),
        ),
        _profile(
            "CAP.NETCONF.WRITE.CANDIDATE",
            "confirmed",
            action_profile="candidate.confirmed",
            commands=(
                "netconf.candidate.confirmed",
                "netconf.candidate.regular",
                "netconf.watchdog.open",
            ),
        ),
        _profile(
            "CAP.NETCONF.WRITE.CANDIDATE.REGULAR",
            "regular",
            target="POST-V1",
            action_profile="candidate.regular",
            commands=("netconf.regular.commit",),
        ),
        _profile(
            "CAP.NETCONF.WRITE.RUNNING",
            "writable-running",
            target="POST-V1",
            action_profile="running.watchdog",
            commands=("netconf.write.running",),
        ),
        _profile(
            "CAP.SCENARIO.RUNNER.CORE",
            "runner",
            commands=(
                "run.start",
                "run.cancel",
                "run.pause",
                "run.resume",
                "results.compare",
            ),
        ),
        _profile(
            "CAP.EVIDENCE.EXPORT.BUNDLE",
            "bundle",
            commands=(
                "evidence.bundle.export",
                "results.export.junit",
                "results.export.csv",
                "results.export.pdf",
                "results.export.html",
            ),
        ),
        _profile(
            "CAP.CORE.LOCAL.API",
            "planned",
            verdict="planned",
            commands=("core.api.open",),
        ),
    ]
    path.write_text(
        json.dumps({"build_id": "safe-exposure-fixture", "capability_profiles": profiles}),
        encoding="utf-8",
    )


class SafeExposurePolicyTest(unittest.TestCase):
    def test_v1_fixture_hides_post_v1_nms_and_forbidden_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            _write_fixture(path)
            snapshot = load_capability_snapshot(path)

        nms_rows = snapshot.rows_for_group("NMS")
        self.assertEqual(
            {row.capability_id for row in nms_rows},
            {
                "CAP.NMS.INVENTORY",
                "CAP.NMS.STATUS",
                "CAP.NMS.ALARM",
                "CAP.NMS.TIMELINE",
            },
        )
        self.assertFalse(any(row.target_release == "POST-V1" for row in snapshot.rows))
        visible_commands = {command for row in snapshot.rows for command in row.ui_commands}
        self.assertEqual(
            visible_commands,
            {
                "nms.inventory.open",
                "nms.status.open",
                "nms.alarm.open",
                "nms.timeline.open",
                "netconf.candidate.confirmed",
                "run.start",
                "run.cancel",
                "evidence.bundle.export",
            },
        )
        hidden_profile_reasons = {item.reason for item in snapshot.hidden_profiles}
        self.assertIn(ExposureReason.POST_V1, hidden_profile_reasons)
        self.assertIn(ExposureReason.OUTSIDE_NMS_V1, hidden_profile_reasons)
        self.assertIn(ExposureReason.NOT_IMPLEMENTED, hidden_profile_reasons)
        self.assertEqual(len(snapshot.hidden_commands), 9)


class SafeExposureShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False)

    def test_only_allowed_manifest_commands_with_real_handlers_become_actions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            _write_fixture(path)
            snapshot = load_capability_snapshot(path)

        calls: list[str] = []
        all_candidate_ids = {
            "nms.inventory.open",
            "nms.status.open",
            "nms.alarm.open",
            "nms.timeline.open",
            "nms.topology.open",
            "nms.alarm.assign",
            "netconf.candidate.confirmed",
            "netconf.candidate.regular",
            "netconf.watchdog.open",
            "netconf.regular.commit",
            "netconf.write.running",
            "run.start",
            "run.cancel",
            "run.pause",
            "run.resume",
            "results.compare",
            "evidence.bundle.export",
            "results.export.junit",
            "results.export.csv",
            "results.export.pdf",
            "results.export.html",
        }
        bindings = {
            command_id: UiCommandBinding(
                command_id.removeprefix("nms.").replace(".", " "),
                lambda value=command_id: calls.append(value),
            )
            for command_id in all_candidate_ids
        }
        window = MainWindow(lambda: snapshot, self.tokens, bindings)
        window.resize(1_280, 768)
        window.show()
        window._select_group("NMS")
        self.application.processEvents()

        exposed_ids = {
            item.objectName().removeprefix("UiCommand:")
            for item in window.findChildren(object)
            if hasattr(item, "objectName") and item.objectName().startswith("UiCommand:")
        }
        self.assertEqual(
            exposed_ids,
            {
                "nms.inventory.open",
                "nms.status.open",
                "nms.alarm.open",
                "nms.timeline.open",
            },
        )
        button = next(
            item
            for item in window.findChildren(QPushButton)
            if item.objectName() == "UiCommand:nms.inventory.open"
        )
        button.click()
        self.assertEqual(calls, ["nms.inventory.open"])

        visible_text = " ".join(
            item.text().lower() for item in window.findChildren(QPushButton) if item.isVisible()
        )
        self.assertNotIn("topology", visible_text)
        self.assertNotIn("assign", visible_text)

        window.resize(390, 700)
        self.application.processEvents()
        self.assertTrue(window._command_host.isVisible())
        self.assertFalse(window._refresh.isVisible())
        overflow = next(item for item in window.findChildren(QPushButton) if item.text() == "명령")
        compact_action_ids = {
            action.objectName().removeprefix("UiCommand:")
            for action in overflow.menu().actions()
            if action.objectName().startswith("UiCommand:")
        }
        self.assertEqual(compact_action_ids, exposed_ids)
        window.close()

        expected_by_group = {
            "장비 검증": {"netconf.candidate.confirmed"},
            "자동화": {"run.start", "run.cancel"},
            "결과": {"evidence.bundle.export"},
        }
        window = MainWindow(lambda: snapshot, self.tokens, bindings)
        window.resize(1_280, 768)
        window.show()
        for group, expected in expected_by_group.items():
            with self.subTest(group=group):
                window._select_group(group)
                self.application.processEvents()
                action_ids = {
                    item.objectName().removeprefix("UiCommand:")
                    for item in window.findChildren(object)
                    if hasattr(item, "objectName") and item.objectName().startswith("UiCommand:")
                }
                self.assertEqual(action_ids, expected)
        window.close()

        window = MainWindow(lambda: snapshot, self.tokens)
        window.show()
        window._select_group("NMS")
        self.application.processEvents()
        self.assertFalse(window._command_host.isVisible())
        self.assertFalse(
            any(
                item.objectName().startswith("UiCommand:")
                for item in window.findChildren(object)
                if hasattr(item, "objectName")
            )
        )
        window.close()


if __name__ == "__main__":
    unittest.main()
