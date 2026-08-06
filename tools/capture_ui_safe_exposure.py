from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.ui import (
    MainWindow,
    UiCommandBinding,
    apply_theme,
    load_capability_snapshot,
    load_design_tokens,
)


def main() -> int:
    parser = argparse.ArgumentParser(prog="capture-ui-safe-exposure")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    application = QApplication.instance() or QApplication([])
    tokens = load_design_tokens()
    apply_theme(application, tokens, dark=False)

    with tempfile.TemporaryDirectory() as temporary:
        manifest_path = Path(temporary) / "safe-exposure.json"
        manifest_path.write_text(
            json.dumps(_fixture(), ensure_ascii=False),
            encoding="utf-8",
        )
        snapshot = load_capability_snapshot(manifest_path)
        for width, height in ((390, 700), (768, 720), (1280, 768)):
            holder: dict[str, MainWindow] = {}

            def activity(
                label: str,
                window_holder: dict[str, MainWindow] = holder,
            ) -> None:
                window_holder["window"]._activity.setText(f"{label} 명령 선택됨")

            bindings = {
                command_id: UiCommandBinding(
                    label,
                    lambda value=label: activity(value),
                )
                for command_id, label in (
                    ("nms.inventory.open", "인벤토리"),
                    ("nms.status.open", "상태"),
                    ("nms.alarm.open", "알람"),
                    ("nms.timeline.open", "타임라인"),
                )
            }
            window = MainWindow(lambda: snapshot, tokens, bindings)
            holder["window"] = window
            window.resize(width, height)
            window._select_group("NMS")
            window.show()
            application.processEvents()
            if not window.grab().save(str(output / f"safe-exposure-{width}.png")):
                return 2
            window.close()
    return 0


def _fixture() -> dict[str, object]:
    profiles = [
        _profile("CAP.NMS.INVENTORY", "inventory_view", ("nms.inventory.open",)),
        _profile("CAP.NMS.STATUS", "leased_kpi_status", ("nms.status.open",)),
        _profile("CAP.NMS.ALARM", "deduplicated_alarm", ("nms.alarm.open",)),
        _profile("CAP.NMS.TIMELINE", "run_event_timeline", ("nms.timeline.open",)),
        _profile(
            "CAP.NMS.TOPOLOGY",
            "discovery_topology",
            ("nms.topology.open",),
            target="POST-V1",
        ),
        _profile(
            "CAP.NMS.ASSIGNMENT",
            "alarm_assignment",
            ("nms.alarm.assign",),
        ),
    ]
    return {"build_id": "safe-exposure-fixture", "capability_profiles": profiles}


def _profile(
    capability_id: str,
    role: str,
    commands: tuple[str, ...],
    *,
    target: str = "V1.0",
) -> dict[str, object]:
    return {
        "action_profile_id": "default",
        "capability_id": capability_id,
        "role": role,
        "support_verdict": "implemented",
        "target_release": target,
        "ui_commands": list(commands),
    }


if __name__ == "__main__":
    raise SystemExit(main())
