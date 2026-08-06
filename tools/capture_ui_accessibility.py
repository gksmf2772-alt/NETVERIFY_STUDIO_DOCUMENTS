from __future__ import annotations

import argparse
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.ui import MainWindow, apply_theme, load_design_tokens
from netverify.ui.capabilities import CapabilitySnapshot, CapabilityUiError


def main() -> int:
    parser = argparse.ArgumentParser(prog="capture-ui-accessibility")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    application = QApplication.instance() or QApplication([])
    tokens = load_design_tokens()

    for width, height, theme in (
        (390, 700, "light"),
        (768, 720, "dark"),
        (1_280, 768, "high-contrast"),
    ):
        apply_theme(
            application,
            tokens,
            dark=theme == "dark",
            high_contrast=theme == "high-contrast",
        )
        window = MainWindow(_failed_snapshot, tokens)
        window.resize(width, height)
        window.show()
        window._state.setFocus()
        application.processEvents()
        target = output / f"accessibility-{width}-{theme}.png"
        if not window.grab().save(str(target)):
            return 2
        window.close()
    return 0


def _failed_snapshot() -> CapabilitySnapshot:
    raise CapabilityUiError("검증 profile과 현재 build가 일치하지 않습니다")


if __name__ == "__main__":
    raise SystemExit(main())
