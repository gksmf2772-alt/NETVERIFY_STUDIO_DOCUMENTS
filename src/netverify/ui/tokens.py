"""Load the Qt theme from the repository DESIGN.md token contract."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

_BEGIN = "<!-- NETVERIFY_TOKENS_BEGIN -->"
_END = "<!-- NETVERIFY_TOKENS_END -->"
_TOP_LEVEL = {"breakpoint", "color", "radius", "size", "space", "stroke", "type"}


class DesignTokenError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class DesignTokens:
    values: dict[str, Any]
    source_path: Path

    def number(self, group: str, name: str) -> int:
        value = self._value(group, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise DesignTokenError(f"design token {group}.{name} is not a number")
        return value

    def color(self, name: str, *, dark: bool) -> QColor:
        value = self._value("color", name)
        if not isinstance(value, dict):
            raise DesignTokenError(f"design token color.{name} is invalid")
        raw = value.get("dark" if dark else "light")
        result = QColor(raw) if isinstance(raw, str) else QColor()
        if not result.isValid():
            raise DesignTokenError(f"design token color.{name} is invalid")
        return result

    def type_value(self, name: str, field: str) -> int:
        value = self._value("type", name)
        if not isinstance(value, dict):
            raise DesignTokenError(f"design token type.{name} is invalid")
        result = value.get(field)
        if isinstance(result, bool) or not isinstance(result, int) or result < 1:
            raise DesignTokenError(f"design token type.{name}.{field} is invalid")
        return result

    def _value(self, group: str, name: str) -> Any:
        section = self.values.get(group)
        if not isinstance(section, dict) or name not in section:
            raise DesignTokenError(f"design token {group}.{name} is missing")
        return section[name]


def load_design_tokens(path: Path | None = None) -> DesignTokens:
    source = _design_path() if path is None else path.resolve()
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as cause:
        raise DesignTokenError("DESIGN.md cannot be read") from cause
    begin = text.find(_BEGIN)
    end = text.find(_END)
    if begin < 0 or end <= begin:
        raise DesignTokenError("DESIGN.md machine token block is missing")
    block = text[begin + len(_BEGIN) : end].strip()
    if not block.startswith("```json\n") or not block.endswith("\n```"):
        raise DesignTokenError("DESIGN.md machine token block is malformed")
    try:
        values = json.loads(block[len("```json\n") : -len("\n```")])
    except json.JSONDecodeError as cause:
        raise DesignTokenError("DESIGN.md machine token JSON is invalid") from cause
    if not isinstance(values, dict) or set(values) != _TOP_LEVEL:
        raise DesignTokenError("DESIGN.md machine token groups are incomplete or unknown")
    return DesignTokens(values, source)


def apply_theme(
    application: QApplication,
    tokens: DesignTokens,
    *,
    dark: bool,
    high_contrast: bool | None = None,
) -> None:
    if high_contrast is None:
        high_contrast = system_high_contrast_enabled()
    font = QFont("Malgun Gothic")
    font.setFamilies(["Malgun Gothic", "Noto Sans KR", "Segoe UI Variable", "Segoe UI"])
    font.setPixelSize(tokens.type_value("body", "size"))
    font.setWeight(QFont.Weight(tokens.type_value("body", "weight")))
    application.setFont(font)
    if high_contrast:
        application.setPalette(QPalette(application.style().standardPalette()))
        application.setStyleSheet(_high_contrast_style_sheet(application.palette(), tokens))
        application.setProperty("netverifyTheme", "high-contrast")
        return
    palette = QPalette()

    def color(name: str) -> QColor:
        return tokens.color(name, dark=dark)

    for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
        palette.setColor(group, QPalette.ColorRole.Window, color("canvas"))
        palette.setColor(group, QPalette.ColorRole.WindowText, color("text_primary"))
        palette.setColor(group, QPalette.ColorRole.Base, color("surface"))
        palette.setColor(group, QPalette.ColorRole.AlternateBase, color("surface_subtle"))
        palette.setColor(group, QPalette.ColorRole.Text, color("text_primary"))
        palette.setColor(group, QPalette.ColorRole.Button, color("surface_subtle"))
        palette.setColor(group, QPalette.ColorRole.ButtonText, color("text_primary"))
        palette.setColor(group, QPalette.ColorRole.Highlight, color("selection_bg"))
        palette.setColor(group, QPalette.ColorRole.HighlightedText, color("text_primary"))
        palette.setColor(group, QPalette.ColorRole.PlaceholderText, color("text_secondary"))
        palette.setColor(group, QPalette.ColorRole.Link, color("accent"))
    disabled = QPalette.ColorGroup.Disabled
    palette.setColor(disabled, QPalette.ColorRole.Window, color("canvas"))
    palette.setColor(disabled, QPalette.ColorRole.Base, color("surface_subtle"))
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
        QPalette.ColorRole.PlaceholderText,
    ):
        palette.setColor(disabled, role, color("text_secondary"))
    application.setPalette(palette)
    application.setStyleSheet(_style_sheet(tokens, dark=dark))
    application.setProperty("netverifyTheme", "dark" if dark else "light")


def system_high_contrast_enabled() -> bool:
    """Read the Windows high-contrast flag without changing system state."""

    if sys.platform != "win32":
        return False

    class HighContrast(ctypes.Structure):
        _fields_ = (
            ("cbSize", ctypes.c_uint),
            ("dwFlags", ctypes.c_uint),
            ("lpszDefaultScheme", ctypes.c_wchar_p),
        )

    high_contrast = HighContrast()
    high_contrast.cbSize = ctypes.sizeof(HighContrast)
    spi_get_high_contrast = 0x0042
    high_contrast_on = 0x00000001
    call = ctypes.windll.user32.SystemParametersInfoW
    call.argtypes = (
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.POINTER(HighContrast),
        ctypes.c_uint,
    )
    call.restype = ctypes.c_uint
    if not call(
        spi_get_high_contrast,
        high_contrast.cbSize,
        ctypes.byref(high_contrast),
        0,
    ):
        return False
    return bool(high_contrast.dwFlags & high_contrast_on)


def _style_sheet(tokens: DesignTokens, *, dark: bool) -> str:
    def color(name: str) -> str:
        return tokens.color(name, dark=dark).name()

    control = tokens.number("size", "control")
    row = tokens.number("size", "row")
    radius = tokens.number("radius", "medium")
    pad_x = tokens.number("space", "3")
    micro = tokens.number("space", "1")
    border = tokens.number("stroke", "control")
    focus = tokens.number("stroke", "focus")
    return f"""
QWidget#CommandBar, QWidget#ActivityBar {{
    background: {color("surface_subtle")};
}}
QWidget#CommandBar {{ border-bottom: {border}px solid {color("border_subtle")}; }}
QWidget#ActivityBar {{ border-top: {border}px solid {color("border_subtle")}; }}
QListWidget#Navigation {{
    background: {color("surface_subtle")};
    border: none;
    border-right: {border}px solid {color("border_subtle")};
    outline: none;
}}
QListWidget#Navigation::item {{ height: {row}px; padding-left: {pad_x}px; }}
QListWidget#Navigation::item:selected {{
    background: {color("selection_bg")};
    border-left: {focus}px solid {color("accent")};
}}
QPushButton, QComboBox, QLineEdit, QSpinBox, QDoubleSpinBox {{
    min-height: {control}px;
    border: {border}px solid {color("border_strong")};
    border-radius: {radius}px;
    padding-left: {pad_x}px;
    padding-right: {pad_x}px;
    background: {color("surface")};
}}
QPushButton:hover, QComboBox:hover, QLineEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover {{
    border-color: {color("accent_hover")};
}}
QPushButton:focus, QComboBox:focus, QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus,
QPlainTextEdit:focus, QTableView:focus, QListWidget:focus, QTextBrowser:focus {{
    border: {focus}px solid {color("focus")};
}}
QPushButton:disabled {{ color: {color("text_secondary")}; background: {color("surface_subtle")}; }}
QPlainTextEdit {{
    border: {border}px solid {color("border_strong")};
    background: {color("surface")};
    padding: {pad_x}px;
}}
QGroupBox {{
    border: {border}px solid {color("border_subtle")};
    margin-top: {pad_x}px;
    padding: {pad_x}px;
    font-weight: 600;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: {pad_x}px; padding: 0 {micro}px; }}
QTabWidget::pane {{ border: {border}px solid {color("border_subtle")}; }}
QTabBar::tab {{ min-height: {control}px; padding: 0 {pad_x}px; }}
QTabBar::tab:selected {{ border-bottom: {focus}px solid {color("accent")}; }}
QLabel#PageTitle {{ font-size: {tokens.type_value("page", "size")}px; font-weight: 600; }}
QTableView {{
    border: none;
    gridline-color: {color("border_subtle")};
    selection-background-color: {color("selection_bg")};
    selection-color: {color("text_primary")};
}}
QHeaderView::section {{
    min-height: {row}px;
    background: {color("surface_subtle")};
    border: none;
    border-bottom: {border}px solid {color("border_subtle")};
    padding-left: {pad_x}px;
    padding-right: {pad_x}px;
}}
QTextBrowser#Inspector {{
    border: none;
    border-left: {border}px solid {color("border_subtle")};
    padding: {pad_x}px;
    background: {color("surface")};
}}
QLabel#StateMessage {{ color: {color("text_secondary")}; padding: {pad_x}px; }}
QLabel#StateMessage[errorSummary="true"] {{ color: {color("error")}; }}
QLabel#StateMessage[errorSummary="true"]:focus {{
    border: {focus}px solid {color("focus")};
}}
QSplitter::handle {{ background: {color("border_subtle")}; margin: {micro}px; }}
"""


def _high_contrast_style_sheet(palette: QPalette, tokens: DesignTokens) -> str:
    focus = tokens.number("stroke", "focus")
    focus_color = palette.color(QPalette.ColorRole.Highlight).name()
    return f"""
QPushButton:focus, QComboBox:focus, QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus,
QPlainTextEdit:focus, QTableView:focus, QListWidget:focus, QTextBrowser:focus,
QLabel#StateMessage[errorSummary="true"]:focus {{
    border: {focus}px solid {focus_color};
}}
"""


def _design_path() -> Path:
    override = os.environ.get("NETVERIFY_DESIGN_TOKENS_PATH")
    if override:
        return Path(override).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "DESIGN.md"
    return Path(__file__).resolve().parents[3] / "DESIGN.md"
