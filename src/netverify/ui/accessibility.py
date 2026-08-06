"""Stable Qt accessibility semantics and local audit helpers."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QAccessible, QAccessibleAnnouncementEvent, QAccessibleEvent, QColor
from PySide6.QtWidgets import QLabel, QWidget

from .tokens import DesignTokens

_IDENTIFIER = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")


@dataclass(frozen=True, slots=True)
class AccessibilityIssue:
    identifier: str
    message: str


@dataclass(frozen=True, slots=True)
class AccessibilityAudit:
    identifiers: tuple[str, ...]
    issues: tuple[AccessibilityIssue, ...]

    @property
    def passed(self) -> bool:
        return not self.issues


@dataclass(frozen=True, slots=True)
class ContrastCheck:
    name: str
    ratio: float
    minimum: float

    @property
    def passed(self) -> bool:
        return self.ratio >= self.minimum


def set_accessible(
    widget: QWidget,
    identifier: str,
    name: str,
    description: str = "",
) -> None:
    """Apply a stable automation identifier and screen-reader text."""

    if not _IDENTIFIER.fullmatch(identifier):
        raise ValueError("accessible identifier must be a stable lowercase token")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("accessible name must be non-empty")
    widget.setAccessibleIdentifier(identifier)
    widget.setAccessibleName(name.strip())
    widget.setAccessibleDescription(description.strip())


def audit_accessibility(
    root: QWidget,
    *,
    required_identifiers: tuple[str, ...] = (),
) -> AccessibilityAudit:
    """Check stable identifiers for uniqueness, names, and required coverage."""

    widgets = (root, *root.findChildren(QWidget))
    seen: dict[str, QWidget] = {}
    issues: list[AccessibilityIssue] = []
    for widget in widgets:
        identifier = widget.accessibleIdentifier().strip()
        if not identifier:
            continue
        if not _IDENTIFIER.fullmatch(identifier):
            issues.append(AccessibilityIssue(identifier, "identifier format is invalid"))
        if not widget.accessibleName().strip():
            issues.append(AccessibilityIssue(identifier, "accessible name is empty"))
        if identifier in seen:
            issues.append(AccessibilityIssue(identifier, "identifier is duplicated"))
        else:
            seen[identifier] = widget
    for identifier in required_identifiers:
        if identifier not in seen:
            issues.append(AccessibilityIssue(identifier, "required identifier is missing"))
    return AccessibilityAudit(tuple(sorted(seen)), tuple(issues))


def show_state_message(label: QLabel, message: str, *, error: bool) -> None:
    """Expose a state message, focusing and announcing errors only."""

    text = message.strip()
    if not text:
        raise ValueError("state message must be non-empty")
    label.setText(text)
    label.setProperty("errorSummary", error)
    label.style().unpolish(label)
    label.style().polish(label)
    if not error:
        label.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        label.setAccessibleDescription(text.replace("\n", ". "))
        return
    label.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    label.setAccessibleDescription(f"오류 요약. {text.replace(chr(10), '. ')}")
    label.setFocus(Qt.FocusReason.OtherFocusReason)
    announcement = QAccessibleAnnouncementEvent(label, label.accessibleDescription())
    announcement.setPoliteness(QAccessible.AnnouncementPoliteness.Assertive)
    QAccessible.updateAccessibility(announcement)
    QAccessible.updateAccessibility(QAccessibleEvent(label, QAccessible.Event.Focus))


def contrast_ratio(foreground: QColor, background: QColor) -> float:
    """Return the WCAG relative-luminance contrast ratio."""

    lighter, darker = sorted(
        (_relative_luminance(foreground), _relative_luminance(background)),
        reverse=True,
    )
    return (lighter + 0.05) / (darker + 0.05)


def audit_theme_contrast(tokens: DesignTokens, *, dark: bool) -> tuple[ContrastCheck, ...]:
    """Measure the token pairs required by the local accessibility gate."""

    surface = tokens.color("surface", dark=dark)
    pairs = (
        ("primary text", "text_primary", 4.5),
        ("secondary text", "text_secondary", 4.5),
        ("error text", "error", 4.5),
        ("focus indicator", "focus", 3.0),
        ("control boundary", "border_strong", 3.0),
        ("accent indicator", "accent", 3.0),
    )
    return tuple(
        ContrastCheck(name, contrast_ratio(tokens.color(token, dark=dark), surface), minimum)
        for name, token, minimum in pairs
    )


def _relative_luminance(color: QColor) -> float:
    if not color.isValid():
        raise ValueError("contrast color must be valid")
    channels = []
    for value in color.getRgbF()[:3]:
        channels.append(
            value / 12.92 if value <= 0.04045 else math.pow((value + 0.055) / 1.055, 2.4)
        )
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]
