"""PySide6 desktop application shell."""

from .accessibility import (
    AccessibilityAudit,
    AccessibilityIssue,
    ContrastCheck,
    audit_accessibility,
    audit_theme_contrast,
    contrast_ratio,
    set_accessible,
    show_state_message,
)
from .app import build_window, build_workbench_window, main
from .capabilities import (
    CapabilityRow,
    CapabilitySnapshot,
    CapabilityUiError,
    load_capability_snapshot,
)
from .data_table import BoundedDataTableWidget, BoundedTableModel, DenseTableDelegate
from .data_table_state import (
    BoundedDataTableController,
    CursorPage,
    DataTableSnapshot,
    DataTableStateError,
    PageRequest,
    TableColumn,
    TableQuery,
    TableRow,
)
from .exposure import (
    ExposureDecision,
    ExposureReason,
    HiddenCommand,
    HiddenProfile,
    V1ExposurePolicy,
)
from .shell import MainWindow, UiCommandBinding
from .tokens import (
    DesignTokenError,
    DesignTokens,
    apply_theme,
    load_design_tokens,
    system_high_contrast_enabled,
)
from .viewer import LiveViewerWidget, ViewerTableModel
from .viewer_state import (
    LiveViewerController,
    ViewerRow,
    ViewerSnapshot,
    ViewerSourceState,
    ViewerStateError,
)
from .workbench_window import WorkbenchWindow

__all__ = [
    "AccessibilityAudit",
    "AccessibilityIssue",
    "BoundedDataTableController",
    "BoundedDataTableWidget",
    "BoundedTableModel",
    "CapabilityRow",
    "CapabilitySnapshot",
    "CapabilityUiError",
    "ContrastCheck",
    "CursorPage",
    "DataTableSnapshot",
    "DataTableStateError",
    "DenseTableDelegate",
    "DesignTokenError",
    "DesignTokens",
    "ExposureDecision",
    "ExposureReason",
    "HiddenCommand",
    "HiddenProfile",
    "LiveViewerController",
    "LiveViewerWidget",
    "MainWindow",
    "PageRequest",
    "TableColumn",
    "TableQuery",
    "TableRow",
    "UiCommandBinding",
    "V1ExposurePolicy",
    "ViewerRow",
    "ViewerSnapshot",
    "ViewerSourceState",
    "ViewerStateError",
    "ViewerTableModel",
    "WorkbenchWindow",
    "apply_theme",
    "audit_accessibility",
    "audit_theme_contrast",
    "build_window",
    "build_workbench_window",
    "contrast_ratio",
    "load_capability_snapshot",
    "load_design_tokens",
    "main",
    "set_accessible",
    "show_state_message",
    "system_high_contrast_enabled",
]
