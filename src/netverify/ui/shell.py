"""Capability-driven Qt Widgets application shell."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from html import escape
from itertools import pairwise

from PySide6.QtCore import QItemSelection, Qt
from PySide6.QtGui import QFont, QResizeEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QMainWindow,
    QMenu,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableView,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from .accessibility import set_accessible, show_state_message
from .capabilities import CapabilitySnapshot, CapabilityUiError
from .model import CapabilityTableModel
from .tokens import DesignTokens


@dataclass(frozen=True, slots=True)
class UiCommandBinding:
    label: str
    callback: Callable[[], None]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.label, str)
            or not self.label.strip()
            or self.label != self.label.strip()
        ):
            raise ValueError("UI command label must be non-empty and trimmed")
        if not callable(self.callback):
            raise TypeError("UI command callback must be callable")


class MainWindow(QMainWindow):
    def __init__(
        self,
        snapshot_provider: Callable[[], CapabilitySnapshot],
        tokens: DesignTokens,
        command_bindings: Mapping[str, UiCommandBinding] | None = None,
    ) -> None:
        super().__init__()
        self._snapshot_provider = snapshot_provider
        self._tokens = tokens
        self._snapshot: CapabilitySnapshot | None = None
        self._command_bindings = dict(command_bindings or {})
        self._current_group = "전체"
        self._model = CapabilityTableModel()
        self.setWindowTitle("NetVerify Studio")
        set_accessible(
            self,
            "netverify.window.main",
            "NetVerify Studio 기본 창",
            "구현된 기능과 작업 명령을 탐색합니다",
        )
        self.setMinimumWidth(tokens.number("breakpoint", "minimum_window"))
        self.resize(
            tokens.number("breakpoint", "hide_inspector") + tokens.number("space", "8"),
            768,
        )
        self._build()
        self.reload()

    def _build(self) -> None:
        root = QWidget(self)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        command = QWidget(objectName="CommandBar")
        command.setFixedHeight(self._tokens.number("size", "command_bar"))
        command_layout = QHBoxLayout(command)
        command_layout.setContentsMargins(
            self._tokens.number("space", "4"),
            0,
            self._tokens.number("space", "3"),
            0,
        )
        command_layout.setSpacing(self._tokens.number("space", "2"))
        self._title = QLabel("기능 개요")
        title_font = QFont(self.font())
        title_font.setPixelSize(self._tokens.type_value("page", "size"))
        title_font.setWeight(QFont.Weight(self._tokens.type_value("page", "weight")))
        self._title.setFont(title_font)
        set_accessible(self._title, "netverify.shell.page-title", "현재 화면")
        command_layout.addWidget(self._title)
        command_layout.addStretch(1)
        self._command_host = QWidget()
        self._command_layout = QHBoxLayout(self._command_host)
        self._command_layout.setContentsMargins(0, 0, 0, 0)
        self._command_layout.setSpacing(self._tokens.number("space", "2"))
        self._command_host.hide()
        command_layout.addWidget(self._command_host)
        self._compact_navigation = QComboBox()
        set_accessible(
            self._compact_navigation,
            "netverify.shell.compact-navigation",
            "작업군 선택",
        )
        self._compact_navigation.currentTextChanged.connect(self._select_group)
        self._compact_navigation.hide()
        command_layout.addWidget(self._compact_navigation)
        self._refresh = QPushButton("새로 고침")
        set_accessible(
            self._refresh,
            "netverify.shell.refresh",
            "Capability manifest 새로 고침",
        )
        self._refresh.clicked.connect(self.reload)
        command_layout.addWidget(self._refresh)
        layout.addWidget(command)

        self._splitter = QSplitter(Qt.Orientation.Horizontal)
        self._splitter.setHandleWidth(self._tokens.number("space", "1_5"))
        self._navigation = QListWidget(objectName="Navigation")
        self._navigation.setFixedWidth(self._tokens.number("size", "nav"))
        set_accessible(
            self._navigation,
            "netverify.shell.navigation",
            "작업군 탐색",
        )
        self._navigation.currentTextChanged.connect(self._select_group)
        self._splitter.addWidget(self._navigation)

        self._content = QStackedWidget()
        self._table = QTableView()
        self._table.setModel(self._model)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setSortingEnabled(False)
        self._table.verticalHeader().setDefaultSectionSize(self._tokens.number("size", "row"))
        self._table.verticalHeader().hide()
        self._table.horizontalHeader().setStretchLastSection(False)
        set_accessible(
            self._table,
            "netverify.shell.capability-table",
            "구현된 capability 표",
            "열 머리글과 행을 사용해 구현 기능을 탐색합니다",
        )
        set_accessible(
            self._table.horizontalHeader(),
            "netverify.shell.capability-header",
            "Capability 표 열 머리글",
        )
        self._table.selectionModel().selectionChanged.connect(self._show_selection)
        self._content.addWidget(self._table)
        self._state = QLabel(objectName="StateMessage")
        self._state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._state.setWordWrap(True)
        set_accessible(
            self._state,
            "netverify.shell.state-message",
            "화면 상태와 오류 요약",
        )
        self._content.addWidget(self._state)
        self._splitter.addWidget(self._content)

        self._inspector = QTextBrowser(objectName="Inspector")
        self._inspector.setMinimumWidth(self._tokens.number("size", "inspector_min"))
        self._inspector.setMaximumWidth(self._tokens.number("size", "inspector"))
        set_accessible(
            self._inspector,
            "netverify.shell.inspector",
            "선택 항목 세부 정보",
        )
        self._inspector.setText("행을 선택하여 세부 정보 보기")
        self._splitter.addWidget(self._inspector)
        self._splitter.setStretchFactor(1, 1)
        layout.addWidget(self._splitter, 1)

        activity = QWidget(objectName="ActivityBar")
        activity.setFixedHeight(self._tokens.number("size", "status_bar"))
        activity_layout = QHBoxLayout(activity)
        activity_layout.setContentsMargins(
            self._tokens.number("space", "3"),
            0,
            self._tokens.number("space", "3"),
            0,
        )
        self._activity = QLabel("로컬 UI 준비됨, Engine 미연결")
        set_accessible(
            self._activity,
            "netverify.shell.activity",
            "애플리케이션 상태",
        )
        activity_layout.addWidget(self._activity)
        activity_layout.addStretch(1)
        self._build_label = QLabel()
        set_accessible(
            self._build_label,
            "netverify.shell.build-id",
            "빌드 식별자",
        )
        activity_layout.addWidget(self._build_label)
        layout.addWidget(activity)
        self.setCentralWidget(root)

    def reload(self) -> None:
        focused_identifier = (
            self.focusWidget().accessibleIdentifier() if self.focusWidget() is not None else ""
        )
        self._activity.setText("Capability manifest 읽는 중")
        try:
            snapshot = self._snapshot_provider()
        except CapabilityUiError as cause:
            self._snapshot = None
            self._model.set_rows(())
            self._set_state(f"Capability manifest 오류\n{cause}", error=True)
            self._activity.setText("기능 목록을 불러오지 못함")
            self._build_label.clear()
            self._render_commands(())
            return
        self._snapshot = snapshot
        self._populate_groups(snapshot)
        self._build_label.setText(snapshot.build_id)
        self._activity.setText("로컬 UI 준비됨, Engine 미연결")
        self._select_group("전체")
        self._restore_focus(focused_identifier)

    def resizeEvent(self, event: QResizeEvent) -> None:
        width = event.size().width()
        compact = width < self._tokens.number("breakpoint", "compact_navigation")
        self._navigation.setVisible(not compact)
        self._compact_navigation.setVisible(compact)
        self._inspector.setVisible(width >= self._tokens.number("breakpoint", "hide_inspector"))
        self._build_label.setVisible(width >= self._tokens.number("breakpoint", "hide_inspector"))
        self._apply_responsive_table(width)
        if self._snapshot is not None:
            self._render_commands(self._snapshot.commands_for_group(self._current_group))
        super().resizeEvent(event)

    def _populate_groups(self, snapshot: CapabilitySnapshot) -> None:
        current = (
            self._navigation.currentItem().text() if self._navigation.currentItem() else "전체"
        )
        groups = ("전체", *snapshot.groups)
        self._navigation.blockSignals(True)
        self._compact_navigation.blockSignals(True)
        self._navigation.clear()
        self._compact_navigation.clear()
        self._navigation.addItems(groups)
        self._compact_navigation.addItems(groups)
        index = groups.index(current) if current in groups else 0
        self._navigation.setCurrentRow(index)
        self._compact_navigation.setCurrentIndex(index)
        self._navigation.blockSignals(False)
        self._compact_navigation.blockSignals(False)

    def _select_group(self, group: str) -> None:
        if not group or self._snapshot is None:
            return
        rows = self._snapshot.rows_for_group(group)
        self._current_group = group
        self._model.set_rows(rows)
        self._title.setText("기능 개요" if group == "전체" else group)
        if rows:
            self._content.setCurrentWidget(self._table)
            self._apply_responsive_table(self.width())
        else:
            self._set_state("현재 build에서 노출할 수 있는 구현 기능이 없습니다")
        self._inspector.setText("행을 선택하여 세부 정보 보기")
        self._render_commands(self._snapshot.commands_for_group(group))
        self._sync_group_selection(group)

    def _render_commands(self, command_ids: tuple[str, ...]) -> None:
        while self._command_layout.count():
            item = self._command_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()
        bound = tuple(
            (command_id, self._command_bindings[command_id])
            for command_id in command_ids
            if command_id in self._command_bindings
        )
        compact = self.width() < self._tokens.number("breakpoint", "compact_navigation")
        direct_limit = 0 if compact else 3
        self._refresh.setVisible(not (compact and bound))
        for command_id, binding in bound[:direct_limit]:
            button = QPushButton(binding.label)
            button.setObjectName(f"UiCommand:{command_id}")
            set_accessible(
                button,
                _command_identifier(command_id),
                binding.label,
                f"{command_id} 명령 실행",
            )
            button.clicked.connect(lambda _checked=False, callback=binding.callback: callback())
            self._command_layout.addWidget(button)
        if len(bound) > direct_limit:
            overflow = QPushButton("명령" if compact else "더 보기")
            set_accessible(
                overflow,
                "netverify.shell.command-overflow",
                "추가 명령",
            )
            menu = QMenu(overflow)
            for command_id, binding in bound[direct_limit:]:
                action = menu.addAction(binding.label)
                action.setObjectName(f"UiCommand:{command_id}")
                action.triggered.connect(
                    lambda _checked=False, callback=binding.callback: callback()
                )
            if compact:
                menu.addSeparator()
                refresh_action = menu.addAction("새로 고침")
                refresh_action.setObjectName("RefreshCapabilityManifest")
                refresh_action.triggered.connect(self.reload)
            overflow.setMenu(menu)
            self._command_layout.addWidget(overflow)
        self._command_host.setVisible(bool(bound))
        self._apply_tab_order()

    def _sync_group_selection(self, group: str) -> None:
        self._navigation.blockSignals(True)
        self._compact_navigation.blockSignals(True)
        matches = self._navigation.findItems(group, Qt.MatchFlag.MatchExactly)
        if matches:
            self._navigation.setCurrentItem(matches[0])
        index = self._compact_navigation.findText(group)
        if index >= 0:
            self._compact_navigation.setCurrentIndex(index)
        self._navigation.blockSignals(False)
        self._compact_navigation.blockSignals(False)

    def _show_selection(self, selected: QItemSelection, _deselected: QItemSelection) -> None:
        indexes = selected.indexes()
        row = self._model.row(indexes[0].row()) if indexes else None
        if row is None:
            self._inspector.setText("행을 선택하여 세부 정보 보기")
            return
        self._inspector.setHtml(
            "<h2>Capability</h2>"
            f"<p>{escape(row.capability_id)}</p>"
            "<h3>역할</h3>"
            f"<p>{escape(row.role)}</p>"
            "<h3>지원 상태</h3>"
            f"<p>{escape(row.support_verdict)}</p>"
            "<h3>출시 / Action profile</h3>"
            f"<p>{escape(row.target_release)} / {escape(row.action_profile_id)}</p>"
        )

    def _apply_responsive_table(self, width: int) -> None:
        compact = width < self._tokens.number("breakpoint", "hide_inspector")
        for column in (1, 2, 4):
            self._table.setColumnHidden(column, compact)
        header = self._table.horizontalHeader()
        if compact:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
            return
        for column in (0, 1, 4):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        for column in (2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)

    def _set_state(self, message: str, *, error: bool = False) -> None:
        show_state_message(self._state, message, error=error)
        self._content.setCurrentWidget(self._state)

    def _apply_tab_order(self) -> None:
        controls = [
            widget
            for index in range(self._command_layout.count())
            if (widget := self._command_layout.itemAt(index).widget()) is not None
        ]
        if self._compact_navigation.isVisible():
            controls.append(self._compact_navigation)
        if self._refresh.isVisible():
            controls.append(self._refresh)
        if self._navigation.isVisible():
            controls.append(self._navigation)
        controls.append(self._table)
        if self._inspector.isVisible():
            controls.append(self._inspector)
        for first, second in pairwise(controls):
            QWidget.setTabOrder(first, second)

    def _restore_focus(self, identifier: str) -> None:
        if not identifier:
            return
        for widget in (self, *self.findChildren(QWidget)):
            if widget.accessibleIdentifier() == identifier and widget.isVisible():
                widget.setFocus(Qt.FocusReason.OtherFocusReason)
                return


def _command_identifier(command_id: str) -> str:
    safe = "".join(character if character.isalnum() else "." for character in command_id.lower())
    safe = ".".join(part for part in safe.split(".") if part)
    return f"netverify.command.{safe}"
