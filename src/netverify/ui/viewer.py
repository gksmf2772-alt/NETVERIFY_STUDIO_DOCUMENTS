"""Qt model/view component for bounded live viewer rendering."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QKeySequence, QResizeEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .accessibility import set_accessible, show_state_message
from .tokens import DesignTokens
from .viewer_state import LiveViewerController, ViewerRow, ViewerSnapshot, ViewerSourceState

_HEADERS = ("순서", "수신 시각 (UTC)", "Source", "Message")
_ROOT_INDEX = QModelIndex()


class ViewerTableModel(QAbstractTableModel):
    def __init__(self, max_rows: int) -> None:
        super().__init__()
        self._max_rows = max_rows
        self._rows: list[ViewerRow] = []

    def append_rows(self, rows: tuple[ViewerRow, ...]) -> None:
        if not rows:
            return
        rows = rows[-self._max_rows :]
        overflow = max(0, len(self._rows) + len(rows) - self._max_rows)
        if overflow:
            self.beginRemoveRows(QModelIndex(), 0, overflow - 1)
            del self._rows[:overflow]
            self.endRemoveRows()
        first = len(self._rows)
        self.beginInsertRows(QModelIndex(), first, first + len(rows) - 1)
        self._rows.extend(rows)
        self.endInsertRows()

    def clear_rows(self) -> None:
        if not self._rows:
            return
        self.beginResetModel()
        self._rows.clear()
        self.endResetModel()

    def rowCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:
        return 0 if parent.isValid() else len(_HEADERS)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or role not in {
            Qt.ItemDataRole.DisplayRole,
            Qt.ItemDataRole.ToolTipRole,
            Qt.ItemDataRole.AccessibleTextRole,
        }:
            return None
        row = self._rows[index.row()]
        values = (
            str(row.sequence),
            datetime.fromtimestamp(row.received_at_ns / 1_000_000_000, UTC).strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            )[:-3],
            row.source,
            row.message,
        )
        return values[index.column()]

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ):
        if (
            role in {Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole}
            and orientation == Qt.Orientation.Horizontal
            and 0 <= section < len(_HEADERS)
        ):
            return _HEADERS[section]
        return None


class LiveViewerWidget(QWidget):
    def __init__(
        self,
        tokens: DesignTokens,
        *,
        max_visible_rows: int = 200,
        max_pending_rows: int = 1_000,
        catch_up_limit: int = 50,
    ) -> None:
        super().__init__()
        self._tokens = tokens
        self.controller = LiveViewerController(
            max_visible_rows=max_visible_rows,
            max_pending_rows=max_pending_rows,
            catch_up_limit=catch_up_limit,
        )
        self.model = ViewerTableModel(max_visible_rows)
        self._scroll_update = False
        self._build()
        self._refresh_status()

    @property
    def snapshot(self) -> ViewerSnapshot:
        return self.controller.snapshot

    def ingest(
        self,
        rows: tuple[ViewerRow, ...],
        *,
        collector_received_count: int,
        storage_committed_count: int,
        dropped_count: int = 0,
    ) -> None:
        rendered = self.controller.ingest(
            rows,
            collector_received_count=collector_received_count,
            storage_committed_count=storage_committed_count,
            dropped_count=dropped_count,
        )
        self.model.append_rows(rendered)
        if self.model.rowCount() > 0:
            self._content.setCurrentWidget(self._table)
        self._refresh_status()
        self._follow_bottom()

    def set_source_state(self, state: ViewerSourceState) -> None:
        self.controller.set_source_state(state)
        self._refresh_status()

    def reset(self, *, source_state: ViewerSourceState = ViewerSourceState.STOPPED) -> None:
        """Reset one viewer session without carrying cursors across data sources."""

        self.controller = LiveViewerController(
            max_visible_rows=self.controller.max_visible_rows,
            max_pending_rows=self.controller.max_pending_rows,
            catch_up_limit=self.controller.catch_up_limit,
            max_batch_rows=self.controller.max_batch_rows,
        )
        self.controller.set_source_state(source_state)
        self.model.clear_rows()
        self._pause_button.blockSignals(True)
        self._pause_button.setChecked(False)
        self._pause_button.setText("표시 일시정지")
        self._pause_button.blockSignals(False)
        self._follow_button.hide()
        self._state.setText("아직 수신된 항목이 없습니다")
        self._content.setCurrentWidget(self._state)
        self._refresh_status()

    def resizeEvent(self, event: QResizeEvent) -> None:
        compact = event.size().width() < self._tokens.number("breakpoint", "compact_navigation")
        self._table.setColumnHidden(1, compact)
        self._table.setColumnHidden(2, compact)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(0, header.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, header.ResizeMode.Stretch)
        if not compact:
            header.setSectionResizeMode(1, header.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, header.ResizeMode.ResizeToContents)
        self._refresh_status(width=event.size().width())
        super().resizeEvent(event)

    def pause_display(self) -> None:
        self._pause_button.setChecked(True)

    def resume_display(self) -> None:
        self._pause_button.setChecked(False)

    def stop_follow(self) -> None:
        self.controller.set_follow(False)
        self._refresh_status()

    def resume_follow(self) -> None:
        self.controller.set_follow(True)
        self._refresh_status()
        self._follow_bottom(force=True)

    def show_loading(self, message: str = "데이터를 불러오는 중입니다") -> None:
        self._set_state(message)

    def show_error(self, message: str) -> None:
        if not isinstance(message, str) or not message.strip():
            raise ValueError("viewer error message must be non-empty")
        self._set_state(message.strip(), error=True)

    def _build(self) -> None:
        zero = self._tokens.number("space", "0")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(zero, zero, zero, zero)
        layout.setSpacing(zero)

        command = QWidget(objectName="ViewerCommandBar")
        command.setFixedHeight(self._tokens.number("size", "command_bar"))
        command_layout = QHBoxLayout(command)
        command_layout.setContentsMargins(
            self._tokens.number("space", "4"),
            zero,
            self._tokens.number("space", "3"),
            zero,
        )
        command_layout.setSpacing(self._tokens.number("space", "2"))
        self._source_label = QLabel()
        set_accessible(
            self._source_label,
            "netverify.viewer.source-state",
            "수집 상태",
        )
        command_layout.addWidget(self._source_label)
        command_layout.addStretch(1)
        self._follow_button = QPushButton()
        set_accessible(
            self._follow_button,
            "netverify.viewer.follow",
            "새 항목 따라가기",
        )
        self._follow_button.clicked.connect(self.resume_follow)
        self._follow_button.hide()
        command_layout.addWidget(self._follow_button)
        self._pause_button = QPushButton("표시 일시정지")
        self._pause_button.setCheckable(True)
        self._pause_button.setShortcut(QKeySequence("Ctrl+Space"))
        set_accessible(
            self._pause_button,
            "netverify.viewer.pause-display",
            "Viewer 표시 일시정지",
            "수집과 저장은 계속하고 화면 갱신만 일시정지합니다",
        )
        self._pause_button.toggled.connect(self._toggle_pause)
        command_layout.addWidget(self._pause_button)
        layout.addWidget(command)

        self._content = QStackedWidget()
        self._table = QTableView()
        self._table.setModel(self.model)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        set_accessible(
            self._table,
            "netverify.viewer.table",
            "실시간 viewer 표",
        )
        set_accessible(
            self._table.horizontalHeader(),
            "netverify.viewer.header",
            "실시간 viewer 표 열 머리글",
        )
        self._table.verticalHeader().setDefaultSectionSize(self._tokens.number("size", "row"))
        self._table.verticalHeader().hide()
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.verticalScrollBar().valueChanged.connect(self._scroll_changed)
        self._content.addWidget(self._table)
        self._state = QLabel("아직 수신된 항목이 없습니다", objectName="StateMessage")
        self._state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._state.setWordWrap(True)
        set_accessible(
            self._state,
            "netverify.viewer.state-message",
            "Viewer 화면 상태와 오류 요약",
        )
        self._content.addWidget(self._state)
        self._content.setCurrentWidget(self._state)
        layout.addWidget(self._content, 1)

        self._status = QLabel(objectName="ViewerStatus")
        self._status.setFixedHeight(self._tokens.number("size", "status_bar"))
        self._status.setContentsMargins(
            self._tokens.number("space", "3"),
            zero,
            self._tokens.number("space", "3"),
            zero,
        )
        set_accessible(
            self._status,
            "netverify.viewer.status",
            "Viewer 상태",
        )
        layout.addWidget(self._status)
        QWidget.setTabOrder(self._follow_button, self._pause_button)
        QWidget.setTabOrder(self._pause_button, self._table)

    def _toggle_pause(self, paused: bool) -> None:
        if paused:
            self.controller.pause_display()
            self._pause_button.setText("표시 재개")
        else:
            rendered = self.controller.resume_display()
            self.model.append_rows(rendered)
            if self.model.rowCount() > 0:
                self._content.setCurrentWidget(self._table)
            self._pause_button.setText("표시 일시정지")
        self._refresh_status()
        self._follow_bottom()

    def _scroll_changed(self, value: int) -> None:
        if self._scroll_update:
            return
        scrollbar = self._table.verticalScrollBar()
        if value < scrollbar.maximum() and self.snapshot.follow_enabled:
            self.stop_follow()

    def _follow_bottom(self, *, force: bool = False) -> None:
        if not force and (self.snapshot.paused_display or not self.snapshot.follow_enabled):
            return
        self._scroll_update = True
        try:
            self._table.scrollToBottom()
        finally:
            self._scroll_update = False

    def _refresh_status(self, *, width: int | None = None) -> None:
        snapshot = self.snapshot
        self._source_label.setText(f"수집: {snapshot.source_state.label}")
        self._follow_button.setVisible(not snapshot.follow_enabled and snapshot.unseen_count > 0)
        self._follow_button.setText(f"새 항목 {snapshot.unseen_count}개 보기")
        current_width = self.width() if width is None else width
        if current_width < self._tokens.number("breakpoint", "compact_navigation"):
            display = "정지" if snapshot.paused_display else "Live"
            parts = [
                display,
                f"수신 {snapshot.collector_received_count}",
                f"저장 {snapshot.storage_committed_count}",
                f"대기 {snapshot.pending_display_count}",
            ]
            if snapshot.dropped_count:
                parts.append(f"유실 {snapshot.dropped_count}")
            if snapshot.sampled_display_count:
                parts.append(f"표본 제외 {snapshot.sampled_display_count}")
            status = " | ".join(parts)
        else:
            status = (
                f"화면: {snapshot.display_state_label} | "
                f"수집: {snapshot.source_state.label} | "
                f"받음: {snapshot.collector_received_count} | "
                f"저장: {snapshot.storage_committed_count} | "
                f"표시 대기: {snapshot.pending_display_count} | "
                f"Dropped: {snapshot.dropped_count} | "
                f"Sampled: {snapshot.sampled_display_count}"
            )
        self._status.setText(status)
        self._status.setToolTip(
            f"화면 {snapshot.display_state_label}, 수집 {snapshot.source_state.label}, "
            f"받음 {snapshot.collector_received_count}, 저장 {snapshot.storage_committed_count}, "
            f"표시 대기 {snapshot.pending_display_count}, 유실 {snapshot.dropped_count}, "
            f"표본 제외 {snapshot.sampled_display_count}"
        )
        self._status.setAccessibleDescription(
            f"source cursor {snapshot.source_cursor}, render cursor {snapshot.render_cursor}"
        )

    def _set_state(self, message: str, *, error: bool = False) -> None:
        show_state_message(self._state, message, error=error)
        self._content.setCurrentWidget(self._state)
