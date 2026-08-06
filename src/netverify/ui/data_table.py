"""Qt model/view widget for bounded server-paginated tables."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QAction, QKeySequence, QResizeEvent, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QStackedWidget,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .accessibility import set_accessible, show_state_message
from .data_table_state import (
    BoundedDataTableController,
    CursorPage,
    DataTableSnapshot,
    PageRequest,
    TableColumn,
    TableQuery,
    TableRow,
)
from .tokens import DesignTokens

_ROOT_INDEX = QModelIndex()


class BoundedTableModel(QAbstractTableModel):
    """A bounded row window; all strings are presentation-safe API values."""

    def __init__(self, columns: tuple[TableColumn, ...]) -> None:
        super().__init__()
        self.columns = columns
        self._rows: list[TableRow] = []
        self._sort_section: int | None = None
        self._sort_descending = False

    def set_sort_state(self, key: str, *, descending: bool) -> None:
        self._sort_section = next(
            (index for index, column in enumerate(self.columns) if column.key == key),
            None,
        )
        self._sort_descending = descending
        if self.columns:
            self.headerDataChanged.emit(
                Qt.Orientation.Horizontal,
                0,
                len(self.columns) - 1,
            )

    def reset_rows(self) -> None:
        self.beginResetModel()
        self._rows.clear()
        self.endResetModel()

    def apply_cache(self, rows: tuple[TableRow, ...]) -> None:
        old_ids = tuple(row.row_id for row in self._rows)
        new_ids = tuple(row.row_id for row in rows)
        overlap = 0
        maximum = min(len(old_ids), len(new_ids))
        for size in range(maximum, -1, -1):
            if old_ids[len(old_ids) - size :] == new_ids[:size]:
                overlap = size
                break
        remove_count = len(old_ids) - overlap
        if remove_count:
            self.beginRemoveRows(QModelIndex(), 0, remove_count - 1)
            del self._rows[:remove_count]
            self.endRemoveRows()
        additions = rows[overlap:]
        if additions:
            first = len(self._rows)
            self.beginInsertRows(QModelIndex(), first, first + len(additions) - 1)
            self._rows.extend(additions)
            self.endInsertRows()

    def rowCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        value = self._rows[index.row()].cells[index.column()]
        if role in {
            Qt.ItemDataRole.DisplayRole,
            Qt.ItemDataRole.ToolTipRole,
            Qt.ItemDataRole.AccessibleTextRole,
        }:
            return value
        return None

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ):
        if orientation != Qt.Orientation.Horizontal or not 0 <= section < len(self.columns):
            return None
        header = self.columns[section].header
        if role == Qt.ItemDataRole.DisplayRole:
            return header
        if role == Qt.ItemDataRole.AccessibleTextRole:
            if section == self._sort_section:
                direction = "내림차순" if self._sort_descending else "오름차순"
                return f"{header}, {direction} 정렬됨"
            return header
        return None


class DenseTableDelegate(QStyledItemDelegate):
    """Shared delegate boundary; cells intentionally have no child QWidget."""


class BoundedDataTableWidget(QWidget):
    """Presentation-only table that requests pages without executing I/O."""

    pageRequested = Signal(object)

    def __init__(
        self,
        tokens: DesignTokens,
        columns: tuple[TableColumn, ...],
        *,
        page_size: int = 200,
        cache_capacity: int = 600,
        live_pending_capacity: int = 400,
        live_sample_limit: int = 20,
    ) -> None:
        super().__init__()
        self._tokens = tokens
        self.controller = BoundedDataTableController(
            columns,
            page_size=page_size,
            cache_capacity=cache_capacity,
            live_pending_capacity=live_pending_capacity,
            live_sample_limit=live_sample_limit,
        )
        self.model = BoundedTableModel(columns)
        self._build()
        self._show_state("아직 불러온 데이터가 없습니다")
        self._refresh_status()

    @property
    def snapshot(self) -> DataTableSnapshot:
        return self.controller.snapshot

    @property
    def table_view(self) -> QTableView:
        return self._table

    def load(self) -> PageRequest:
        query = TableQuery(
            search=self._search.text().strip(),
            sort_key=self._sort.currentData(),
            descending=self._direction.currentData(),
        )
        request = self.controller.begin_query(query)
        self.model.set_sort_state(query.sort_key, descending=query.descending)
        section = next(
            index
            for index, column in enumerate(self.controller.columns)
            if column.key == query.sort_key
        )
        direction = (
            Qt.SortOrder.DescendingOrder if query.descending else Qt.SortOrder.AscendingOrder
        )
        self._table.horizontalHeader().setSortIndicator(section, direction)
        self._table.horizontalHeader().setSortIndicatorShown(True)
        label = self.controller.columns[section].header
        direction_label = "내림차순" if query.descending else "오름차순"
        self._table.setAccessibleDescription(
            f"현재 {label} 열을 {direction_label}으로 정렬했습니다. "
            "검색과 정렬은 서버에 요청하며 화면에는 제한된 행만 유지합니다"
        )
        self.model.reset_rows()
        self._show_state("데이터를 불러오는 중입니다")
        self._next.setEnabled(False)
        self._refresh_status()
        self.pageRequested.emit(request)
        return request

    def request_next_page(self) -> PageRequest:
        request = self.controller.request_next_page()
        self._next.setEnabled(False)
        self._refresh_status()
        self.pageRequested.emit(request)
        return request

    def apply_page(self, page: CursorPage) -> None:
        self.controller.apply_page(page)
        self.model.apply_cache(self.controller.rows)
        if self.model.rowCount():
            self._content.setCurrentWidget(self._table)
        elif self._search.text().strip():
            self._show_state("검색 결과가 없습니다")
        else:
            self._show_state("표시할 데이터가 없습니다")
        self._next.setEnabled(not self.snapshot.exhausted)
        self._refresh_status()

    def offer_live_rows(
        self,
        rows: tuple[TableRow, ...],
        *,
        source_received_count: int,
    ) -> None:
        self.controller.offer_live_rows(rows, source_received_count=source_received_count)
        self._refresh_status()

    def flush_live_sample(self) -> tuple[TableRow, ...]:
        rows = self.controller.flush_live_sample()
        self.model.apply_cache(self.controller.rows)
        if self.model.rowCount():
            self._content.setCurrentWidget(self._table)
        self._refresh_status()
        return rows

    def show_error(self, message: str) -> None:
        if not isinstance(message, str) or not message.strip():
            raise ValueError("table error message must be non-empty")
        self._show_state(message.strip(), error=True)
        self._next.setEnabled(False)
        self._refresh_status()

    def resizeEvent(self, event: QResizeEvent) -> None:
        compact = event.size().width() < self._tokens.number("breakpoint", "compact_navigation")
        for index, column in enumerate(self.controller.columns):
            self._table.setColumnHidden(index, compact and not column.compact_visible)
        self._sort.setVisible(not compact)
        self._direction.setVisible(not compact)
        self._columns_button.setVisible(not compact)
        self._refresh_status(width=event.size().width())
        super().resizeEvent(event)

    def _build(self) -> None:
        zero = self._tokens.number("space", "0")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(zero, zero, zero, zero)
        layout.setSpacing(zero)

        command = QWidget(objectName="CommandBar")
        command.setFixedHeight(self._tokens.number("size", "command_bar"))
        command_layout = QHBoxLayout(command)
        command_layout.setContentsMargins(
            self._tokens.number("space", "3"),
            zero,
            self._tokens.number("space", "3"),
            zero,
        )
        command_layout.setSpacing(self._tokens.number("space", "2"))
        self._search = QLineEdit()
        self._search.setMaxLength(512)
        self._search.setPlaceholderText("현재 데이터 검색")
        set_accessible(self._search, "netverify.table.search", "표 검색어")
        self._search.returnPressed.connect(self.load)
        command_layout.addWidget(self._search, 1)

        self._sort = QComboBox()
        set_accessible(self._sort, "netverify.table.sort-column", "정렬 열")
        for column in self.controller.columns:
            self._sort.addItem(column.header, column.key)
        command_layout.addWidget(self._sort)

        self._direction = QComboBox()
        set_accessible(self._direction, "netverify.table.sort-direction", "정렬 방향")
        self._direction.addItem("오름차순", False)
        self._direction.addItem("내림차순", True)
        command_layout.addWidget(self._direction)

        self._apply_button = QPushButton("적용")
        set_accessible(
            self._apply_button,
            "netverify.table.apply-query",
            "검색과 정렬 적용",
        )
        self._apply_button.clicked.connect(self.load)
        command_layout.addWidget(self._apply_button)

        self._next = QPushButton("다음 200행")
        set_accessible(
            self._next,
            "netverify.table.next-page",
            "다음 서버 페이지 불러오기",
        )
        self._next.clicked.connect(self.request_next_page)
        self._next.setEnabled(False)
        command_layout.addWidget(self._next)

        self._columns_button = QPushButton("열 설정")
        set_accessible(
            self._columns_button,
            "netverify.table.columns",
            "표 열 설정",
        )
        self._columns_menu = QMenu(self._columns_button)
        for index, column in enumerate(self.controller.columns):
            action = QAction(column.header, self._columns_menu)
            action.setCheckable(True)
            action.setChecked(True)
            action.toggled.connect(
                lambda visible, section=index: self._table.setColumnHidden(section, not visible)
            )
            self._columns_menu.addAction(action)
        self._columns_button.setMenu(self._columns_menu)
        command_layout.addWidget(self._columns_button)
        layout.addWidget(command)

        self._content = QStackedWidget()
        self._table = QTableView()
        self._table.setModel(self.model)
        self._table.setItemDelegate(DenseTableDelegate(self._table))
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._table.setSortingEnabled(False)
        set_accessible(
            self._table,
            "netverify.table.data",
            "서버 페이지 기반 대량 데이터 표",
            "검색과 정렬은 서버에 요청하며 화면에는 제한된 행만 유지합니다",
        )
        set_accessible(
            self._table.horizontalHeader(),
            "netverify.table.header",
            "대량 데이터 표 열 머리글과 정렬 상태",
        )
        self._table.verticalHeader().hide()
        self._table.verticalHeader().setDefaultSectionSize(self._tokens.number("size", "row"))
        self._table.horizontalHeader().setStretchLastSection(True)
        self._content.addWidget(self._table)
        self._state = QLabel(objectName="StateMessage")
        self._state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._state.setWordWrap(True)
        set_accessible(
            self._state,
            "netverify.table.state-message",
            "대량 데이터 표 상태와 오류 요약",
        )
        self._content.addWidget(self._state)
        layout.addWidget(self._content, 1)

        footer = QWidget(objectName="ActivityBar")
        footer.setFixedHeight(self._tokens.number("size", "status_bar"))
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(
            self._tokens.number("space", "3"),
            zero,
            self._tokens.number("space", "3"),
            zero,
        )
        footer_layout.setSpacing(self._tokens.number("space", "2"))
        self._status = QLabel()
        set_accessible(
            self._status,
            "netverify.table.status",
            "대량 데이터 표 상태 요약",
        )
        footer_layout.addWidget(self._status, 1)
        layout.addWidget(footer)

        self._find_shortcut = QShortcut(QKeySequence("Ctrl+F"), self)
        self._find_shortcut.activated.connect(self._focus_search)
        self._copy_shortcut = QShortcut(QKeySequence.Copy, self._table)
        self._copy_shortcut.activated.connect(self._copy_selection)
        for first, second in zip(
            (
                self._search,
                self._sort,
                self._direction,
                self._apply_button,
                self._next,
                self._columns_button,
            ),
            (
                self._sort,
                self._direction,
                self._apply_button,
                self._next,
                self._columns_button,
                self._table,
            ),
            strict=True,
        ):
            QWidget.setTabOrder(first, second)

    def _focus_search(self) -> None:
        self._search.setFocus()
        self._search.selectAll()

    def _copy_selection(self) -> None:
        indexes = self._table.selectionModel().selectedIndexes()
        if not indexes:
            return
        grouped: dict[int, list[QModelIndex]] = {}
        for index in sorted(indexes, key=lambda item: (item.row(), item.column())):
            grouped.setdefault(index.row(), []).append(index)
        text = "\n".join(
            "\t".join(str(self.model.data(index) or "") for index in row)
            for row in grouped.values()
        )
        QApplication.clipboard().setText(text)

    def _show_state(self, message: str, *, error: bool = False) -> None:
        show_state_message(self._state, message, error=error)
        self._content.setCurrentWidget(self._state)

    def _refresh_status(self, *, width: int | None = None) -> None:
        snapshot = self.snapshot
        current_width = self.width() if width is None else width
        total = "확인 중" if snapshot.total_rows is None else f"{snapshot.total_rows:,}"
        if current_width < self._tokens.number("breakpoint", "compact_navigation"):
            text = (
                f"캐시 {snapshot.cached_rows}/{snapshot.cache_capacity} | "
                f"Sampled {snapshot.live_sampled_rows:,}"
            )
        else:
            text = (
                f"전체 {total} | 캐시 {snapshot.cached_rows}/{snapshot.cache_capacity} | "
                f"제거 {snapshot.cache_evicted_rows:,} | "
                f"Live 수신 {snapshot.live_source_received:,} | "
                f"Sampled {snapshot.live_sampled_rows:,}"
            )
        if snapshot.page_request_pending:
            text += " | 페이지 요청 중"
        self._status.setText(text)
        self._status.setAccessibleDescription(
            f"query revision {snapshot.query_revision}, snapshot {snapshot.snapshot_id or 'none'}"
        )
