"""Operational Qt workbench for local network protocol workflows."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import posixpath
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QTimer, Signal, Slot
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDragEnterEvent,
    QDragMoveEvent,
    QDropEvent,
    QFont,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QStyle,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netverify.cli.client import CliApiResponse, CliBinaryResponse, LocalApiClient
from netverify.workbench import WorkbenchRuntime

from .tokens import DesignTokens
from .viewer import LiveViewerWidget
from .viewer_state import ViewerRow, ViewerSourceState


_DEVICE_ID_ROLE = int(Qt.ItemDataRole.UserRole) + 1
_SFTP_REMOTE_PATH_ROLE = int(Qt.ItemDataRole.UserRole) + 2
_SFTP_DIRECTORY_ROLE = int(Qt.ItemDataRole.UserRole) + 3

_NTP_BEGINNER_GUIDE = """NTP Lab 처음 사용자 매뉴얼

1. 주소를 구분하기

수신 주소
  NetVerify가 NTP 요청을 받을 '이 Windows PC의 IP'입니다.
  Wireshark 요청 패킷의 Destination이며, 예: 172.20.4.138
  장비 IP를 입력하면 안 됩니다. 0.0.0.0보다 정확한 VPN/Lab NIC IP를 권장합니다.

허용 장비 CIDR
  NTP 요청을 보낼 '장비 IP 또는 대역'입니다.
  Wireshark 요청 패킷의 Source입니다.
  단일 장비 예: 172.100.101.172/32
  대역 예: 172.100.101.0/24
  여러 대역은 쉼표로 구분합니다. 너무 넓은 /8 대역은 피하세요.

2. Windows Time(W32Time) 관리 - 관리자 PowerShell

상태 확인:
  Get-Service W32Time
  w32tm /query /status
  w32tm /query /source

UDP 123 테스트 전 Windows Time 중지:
  Stop-Service W32Time

테스트 종료 후 NetVerify responder를 먼저 중지한 다음 복구:
  Start-Service W32Time
  w32tm /resync /rediscover

동기화 확인:
  w32tm /stripchart /computer:time.windows.com /dataonly /samples:5

3. Windows 방화벽 UDP 123 - 관리자 PowerShell

정확한 원격 장비와 로컬 IP만 허용하는 예:
  New-NetFirewallRule -DisplayName "NetVerify NTP Lab" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 123 -LocalAddress 172.20.4.138 -RemoteAddress 172.100.101.172 -Profile Any

규칙 확인:
  Get-NetFirewallRule -DisplayName "NetVerify NTP Lab"

테스트 종료 후 규칙 제거:
  Remove-NetFirewallRule -DisplayName "NetVerify NTP Lab"

4. 권장 실행 순서

  1) ipconfig에서 이 PC의 VPN/Lab IP를 확인합니다.
  2) W32Time을 중지합니다.
  3) 정확한 로컬 IP/장비 IP로 UDP 123 방화벽 규칙을 만듭니다.
  4) NetVerify 수신 주소, 허용 CIDR, UDP 123, Leap 0, Stratum 2를 설정합니다.
  5) responder를 시작하고 실행 중 endpoint가 올바른지 확인합니다.
  6) Wireshark에서 ntp 필터로 client/server 왕복을 확인합니다.
  7) 테스트 후 responder 중지, 방화벽 규칙 제거, W32Time 복구를 순서대로 수행합니다.

5. 자주 보는 증상

received=0
  수신 주소가 Wireshark Destination과 같은지, 방화벽과 허용 CIDR을 확인합니다.

denied_cidr 증가
  요청 Source IP가 허용 장비 CIDR에 포함되지 않습니다.

UDP 123 점유 오류
  Get-NetUDPEndpoint -LocalPort 123 | Select-Object LocalAddress,LocalPort,OwningProcess
  W32Time 또는 기존 responder를 중지한 뒤 다시 시작합니다.
"""


_SNMP_READ_EXAMPLES: dict[str, tuple[str, str, str]] = {
    "system-summary": (
        "GET",
        "1.3.6.1.2.1.1.1.0\n"
        "1.3.6.1.2.1.1.3.0\n"
        "1.3.6.1.2.1.1.5.0\n"
        "1.3.6.1.2.1.2.1.0",
        "장비 설명, 가동 시간, 장비 이름과 인터페이스 수를 한 번에 조회합니다.",
    ),
    "system-description": (
        "GET",
        "1.3.6.1.2.1.1.1.0",
        "sysDescr에서 제조사, 모델 및 운영체제 설명을 조회합니다.",
    ),
    "system-uptime": (
        "GET",
        "1.3.6.1.2.1.1.3.0",
        "sysUpTime에서 SNMP 관리 기능이 동작한 시간을 조회합니다.",
    ),
    "system-name": (
        "GET",
        "1.3.6.1.2.1.1.5.0",
        "sysName에서 장비의 관리 이름을 조회합니다.",
    ),
    "interface-names": (
        "WALK",
        "1.3.6.1.2.1.31.1.1.1.1",
        "ifName 테이블을 순회하여 인터페이스 이름 목록을 조회합니다.",
    ),
    "interface-admin-status": (
        "WALK",
        "1.3.6.1.2.1.2.2.1.7",
        "ifAdminStatus 테이블에서 인터페이스 설정 상태를 조회합니다.",
    ),
    "interface-oper-status": (
        "WALK",
        "1.3.6.1.2.1.2.2.1.8",
        "ifOperStatus 테이블에서 인터페이스 실제 동작 상태를 조회합니다.",
    ),
    "interface-aliases": (
        "WALK",
        "1.3.6.1.2.1.31.1.1.1.18",
        "ifAlias 테이블에서 인터페이스 설명을 조회합니다.",
    ),
    "interface-in-octets": (
        "WALK",
        "1.3.6.1.2.1.31.1.1.1.6",
        "ifHCInOctets의 64비트 수신 바이트 카운터를 조회합니다.",
    ),
}

_SNMP_OID_LABELS: dict[str, str] = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.2.1.0": "ifNumber",
    "1.3.6.1.2.1.31.1.1.1.1": "ifName",
    "1.3.6.1.2.1.2.2.1.7": "ifAdminStatus",
    "1.3.6.1.2.1.2.2.1.8": "ifOperStatus",
    "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
    "1.3.6.1.2.1.31.1.1.1.6": "ifHCInOctets",
}


class _TaskSignals(QObject):
    succeeded = Signal(object)
    failed = Signal(str, str)


class _ApiTask(QRunnable):
    def __init__(self, operation: Callable[[], object]) -> None:
        super().__init__()
        self.operation = operation
        self.signals = _TaskSignals()

    @Slot()
    def run(self) -> None:
        try:
            value = self.operation()
            if isinstance(value, CliApiResponse) and value.status >= 400:
                error = value.body.get("error", {})
                if isinstance(error, dict):
                    code = str(error.get("code", "API_REQUEST_FAILED"))
                    message = str(error.get("message", "요청을 완료하지 못했습니다."))
                else:
                    code, message = "API_REQUEST_FAILED", "요청을 완료하지 못했습니다."
                self.signals.failed.emit(code, message)
                return
            self.signals.succeeded.emit(value)
        except Exception as error:  # Qt worker boundary must convert every failure to a signal.
            self.signals.failed.emit(type(error).__name__, str(error) or "작업에 실패했습니다.")


class _SftpBrowserTree(QTreeWidget):
    filesDropped = Signal(object, str)

    def __init__(self) -> None:
        super().__init__()
        self._current_remote_path = "/"
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(True)
        self.setDragDropMode(QAbstractItemView.DragDropMode.DropOnly)

    def set_current_remote_path(self, path: str) -> None:
        self._current_remote_path = path

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if self._local_files(event):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        if self._local_files(event):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        paths = self._local_files(event)
        if not paths:
            event.ignore()
            return
        item = self.itemAt(event.position().toPoint())
        remote_directory = self._current_remote_path
        if item is not None and bool(item.data(0, _SFTP_DIRECTORY_ROLE)):
            remote_directory = str(item.data(0, _SFTP_REMOTE_PATH_ROLE) or remote_directory)
        self.filesDropped.emit(paths, remote_directory)
        event.acceptProposedAction()

    @staticmethod
    def _local_files(event: QDragEnterEvent | QDragMoveEvent | QDropEvent) -> tuple[str, ...]:
        mime = event.mimeData()
        if not mime.hasUrls():
            return ()
        return tuple(
            url.toLocalFile()
            for url in mime.urls()
            if url.isLocalFile() and Path(url.toLocalFile()).is_file()
        )


class WorkbenchWindow(QMainWindow):
    """Real product shell backed only by the authenticated loopback API."""

    def __init__(
        self,
        runtime: WorkbenchRuntime,
        tokens: DesignTokens,
        *,
        close_runtime: bool = True,
    ) -> None:
        super().__init__()
        self.runtime = runtime
        self.client: LocalApiClient = runtime.client(timeout_seconds=45)
        self.tokens = tokens
        self.close_runtime = close_runtime
        self.thread_pool = QThreadPool(self)
        self.projects: list[dict[str, Any]] = []
        self.project_devices: dict[str, list[dict[str, Any]]] = {}
        self._project_device_loads: set[str] = set()
        self.targets: list[dict[str, Any]] = []
        self.netconf_streams: list[dict[str, Any]] = []
        self.netconf_subscriptions: list[dict[str, Any]] = []
        self.netconf_notifications: list[dict[str, Any]] = []
        self.netconf_yang_inventory: dict[str, Any] | None = None
        self.netconf_yang_modules: list[dict[str, Any]] = []
        self.netconf_yang_visible_modules: list[dict[str, Any]] = []
        self.netconf_yang_metadata: list[dict[str, Any]] = []
        self.cli_targets: list[dict[str, Any]] = []
        self.cli_jump_preflight: dict[str, Any] | None = None
        self.analytics_items: list[dict[str, Any]] = []
        self.analytics_evidence: dict[str, Any] = {}
        self.analytics_cursor: dict[str, Any] | None = None
        self.analytics_last_query: dict[str, Any] | None = None
        self.analytics_sync_epoch = 0
        self.analytics_retention_preflight: dict[str, Any] | None = None
        self.analytics_retention_dialog: QDialog | None = None
        self.analytics_backup_dialog: QDialog | None = None
        self.analytics_backup_job: dict[str, Any] | None = None
        self.analytics_backup_active = False
        self.portability_dialog: QDialog | None = None
        self.portability_job: dict[str, Any] | None = None
        self.portability_preflight: dict[str, Any] | None = None
        self.portability_active = False
        self.portability_runtime_closed = False
        self.snmp_targets: list[dict[str, Any]] = []
        self.snmp_agents: list[dict[str, Any]] = []
        self.snmp_mib_imports: list[dict[str, Any]] = []
        self.snmp_mib_preflight: dict[str, Any] | None = None
        self.snmp_notification_receivers: list[dict[str, Any]] = []
        self.snmp_notification_events: list[dict[str, Any]] = []
        self.syslog_listeners: list[dict[str, Any]] = []
        self.syslog_events: list[dict[str, Any]] = []
        self.syslog_live_epoch = 0
        self.syslog_live_inflight = False
        self.syslog_live_project_id: str | None = None
        self.syslog_live_after_id: str | None = None
        self.syslog_live_sequence = 0
        self.syslog_live_listener_stats: dict[str, tuple[int, int]] = {}
        self.file_servers: list[dict[str, Any]] = []
        self.file_receipts: list[dict[str, Any]] = []
        self.file_sftp_targets: list[dict[str, Any]] = []
        self.file_sftp_sessions: list[dict[str, Any]] = []
        self.file_sftp_entries: list[dict[str, Any]] = []
        self.file_sftp_directory: dict[str, Any] = {}
        self.file_sftp_history: list[str] = []
        self.file_sftp_history_index = -1
        self.file_sftp_active_session_id: str | None = None
        self.file_ftp_browser_credential_ref: str | None = None
        self.file_ftp_browser_entries: list[dict[str, Any]] = []
        self.file_ftp_browser_directory: dict[str, Any] = {}
        self.file_ftp_browser_history: list[str] = []
        self.file_ftp_browser_history_index = -1
        self.file_ftp_browser_connected = False
        self.file_ftp_browser_project_id: str | None = None
        self.flow_collectors: list[dict[str, Any]] = []
        self.flow_observations: list[dict[str, Any]] = []
        self.flow_live_inflight = False
        self.flow_pcap_analysis: dict[str, Any] | None = None
        self.flow_pcap_items: list[dict[str, Any]] = []
        self.flow_pcap_page: dict[str, Any] = {}
        self.flow_pcap_offset = 0
        self.flow_pcap_page_size = 200
        self.ntp_responders: list[dict[str, Any]] = []
        self.ntp_receipts: list[dict[str, Any]] = []
        self.ntp_live_inflight = False
        self.ntp_preferred_responder_id: str | None = None
        self.ntp_last_receipt: dict[str, Any] | None = None
        self.radius_credentials: list[dict[str, Any]] = []
        self.radius_servers: list[dict[str, Any]] = []
        self.radius_peers: list[dict[str, Any]] = []
        self.radius_receipts: list[dict[str, Any]] = []
        self.radius_last_receipt: dict[str, Any] | None = None
        self.tacacs_credentials: list[dict[str, Any]] = []
        self.tacacs_servers: list[dict[str, Any]] = []
        self.tacacs_receipts: list[dict[str, Any]] = []
        self.tacacs_last_receipt: dict[str, Any] | None = None
        self.nms_inventory_items: list[dict[str, Any]] = []
        self.nms_capability_profiles: list[dict[str, Any]] = []
        self.nms_status_views: list[dict[str, Any]] = []
        self.nms_alarms: list[dict[str, Any]] = []
        self.nms_timeline_items: list[dict[str, Any]] = []
        self.nms_inventory_cursor: str | None = None
        self.nms_alarm_cursor: str | None = None
        self.nms_timeline_cursor: str | None = None
        self.nms_status_snapshot: dict[str, Any] | None = None
        self.performance_profiles: list[dict[str, Any]] = []
        self.performance_evaluation: dict[str, Any] | None = None
        self.vault_credentials: list[dict[str, Any]] = []
        self.vault_audits: list[dict[str, Any]] = []
        self.vault_selected_credential: dict[str, Any] | None = None
        self.file_client_credential_ref: str | None = None
        self.file_server_credential_ref: str | None = None
        self.receipts: list[dict[str, Any]] = []
        self.preflight: dict[str, Any] | None = None
        self.snmp_preflight: dict[str, Any] | None = None
        self.inventory_import_preview: dict[str, Any] | None = None
        self.inventory_import_operations: list[dict[str, Any]] = []
        self.quick_target_dialog: QDialog | None = None
        self._applying_netconf_example = False
        self._quick_target_initial_device_id: str | None = None
        self._pending_quick_target: dict[str, str] | None = None
        self._quick_target_origin: str | None = None
        self._quick_target_approved_host_key: str | None = None
        self._quick_target_approved_endpoint: tuple[str, str, int] | None = None
        self._advanced_target_approved_host_key: str | None = None
        self._advanced_target_approved_endpoint: tuple[str, str, int] | None = None
        self.scenario_preflight: dict[str, Any] | None = None
        self.scenario_approval: dict[str, Any] | None = None
        self.scenario_actions: list[dict[str, Any]] = []
        self.scenario_runs: list[dict[str, Any]] = []
        self.scenario_steps: list[dict[str, Any]] = []
        self.run_export_job: dict[str, Any] | None = None
        self._monitored_run_id: str | None = None
        self._tasks: set[_ApiTask] = set()
        self.run_refresh_timer = QTimer(self)
        self.run_refresh_timer.setInterval(1000)
        self.run_refresh_timer.timeout.connect(self._refresh_monitored_run)
        self.netconf_notification_timer = QTimer(self)
        self.netconf_notification_timer.setInterval(1500)
        self.netconf_notification_timer.timeout.connect(self._load_netconf_notification_data)
        self.syslog_live_timer = QTimer(self)
        self.syslog_live_timer.setInterval(1000)
        self.syslog_live_timer.timeout.connect(self._poll_syslog_live_viewer)
        self.flow_live_timer = QTimer(self)
        self.flow_live_timer.setInterval(1000)
        self.flow_live_timer.timeout.connect(self._poll_flow_live)
        self.ntp_live_timer = QTimer(self)
        self.ntp_live_timer.setInterval(1000)
        self.ntp_live_timer.timeout.connect(self._poll_ntp_live)
        self.analytics_backup_timer = QTimer(self)
        self.analytics_backup_timer.setInterval(500)
        self.analytics_backup_timer.timeout.connect(self._poll_analytics_backup)
        self.portability_timer = QTimer(self)
        self.portability_timer.setInterval(500)
        self.portability_timer.timeout.connect(self._poll_portability_job)
        self.setWindowTitle("NetVerify Studio")
        self.setMinimumWidth(tokens.number("breakpoint", "minimum_window"))
        self.resize(1280, 820)
        self._build_shell()
        self._build_help_menu()
        self._load_projects()

    def _build_shell(self) -> None:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        command = QWidget(objectName="CommandBar")
        command.setFixedHeight(self.tokens.number("size", "command_bar"))
        command_layout = QHBoxLayout(command)
        command_layout.setContentsMargins(12, 8, 12, 8)
        self.context_title = QLabel("개요")
        font = self.context_title.font()
        font.setWeight(QFont.Weight.DemiBold)
        self.context_title.setFont(font)
        command_layout.addWidget(self.context_title)
        command_layout.addStretch(1)
        self.compact_navigation = QComboBox()
        self.compact_navigation.addItems(
            [
                "개요",
                "장비",
                "CLI",
                "SNMP",
                "Syslog",
                "파일 전송",
                "Flow/IPFIX",
                "NTP",
                "RADIUS",
                "TACACS+",
                "NMS",
                "NETCONF",
                "시나리오",
                "실행 모니터",
                "결과",
                "저장 분석",
                "환경 점검",
                "성능 판정",
                "자격 증명",
            ]
        )
        self.compact_navigation.currentIndexChanged.connect(self._select_page)
        self.compact_navigation.hide()
        command_layout.addWidget(self.compact_navigation)
        refresh = QPushButton("새로 고침")
        refresh.clicked.connect(self.refresh)
        command_layout.addWidget(refresh)
        layout.addWidget(command)

        body = QSplitter(Qt.Orientation.Horizontal)
        body.setChildrenCollapsible(False)
        self.navigation = QListWidget(objectName="Navigation")
        self.navigation.addItems(
            [
                "개요",
                "장비",
                "CLI",
                "SNMP",
                "Syslog",
                "파일 전송",
                "Flow/IPFIX",
                "NTP",
                "RADIUS",
                "TACACS+",
                "NMS",
                "NETCONF",
                "시나리오",
                "실행 모니터",
                "결과",
                "저장 분석",
                "환경 점검",
                "성능 판정",
                "자격 증명",
            ]
        )
        self.navigation.setFixedWidth(self.tokens.number("size", "nav"))
        self.navigation.currentRowChanged.connect(self._select_page)
        body.addWidget(self.navigation)
        self.pages = QStackedWidget()
        self.pages.addWidget(self._overview_page())
        self.pages.addWidget(self._devices_page())
        self.pages.addWidget(self._cli_page())
        self.pages.addWidget(self._snmp_page())
        self.pages.addWidget(self._syslog_page())
        self.pages.addWidget(self._file_transfer_page())
        self.pages.addWidget(self._flow_page())
        self.pages.addWidget(self._ntp_page())
        self.pages.addWidget(self._radius_page())
        self.pages.addWidget(self._tacacs_page())
        self.pages.addWidget(self._nms_page())
        self.pages.addWidget(self._netconf_page())
        self.pages.addWidget(self._scenario_page())
        self.pages.addWidget(self._run_monitor_page())
        self.pages.addWidget(self._results_page())
        self.pages.addWidget(self._analytics_page())
        self.pages.addWidget(self._windows_preflight_page())
        self.pages.addWidget(self._performance_page())
        self.pages.addWidget(self._vault_page())
        body.addWidget(self.pages)
        self.navigation.setCurrentRow(0)
        body.setStretchFactor(1, 1)
        layout.addWidget(body, 1)

        activity = QWidget(objectName="ActivityBar")
        activity.setFixedHeight(self.tokens.number("size", "status_bar"))
        activity_layout = QHBoxLayout(activity)
        activity_layout.setContentsMargins(12, 2, 12, 2)
        self.status_label = QLabel("● 로컬 엔진 연결 중")
        activity_layout.addWidget(self.status_label)
        activity_layout.addStretch(1)
        self.data_path_label = QLabel("로컬 암호화 저장소")
        self.data_path_label.setToolTip(str(self.runtime.config.data_root))
        activity_layout.addWidget(self.data_path_label)
        layout.addWidget(activity)
        self.setCentralWidget(root)

    def _build_help_menu(self) -> None:
        help_menu = self.menuBar().addMenu("도움말")
        ntp_guide = QAction("NTP 처음 사용자 매뉴얼", self)
        ntp_guide.triggered.connect(self._show_ntp_beginner_guide)
        help_menu.addAction(ntp_guide)

    def _show_ntp_beginner_guide(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("NTP 처음 사용자 매뉴얼")
        dialog.resize(820, 680)
        layout = QVBoxLayout(dialog)
        content = QPlainTextEdit()
        content.setReadOnly(True)
        content.setPlainText(_NTP_BEGINNER_GUIDE)
        layout.addWidget(content, 1)
        close_button = QPushButton("닫기")
        close_button.clicked.connect(dialog.accept)
        layout.addWidget(close_button)
        dialog.exec()

    def _overview_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        title = QLabel("로컬 네트워크 검증 작업공간")
        title.setObjectName("PageTitle")
        layout.addWidget(title)
        description = QLabel(
            "프로젝트와 장비를 등록한 뒤 SSH/Telnet 명령, SNMP 조회·안전한 SET, "
            "Syslog 수신·생성, FTP/명시적 FTPS/TFTP 파일 전송, "
            "NetFlow v5/v9·IPFIX 수집, NTPv4 시각 검증, RADIUS와 TACACS+ AAA, "
            "NMS 인벤토리·상태·알람·타임라인과 NETCONF 읽기·candidate "
            "confirmed-commit 쓰기를 실행합니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)
        summary = QGridLayout()
        summary.addWidget(QLabel("프로젝트"), 0, 0)
        self.project_count = QLabel("불러오는 중")
        summary.addWidget(self.project_count, 0, 1)
        summary.addWidget(QLabel("CLI 대상"), 1, 0)
        self.cli_target_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.cli_target_count, 1, 1)
        summary.addWidget(QLabel("SNMP 대상"), 2, 0)
        self.snmp_target_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.snmp_target_count, 2, 1)
        summary.addWidget(QLabel("NETCONF 대상"), 3, 0)
        self.target_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.target_count, 3, 1)
        summary.addWidget(QLabel("Syslog 수신기 / 이벤트"), 4, 0)
        self.syslog_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.syslog_count, 4, 1)
        summary.addWidget(QLabel("파일 전송 서버"), 5, 0)
        self.file_server_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.file_server_count, 5, 1)
        summary.addWidget(QLabel("Flow 수집기 / 관측"), 6, 0)
        self.flow_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.flow_count, 6, 1)
        summary.addWidget(QLabel("NTP responder / 질의"), 7, 0)
        self.ntp_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.ntp_count, 7, 1)
        summary.addWidget(QLabel("RADIUS 서버 / 실행"), 8, 0)
        self.radius_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.radius_count, 8, 1)
        summary.addWidget(QLabel("TACACS+ 서버 / 실행"), 9, 0)
        self.tacacs_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.tacacs_count, 9, 1)
        summary.addWidget(QLabel("NMS 장비 / 상태 / 알람"), 10, 0)
        self.nms_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.nms_count, 10, 1)
        summary.addWidget(QLabel("실행 기록"), 11, 0)
        self.receipt_count = QLabel("프로젝트를 선택하세요")
        summary.addWidget(self.receipt_count, 11, 1)
        layout.addLayout(summary)
        actions = QHBoxLayout()
        add_device = QPushButton("장비 등록")
        add_device.clicked.connect(lambda: self._select_page(1))
        actions.addWidget(add_device)
        run_cli = QPushButton("CLI 명령")
        run_cli.clicked.connect(lambda: self._select_page(2))
        actions.addWidget(run_cli)
        run_snmp = QPushButton("SNMP 실행")
        run_snmp.clicked.connect(lambda: self._select_page(3))
        actions.addWidget(run_snmp)
        run_syslog = QPushButton("Syslog 작업")
        run_syslog.clicked.connect(lambda: self._select_page(4))
        actions.addWidget(run_syslog)
        run_files = QPushButton("파일 전송")
        run_files.clicked.connect(lambda: self._select_page(5))
        actions.addWidget(run_files)
        run_flow = QPushButton("Flow/IPFIX")
        run_flow.clicked.connect(lambda: self._select_page(6))
        actions.addWidget(run_flow)
        run_ntp = QPushButton("NTP 검증")
        run_ntp.clicked.connect(lambda: self._select_page(7))
        actions.addWidget(run_ntp)
        run_radius = QPushButton("RADIUS AAA")
        run_radius.clicked.connect(lambda: self._select_page(8))
        actions.addWidget(run_radius)
        run_tacacs = QPushButton("TACACS+ AAA")
        run_tacacs.clicked.connect(lambda: self._select_page(9))
        actions.addWidget(run_tacacs)
        run_nms = QPushButton("NMS 관찰")
        run_nms.clicked.connect(lambda: self._select_page(10))
        actions.addWidget(run_nms)
        run_netconf = QPushButton("NETCONF 실행")
        run_netconf.clicked.connect(lambda: self._select_page(11))
        actions.addWidget(run_netconf)
        actions.addStretch(1)
        layout.addLayout(actions)
        layout.addStretch(1)
        return page

    def _devices_page(self) -> QWidget:
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("프로젝트 및 네트워크 장비"))

        project_group = QGroupBox("새 프로젝트")
        project_form = QFormLayout(project_group)
        self.project_name = QLineEdit()
        self.project_name.setPlaceholderText("예: 사내 테스트 랩")
        self.project_owner = QLineEdit("local-user")
        self.project_timezone = QLineEdit("Asia/Seoul")
        self.create_project_button = QPushButton("프로젝트 생성")
        self.create_project_button.clicked.connect(self._create_project)
        project_form.addRow("이름", self.project_name)
        project_form.addRow("소유자", self.project_owner)
        project_form.addRow("시간대", self.project_timezone)
        project_form.addRow("", self.create_project_button)
        layout.addWidget(project_group)

        import_group = QGroupBox("장비 Inventory 가져오기")
        import_layout = QVBoxLayout(import_group)
        import_toolbar = QGridLayout()
        self.inventory_import_project = QComboBox()
        self.inventory_import_project.currentIndexChanged.connect(
            self._clear_inventory_import_preview
        )
        import_toolbar.addWidget(QLabel("프로젝트"), 0, 0)
        import_toolbar.addWidget(self.inventory_import_project, 0, 1)
        self.inventory_import_format = QComboBox()
        self.inventory_import_format.addItem("JSON", "json")
        self.inventory_import_format.addItem("CSV", "csv")
        self.inventory_import_format.currentIndexChanged.connect(
            self._clear_inventory_import_preview
        )
        import_toolbar.addWidget(QLabel("형식"), 0, 2)
        import_toolbar.addWidget(self.inventory_import_format, 0, 3)
        self.inventory_import_path = QLineEdit()
        self.inventory_import_path.setReadOnly(True)
        self.inventory_import_path.setPlaceholderText("JSON 또는 CSV 파일을 선택하세요")
        import_toolbar.addWidget(self.inventory_import_path, 1, 0, 1, 3)
        choose_import = QPushButton("파일 선택")
        choose_import.clicked.connect(self._choose_inventory_import_file)
        import_toolbar.addWidget(choose_import, 1, 3)
        import_toolbar.setColumnStretch(1, 1)
        import_layout.addLayout(import_toolbar)
        self.inventory_import_content = QPlainTextEdit()
        self.inventory_import_content.setPlaceholderText(
            "파일을 선택하거나 JSON/CSV 내용을 붙여 넣으세요. 미리보기 전에는 저장되지 않습니다."
        )
        self.inventory_import_content.setMaximumHeight(150)
        self.inventory_import_content.textChanged.connect(self._clear_inventory_import_preview)
        _monospace(self.inventory_import_content)
        import_layout.addWidget(self.inventory_import_content)
        import_actions = QHBoxLayout()
        self.inventory_import_preview_button = QPushButton("변경 미리보기")
        self.inventory_import_preview_button.clicked.connect(self._preview_inventory_import)
        import_actions.addWidget(self.inventory_import_preview_button)
        self.inventory_import_commit_button = QPushButton("미리보기대로 원자적 적용")
        self.inventory_import_commit_button.setEnabled(False)
        self.inventory_import_commit_button.clicked.connect(self._commit_inventory_import)
        import_actions.addWidget(self.inventory_import_commit_button)
        import_actions.addStretch(1)
        import_layout.addLayout(import_actions)
        self.inventory_import_summary = QLabel(
            "Dry-run이 CREATE / UPDATE / UNCHANGED를 계산한 뒤에만 적용할 수 있습니다."
        )
        self.inventory_import_summary.setWordWrap(True)
        import_layout.addWidget(self.inventory_import_summary)
        self.inventory_import_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.inventory_import_splitter.setChildrenCollapsible(False)
        self.inventory_import_table = QTableWidget(0, 5)
        self.inventory_import_table.setHorizontalHeaderLabels(
            ["작업", "장비", "관리 주소", "제조사 / 제품", "Endpoint"]
        )
        self.inventory_import_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.inventory_import_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.inventory_import_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.inventory_import_table.currentCellChanged.connect(
            self._inventory_import_operation_selected
        )
        self.inventory_import_splitter.addWidget(self.inventory_import_table)
        self.inventory_import_detail = QPlainTextEdit()
        self.inventory_import_detail.setReadOnly(True)
        self.inventory_import_detail.setPlaceholderText(
            "미리보기 작업을 선택하면 before / after 원문이 표시됩니다."
        )
        _monospace(self.inventory_import_detail)
        self.inventory_import_splitter.addWidget(self.inventory_import_detail)
        self.inventory_import_splitter.setStretchFactor(0, 2)
        self.inventory_import_splitter.setStretchFactor(1, 1)
        self.inventory_import_splitter.setMinimumHeight(230)
        import_layout.addWidget(self.inventory_import_splitter)
        layout.addWidget(import_group)

        target_group = QGroupBox("NETCONF 대상 등록")
        target_form = QFormLayout(target_group)
        self.device_project = QComboBox()
        self.device_name = QLineEdit()
        self.device_name.setPlaceholderText("예: lab-router-01")
        self.device_host = QLineEdit()
        self.device_host.setPlaceholderText("IPv4, IPv6 또는 DNS 이름")
        self.device_vendor = QLineEdit()
        self.device_vendor.setPlaceholderText("예: Nokia")
        self.device_product = QLineEdit()
        self.device_product.setPlaceholderText("예: 7750 SR")
        self.device_username = QLineEdit()
        self.device_password = QLineEdit()
        self.device_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.device_timeout = QSpinBox()
        self.device_timeout.setRange(1000, 120000)
        self.device_timeout.setSingleStep(1000)
        self.device_timeout.setValue(15000)
        self.create_target_button = QPushButton("NETCONF 대상 저장")
        self.create_target_button.clicked.connect(self._create_target)
        for label, widget in (
            ("프로젝트", self.device_project),
            ("장비 이름", self.device_name),
            ("관리 주소", self.device_host),
            ("제조사", self.device_vendor),
            ("제품", self.device_product),
            ("사용자 이름", self.device_username),
            ("비밀번호", self.device_password),
            ("시간 제한(ms)", self.device_timeout),
        ):
            target_form.addRow(label, widget)
        note = QLabel(
            "저장 시 인증 전에 서버 키를 확인합니다. 승인한 SHA-256 지문은 이후 연결에서 "
            "고정 검증에 사용합니다."
        )
        note.setWordWrap(True)
        target_form.addRow("보안", note)
        target_form.addRow("", self.create_target_button)
        self.device_host.textChanged.connect(self._clear_advanced_target_host_key_approval)
        layout.addWidget(target_group)

        delete_group = QGroupBox("등록 장비 관리")
        delete_layout = QHBoxLayout(delete_group)
        self.delete_device_combo = QComboBox()
        self.delete_device_combo.setPlaceholderText("삭제할 장비를 선택하세요")
        delete_layout.addWidget(self.delete_device_combo, 1)
        self.delete_device_button = QPushButton("선택 장비 삭제")
        self.delete_device_button.setEnabled(False)
        self.delete_device_button.clicked.connect(self._delete_selected_device)
        delete_layout.addWidget(self.delete_device_button)
        layout.addWidget(delete_group)
        self.device_project.currentIndexChanged.connect(
            self._device_management_project_changed
        )

        cli_group = QGroupBox("SSH / Telnet CLI 대상 등록")
        cli_form = QFormLayout(cli_group)
        self.cli_device_project = QComboBox()
        self.cli_protocol = QComboBox()
        self.cli_protocol.addItems(["SSH", "Telnet"])
        self.cli_protocol.currentTextChanged.connect(self._cli_protocol_changed)
        self.cli_device_name = QLineEdit()
        self.cli_device_name.setPlaceholderText("예: lab-router-cli")
        self.cli_device_host = QLineEdit()
        self.cli_device_host.setPlaceholderText("SSH: IP/DNS, Telnet: IP 주소")
        self.cli_device_port = QSpinBox()
        self.cli_device_port.setRange(1, 65535)
        self.cli_device_port.setValue(22)
        self.cli_device_vendor = QLineEdit()
        self.cli_device_vendor.setPlaceholderText("예: Nokia")
        self.cli_device_product = QLineEdit()
        self.cli_device_product.setPlaceholderText("예: 7750 SR")
        self.cli_device_username = QLineEdit()
        self.cli_device_password = QLineEdit()
        self.cli_device_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.cli_prompt_pattern = QLineEdit("[>#] ?$")
        self.cli_username_prompt_pattern = QLineEdit("Login: ?$")
        self.cli_password_prompt_pattern = QLineEdit("Password: ?$")
        self.cli_encoding = QComboBox()
        self.cli_encoding.addItems(["utf-8", "cp949", "euc-kr", "iso8859-1", "ascii"])
        self.cli_timeout = QSpinBox()
        self.cli_timeout.setRange(1000, 120000)
        self.cli_timeout.setSingleStep(1000)
        self.cli_timeout.setValue(15000)
        self.create_cli_target_button = QPushButton("CLI 대상 저장")
        self.create_cli_target_button.clicked.connect(self._create_cli_target)
        for label, widget in (
            ("프로젝트", self.cli_device_project),
            ("프로토콜", self.cli_protocol),
            ("장비 이름", self.cli_device_name),
            ("관리 주소", self.cli_device_host),
            ("포트", self.cli_device_port),
            ("제조사", self.cli_device_vendor),
            ("제품", self.cli_device_product),
            ("사용자 이름", self.cli_device_username),
            ("비밀번호", self.cli_device_password),
            ("Prompt 정규식", self.cli_prompt_pattern),
            ("Telnet 사용자 Prompt", self.cli_username_prompt_pattern),
            ("Telnet 비밀번호 Prompt", self.cli_password_prompt_pattern),
            ("문자 인코딩", self.cli_encoding),
            ("시간 제한(ms)", self.cli_timeout),
        ):
            cli_form.addRow(label, widget)
        cli_note = QLabel(
            "SSH는 저장 시 인증 전에 서버 키를 확인하고 승인한 SHA-256 지문을 고정합니다. "
            "Telnet은 IP 한 개로 제한된 단기 서명 정책과 실행 시 Lab 동의를 요구합니다."
        )
        cli_note.setWordWrap(True)
        cli_form.addRow("보안", cli_note)
        cli_form.addRow("", self.create_cli_target_button)
        self.cli_device_host.textChanged.connect(
            self._clear_advanced_target_host_key_approval
        )
        self.cli_device_port.valueChanged.connect(
            self._clear_advanced_target_host_key_approval
        )
        layout.addWidget(cli_group)

        snmp_group = QGroupBox("SNMP v1/v2c/v3 Lab 대상 등록")
        self.snmp_device_group = snmp_group
        snmp_form = QFormLayout(snmp_group)
        self.snmp_device_form = snmp_form
        self.snmp_device_project = QComboBox()
        self.snmp_device_name = QLineEdit()
        self.snmp_device_name.setPlaceholderText("예: local-snmp-agent")
        self.snmp_device_host = QLineEdit("127.0.0.1")
        self.snmp_device_port = QSpinBox()
        self.snmp_device_port.setRange(1, 65535)
        self.snmp_device_port.setValue(161)
        self.snmp_version = QComboBox()
        self.snmp_version.addItems(["v2c", "v1", "v3"])
        self.snmp_version.currentTextChanged.connect(self._snmp_device_version_changed)
        self.snmp_transport = QComboBox()
        self.snmp_transport.addItems(["udp", "tcp"])
        self.snmp_community = QLineEdit()
        self.snmp_community.setEchoMode(QLineEdit.EchoMode.Password)
        self.snmp_usm_user = QLineEdit()
        self.snmp_usm_user.setPlaceholderText("USM 사용자 이름")
        self.snmp_usm_auth_passphrase = QLineEdit()
        self.snmp_usm_auth_passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.snmp_usm_auth_passphrase.setPlaceholderText("8자 이상")
        self.snmp_usm_privacy_passphrase = QLineEdit()
        self.snmp_usm_privacy_passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.snmp_usm_privacy_passphrase.setPlaceholderText("8자 이상")
        self.snmp_usm_context = QLineEdit()
        self.snmp_usm_context.setPlaceholderText("선택 사항")
        self.snmp_timeout = QSpinBox()
        self.snmp_timeout.setRange(100, 30000)
        self.snmp_timeout.setSingleStep(100)
        self.snmp_timeout.setValue(2000)
        self.create_snmp_target_button = QPushButton("SNMP 대상 저장")
        self.create_snmp_target_button.clicked.connect(self._create_snmp_target)
        for label, widget in (
            ("프로젝트", self.snmp_device_project),
            ("장비 이름", self.snmp_device_name),
            ("관리 주소", self.snmp_device_host),
            ("포트", self.snmp_device_port),
            ("버전", self.snmp_version),
            ("전송", self.snmp_transport),
            ("Community", self.snmp_community),
            ("USM 사용자", self.snmp_usm_user),
            ("인증 암호", self.snmp_usm_auth_passphrase),
            ("암호화 암호", self.snmp_usm_privacy_passphrase),
            ("Context", self.snmp_usm_context),
            ("시간 제한(ms)", self.snmp_timeout),
        ):
            snmp_form.addRow(label, widget)
        snmp_note = QLabel(
            "UDP와 RFC 3430 TCP에서 실제 Lab 장비 주소를 사용할 수 있습니다. "
            "Community와 USM 암호는 Windows 사용자 암호화 Vault에만 저장됩니다."
        )
        snmp_note.setWordWrap(True)
        snmp_form.addRow("보안", snmp_note)
        snmp_form.addRow("", self.create_snmp_target_button)
        self._snmp_device_version_changed(self.snmp_version.currentText())
        layout.addWidget(snmp_group)
        layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(content)
        return scroll

    def _cli_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("SSH / Telnet 명령 세션"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.cli_project = QComboBox()
        self.cli_project.currentIndexChanged.connect(self._project_changed)
        selector.addWidget(self.cli_project, 1)
        selector.addWidget(QLabel("대상"))
        self.cli_target_combo = QComboBox()
        self.cli_target_combo.currentIndexChanged.connect(self._cli_target_changed)
        selector.addWidget(self.cli_target_combo, 2)
        self.cli_quick_target_button = QPushButton("빠른 대상 추가")
        self.cli_quick_target_button.clicked.connect(
            lambda: self._open_quick_target("ssh")
        )
        selector.addWidget(self.cli_quick_target_button)
        layout.addLayout(selector)

        self.cli_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.cli_splitter.setChildrenCollapsible(False)
        command_pane = QWidget()
        command_layout = QVBoxLayout(command_pane)
        command_layout.setContentsMargins(0, 0, 12, 0)
        form = QFormLayout()
        self.cli_channel_mode = QComboBox()
        self.cli_channel_mode.addItems(["shell", "exec"])
        form.addRow("SSH 채널", self.cli_channel_mode)
        self.cli_route_mode = QComboBox()
        self.cli_route_mode.addItem("직접 연결", "direct")
        self.cli_route_mode.addItem("1홉 Jump", "one-hop")
        self.cli_route_mode.currentIndexChanged.connect(self._cli_jump_mode_changed)
        form.addRow("연결 경로", self.cli_route_mode)
        self.cli_jump_target_combo = QComboBox()
        self.cli_jump_target_combo.currentIndexChanged.connect(
            self._invalidate_cli_jump_preflight
        )
        self.cli_jump_target_label = QLabel("Jump 대상")
        form.addRow(self.cli_jump_target_label, self.cli_jump_target_combo)
        command_layout.addLayout(form)
        self.cli_jump_preflight_label = QLabel(
            "직접 연결은 선택한 대상 endpoint로 연결합니다."
        )
        self.cli_jump_preflight_label.setWordWrap(True)
        command_layout.addWidget(self.cli_jump_preflight_label)
        self.cli_jump_approval = QCheckBox(
            "표시된 1홉 경로 승인 (직접 연결 폴백 금지)"
        )
        self.cli_jump_approval.stateChanged.connect(self._update_cli_jump_controls)
        command_layout.addWidget(self.cli_jump_approval)
        self.cli_jump_preflight_button = QPushButton("Jump 경로 사전 확인")
        self.cli_jump_preflight_button.clicked.connect(self._preflight_cli_jump)
        command_layout.addWidget(self.cli_jump_preflight_button)
        command_layout.addWidget(QLabel("명령"))
        self.cli_command = QLineEdit()
        self.cli_command.setPlaceholderText("예: show version")
        self.cli_command.returnPressed.connect(self._execute_cli)
        _monospace(self.cli_command)
        command_layout.addWidget(self.cli_command)
        self.telnet_lab_opt_in = QCheckBox(
            "Telnet 대상은 테스트용 Lab 장비이며 평문 프로토콜 실행을 승인합니다."
        )
        self.telnet_lab_opt_in.hide()
        command_layout.addWidget(self.telnet_lab_opt_in)
        self.cli_execute_button = QPushButton("명령 실행")
        self.cli_execute_button.clicked.connect(self._execute_cli)
        command_layout.addWidget(self.cli_execute_button)
        self._cli_jump_mode_changed()
        command_layout.addStretch(1)
        self.cli_splitter.addWidget(command_pane)

        output_pane = QWidget()
        output_layout = QVBoxLayout(output_pane)
        output_layout.setContentsMargins(12, 0, 0, 0)
        output_layout.addWidget(QLabel("정규화된 출력"))
        self.cli_output = QPlainTextEdit()
        self.cli_output.setReadOnly(True)
        self.cli_output.setPlaceholderText("장비 응답이 여기에 표시됩니다.")
        _monospace(self.cli_output)
        output_layout.addWidget(self.cli_output, 1)
        self.cli_splitter.addWidget(output_pane)
        self.cli_splitter.setStretchFactor(0, 1)
        self.cli_splitter.setStretchFactor(1, 2)
        layout.addWidget(self.cli_splitter, 1)
        return page

    def _snmp_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("SNMP 조회 및 Lab 작업"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.snmp_project = QComboBox()
        self.snmp_project.currentIndexChanged.connect(self._project_changed)
        selector.addWidget(self.snmp_project, 1)
        selector.addWidget(QLabel("대상"))
        self.snmp_target_combo = QComboBox()
        self.snmp_target_combo.currentIndexChanged.connect(self._snmp_target_changed)
        selector.addWidget(self.snmp_target_combo, 2)
        self.snmp_quick_target_button = QPushButton("빠른 대상 추가")
        self.snmp_quick_target_button.clicked.connect(
            lambda: self._open_quick_target("snmp-v2c")
        )
        selector.addWidget(self.snmp_quick_target_button)
        self.snmp_security_label = QLabel("대상을 선택하세요")
        self.snmp_security_label.setObjectName("MutedText")
        selector.addWidget(self.snmp_security_label)
        layout.addLayout(selector)

        self.snmp_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.snmp_splitter.setChildrenCollapsible(False)
        tabs = QTabWidget()
        self.snmp_tabs = tabs

        read_tab = QWidget()
        read_layout = QVBoxLayout(read_tab)
        read_form = QFormLayout()
        self.snmp_read_operation = QComboBox()
        self.snmp_read_operation.addItems(["GET", "GETNEXT", "GETBULK", "WALK"])
        self.snmp_max_repetitions = QSpinBox()
        self.snmp_max_repetitions.setRange(1, 100)
        self.snmp_max_repetitions.setValue(10)
        read_form.addRow("작업", self.snmp_read_operation)
        read_form.addRow("Bulk 반복", self.snmp_max_repetitions)
        self.snmp_read_example = QComboBox()
        self.snmp_read_example.addItem("직접 입력", "custom")
        self.snmp_read_example.addItem("장비 기본 정보 묶음", "system-summary")
        self.snmp_read_example.addItem("장비 설명 (sysDescr)", "system-description")
        self.snmp_read_example.addItem("가동 시간 (sysUpTime)", "system-uptime")
        self.snmp_read_example.addItem("장비 이름 (sysName)", "system-name")
        self.snmp_read_example.addItem("인터페이스 이름 목록", "interface-names")
        self.snmp_read_example.addItem("인터페이스 설정 상태", "interface-admin-status")
        self.snmp_read_example.addItem("인터페이스 동작 상태", "interface-oper-status")
        self.snmp_read_example.addItem("인터페이스 설명", "interface-aliases")
        self.snmp_read_example.addItem("인터페이스 수신 바이트", "interface-in-octets")
        self.snmp_read_example.currentIndexChanged.connect(self._apply_snmp_read_example)
        read_form.addRow("테스트 예제", self.snmp_read_example)
        read_layout.addLayout(read_form)
        self.snmp_example_note = QLabel(
            "OID를 직접 입력하거나 테스트 예제를 선택하면 작업과 OID를 자동으로 설정합니다."
        )
        self.snmp_example_note.setObjectName("MutedText")
        self.snmp_example_note.setWordWrap(True)
        read_layout.addWidget(self.snmp_example_note)
        read_layout.addWidget(QLabel("OID (한 줄에 하나 또는 쉼표로 구분)"))
        self.snmp_oids = QPlainTextEdit("1.3.6.1.2.1.1.1.0")
        self.snmp_oids.setPlaceholderText("예: 1.3.6.1.2.1.1.1.0")
        _monospace(self.snmp_oids)
        self.snmp_oids.textChanged.connect(self._snmp_oids_edited)
        self.snmp_read_operation.currentTextChanged.connect(
            self._snmp_read_operation_changed
        )
        self._snmp_read_operation_changed(self.snmp_read_operation.currentText())
        read_layout.addWidget(self.snmp_oids, 1)
        self.snmp_read_button = QPushButton("SNMP 조회 실행")
        self.snmp_read_button.clicked.connect(self._execute_snmp_read)
        read_layout.addWidget(self.snmp_read_button)
        tabs.addTab(read_tab, "조회 / Walk")

        set_tab = QWidget()
        set_layout = QVBoxLayout(set_tab)
        set_form = QFormLayout()
        self.snmp_set_oid = QLineEdit()
        self.snmp_set_oid.setPlaceholderText("예: 1.3.6.1.4.1.55555.1.0")
        self.snmp_set_type = QComboBox()
        self.snmp_set_type.addItems(
            [
                "INTEGER",
                "OCTET_STRING",
                "OBJECT_IDENTIFIER",
                "COUNTER32",
                "GAUGE32",
                "TIME_TICKS",
                "COUNTER64",
            ]
        )
        self.snmp_set_value = QLineEdit()
        self.snmp_set_value.setPlaceholderText("설정할 값")
        set_form.addRow("OID", self.snmp_set_oid)
        set_form.addRow("값 형식", self.snmp_set_type)
        set_form.addRow("값", self.snmp_set_value)
        set_layout.addLayout(set_form)
        self.snmp_preflight_label = QLabel("사전 확인을 실행해야 SET을 승인할 수 있습니다.")
        self.snmp_preflight_label.setWordWrap(True)
        set_layout.addWidget(self.snmp_preflight_label)
        self.snmp_lab_opt_in = QCheckBox(
            "선택한 Lab 장비에 대한 1회 SET과 필요 시 원상복구를 승인합니다."
        )
        self.snmp_lab_opt_in.stateChanged.connect(self._update_snmp_set_enabled)
        set_layout.addWidget(self.snmp_lab_opt_in)
        set_actions = QHBoxLayout()
        self.snmp_preflight_button = QPushButton("SET 사전 확인")
        self.snmp_preflight_button.clicked.connect(self._preflight_snmp_set)
        set_actions.addWidget(self.snmp_preflight_button)
        self.snmp_set_button = QPushButton("안전한 SET 실행")
        self.snmp_set_button.setEnabled(False)
        self.snmp_set_button.clicked.connect(self._execute_snmp_set)
        set_actions.addWidget(self.snmp_set_button)
        set_layout.addLayout(set_actions)
        set_layout.addStretch(1)
        for widget in (self.snmp_set_oid, self.snmp_set_value):
            widget.textChanged.connect(self._clear_snmp_preflight)
        self.snmp_set_type.currentTextChanged.connect(self._clear_snmp_preflight)
        tabs.addTab(set_tab, "안전한 SET")

        agent_tab = QWidget()
        agent_layout = QVBoxLayout(agent_tab)
        agent_layout.setSpacing(8)
        agent_form = QFormLayout()
        self.snmp_agent_input_mode = QComboBox()
        self.snmp_agent_input_mode.addItem("Fixture JSON", "fixture")
        self.snmp_agent_input_mode.addItem("승인된 MIB import", "mib_import")
        self.snmp_agent_input_mode.currentIndexChanged.connect(
            self._snmp_agent_input_changed
        )
        self.snmp_agent_restart_policy = QComboBox()
        self.snmp_agent_restart_policy.addItems(["reset", "persist"])
        self.snmp_agent_lease = QSpinBox()
        self.snmp_agent_lease.setRange(10, 3600)
        self.snmp_agent_lease.setValue(300)
        self.snmp_agent_lease.setSuffix("초")
        agent_form.addRow("Agent 입력", self.snmp_agent_input_mode)
        agent_form.addRow("재시작 상태", self.snmp_agent_restart_policy)
        agent_form.addRow("실행 lease", self.snmp_agent_lease)
        agent_layout.addLayout(agent_form)

        self.snmp_agent_input_stack = QStackedWidget()
        fixture_page = QWidget()
        fixture_layout = QVBoxLayout(fixture_page)
        fixture_layout.setContentsMargins(0, 0, 0, 0)
        fixture_layout.addWidget(QLabel("Agent fixture JSON"))
        self.snmp_agent_fixture = QPlainTextEdit(
            json.dumps(
                {
                    "entries": {
                        "1.3.6.1.4.1.55555.1.0": {
                            "type": "INTEGER",
                            "value": 1,
                            "writable": True,
                        },
                        "1.3.6.1.2.1.1.1.0": {
                            "type": "OCTET_STRING",
                            "value": "NetVerify local SNMP agent",
                            "writable": False,
                        },
                    }
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        self.snmp_agent_fixture.setPlaceholderText(
            "entries에 OID별 type, value, writable과 선택적인 legacy fixture를 입력하세요."
        )
        _monospace(self.snmp_agent_fixture)
        fixture_layout.addWidget(self.snmp_agent_fixture, 1)
        self.snmp_agent_input_stack.addWidget(fixture_page)

        mib_page = QWidget()
        mib_layout = QVBoxLayout(mib_page)
        mib_layout.setContentsMargins(0, 0, 0, 0)
        mib_select = QHBoxLayout()
        self.snmp_mib_import_combo = QComboBox()
        self.snmp_mib_import_combo.currentIndexChanged.connect(
            self._snmp_mib_import_selected
        )
        self.snmp_mib_refresh_button = QPushButton("Import 목록 새로 고침")
        self.snmp_mib_refresh_button.clicked.connect(self._load_snmp_mib_imports)
        mib_select.addWidget(self.snmp_mib_import_combo, 1)
        mib_select.addWidget(self.snmp_mib_refresh_button)
        mib_layout.addLayout(mib_select)

        mib_source_default = "NETVERIFY-GUI-MIB DEFINITIONS ::= BEGIN END"
        mib_manifest_default = {
            "license": "BSD-2-Clause",
            "mib_source_sha256": hashlib.sha256(
                mib_source_default.encode("utf-8")
            ).hexdigest(),
            "module": "NETVERIFY-GUI-MIB",
            "revision": "2026-08-07",
            "schema_version": "snmp-mib-manifest/v1",
            "source": "approved-local-fixture",
            "symbols": [
                {
                    "access": "read-write",
                    "indexes": [],
                    "kind": "scalar",
                    "name": "agentScalar",
                    "oid": "1.3.6.1.4.1.55555.70.1.0",
                    "syntax": "INTEGER",
                    "textual_convention": None,
                },
                {
                    "access": "read-only",
                    "indexes": [{"name": "ifIndex", "syntax": "INTEGER"}],
                    "kind": "column",
                    "name": "agentIfName",
                    "oid": "1.3.6.1.4.1.55555.70.2.1.2",
                    "syntax": "OCTET_STRING",
                    "textual_convention": "DisplayString",
                },
            ],
        }
        mib_instances_default = {
            "instances": [
                {"symbol": "agentScalar", "type": "INTEGER", "value": 7},
                {
                    "symbol": "agentIfName",
                    "type": "OCTET_STRING",
                    "value": "uplink",
                    "indexes": [{"name": "ifIndex", "value": 3}],
                },
            ]
        }
        self.snmp_mib_editor_tabs = QTabWidget()
        self.snmp_mib_manifest = QPlainTextEdit(
            json.dumps(mib_manifest_default, ensure_ascii=False, indent=2)
        )
        self.snmp_mib_source = QPlainTextEdit(mib_source_default)
        self.snmp_mib_instances = QPlainTextEdit(
            json.dumps(mib_instances_default, ensure_ascii=False, indent=2)
        )
        for editor in (
            self.snmp_mib_manifest,
            self.snmp_mib_source,
            self.snmp_mib_instances,
        ):
            _monospace(editor)
            editor.textChanged.connect(self._clear_snmp_mib_preflight)
        self.snmp_mib_editor_tabs.addTab(self.snmp_mib_manifest, "Manifest JSON")
        self.snmp_mib_editor_tabs.addTab(self.snmp_mib_source, "MIB source")
        self.snmp_mib_editor_tabs.addTab(self.snmp_mib_instances, "Instance JSON")
        self.snmp_mib_load_file_button = QPushButton("현재 편집 탭에 UTF-8 파일 불러오기")
        self.snmp_mib_load_file_button.clicked.connect(self._load_snmp_mib_editor_file)
        mib_layout.addWidget(self.snmp_mib_load_file_button)
        mib_layout.addWidget(self.snmp_mib_editor_tabs, 1)
        self.snmp_mib_preflight_label = QLabel(
            "Manifest, source와 instance 값을 사전 확인한 뒤 import를 승인하세요."
        )
        self.snmp_mib_preflight_label.setWordWrap(True)
        mib_layout.addWidget(self.snmp_mib_preflight_label)
        self.snmp_mib_approval = QCheckBox(
            "표시된 module, hash, instance와 writable 범위를 확인하고 import를 승인합니다."
        )
        self.snmp_mib_approval.stateChanged.connect(
            self._update_snmp_mib_import_enabled
        )
        mib_layout.addWidget(self.snmp_mib_approval)
        mib_actions = QHBoxLayout()
        self.snmp_mib_preflight_button = QPushButton("MIB import 사전 확인")
        self.snmp_mib_preflight_button.clicked.connect(self._preflight_snmp_mib_import)
        self.snmp_mib_import_button = QPushButton("승인된 MIB import")
        self.snmp_mib_import_button.setEnabled(False)
        self.snmp_mib_import_button.clicked.connect(self._import_snmp_mib)
        mib_actions.addWidget(self.snmp_mib_preflight_button)
        mib_actions.addWidget(self.snmp_mib_import_button)
        mib_layout.addLayout(mib_actions)
        self.snmp_agent_input_stack.addWidget(mib_page)
        agent_layout.addWidget(self.snmp_agent_input_stack, 1)

        self.snmp_agent_lab_opt_in = QCheckBox(
            "선택 endpoint의 127.0.0.1 UDP 포트에 테스트 Agent listener를 시작합니다."
        )
        agent_layout.addWidget(self.snmp_agent_lab_opt_in)
        agent_actions = QHBoxLayout()
        self.snmp_agent_start_button = QPushButton("Agent 시작")
        self.snmp_agent_start_button.clicked.connect(self._start_snmp_agent)
        self.snmp_agent_stop_button = QPushButton("선택 Agent 중지")
        self.snmp_agent_stop_button.clicked.connect(self._stop_snmp_agent)
        self.snmp_agent_refresh_button = QPushButton("새로 고침")
        self.snmp_agent_refresh_button.clicked.connect(self._load_snmp_agents)
        agent_actions.addWidget(self.snmp_agent_start_button)
        agent_actions.addWidget(self.snmp_agent_stop_button)
        agent_actions.addWidget(self.snmp_agent_refresh_button)
        agent_layout.addLayout(agent_actions)
        self.snmp_agent_state_label = QLabel(
            "v1/v2c는 fault fixture와 reset/persist를 지원합니다. v3는 영속 engine/VACM을 사용합니다."
        )
        self.snmp_agent_state_label.setWordWrap(True)
        agent_layout.addWidget(self.snmp_agent_state_label)
        self.snmp_agent_table = QTableWidget(0, 6)
        self.snmp_agent_table.setHorizontalHeaderLabels(
            ["상태", "버전", "입력", "Listener", "요청", "응답"]
        )
        self.snmp_agent_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.snmp_agent_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.snmp_agent_table.currentCellChanged.connect(self._snmp_agent_selected)
        agent_layout.addWidget(self.snmp_agent_table, 1)
        self.snmp_agent_tab_index = tabs.addTab(agent_tab, "로컬 Agent")

        notification_tab = QWidget()
        notification_layout = QVBoxLayout(notification_tab)
        notification_layout.setSpacing(8)

        receiver_group = QGroupBox("Trap / Inform 수신기")
        receiver_form = QFormLayout(receiver_group)
        self.snmp_notification_port = QSpinBox()
        self.snmp_notification_port.setRange(0, 65535)
        self.snmp_notification_port.setSpecialValueText("자동")
        self.snmp_notification_lease = QSpinBox()
        self.snmp_notification_lease.setRange(10, 3600)
        self.snmp_notification_lease.setValue(300)
        self.snmp_notification_lease.setSuffix("초")
        self.snmp_notification_listener_combo = QComboBox()
        receiver_form.addRow("수신 포트", self.snmp_notification_port)
        receiver_form.addRow("수신 lease", self.snmp_notification_lease)
        receiver_form.addRow("실행 중", self.snmp_notification_listener_combo)
        receiver_actions = QHBoxLayout()
        self.snmp_notification_start_button = QPushButton("수신 시작")
        self.snmp_notification_start_button.clicked.connect(
            self._start_snmp_notification_receiver
        )
        self.snmp_notification_stop_button = QPushButton("수신 중지")
        self.snmp_notification_stop_button.clicked.connect(
            self._stop_snmp_notification_receiver
        )
        self.snmp_notification_refresh_button = QPushButton("새로 고침")
        self.snmp_notification_refresh_button.clicked.connect(
            self._load_snmp_notification_data
        )
        receiver_actions.addWidget(self.snmp_notification_start_button)
        receiver_actions.addWidget(self.snmp_notification_stop_button)
        receiver_actions.addWidget(self.snmp_notification_refresh_button)
        receiver_form.addRow("", receiver_actions)
        notification_layout.addWidget(receiver_group)

        send_group = QGroupBox("루프백 알림 생성")
        send_form = QFormLayout(send_group)
        self.snmp_notification_version = QComboBox()
        self.snmp_notification_version.addItems(["v2c", "v1"])
        self.snmp_notification_kind = QComboBox()
        self.snmp_notification_kind.addItems(["Trap", "Inform"])
        self.snmp_notification_version.currentTextChanged.connect(
            self._update_snmp_notification_kind
        )
        self.snmp_notification_oid = QLineEdit("1.3.6.1.4.1.55555.0.1")
        self.snmp_notification_varbind_oid = QLineEdit("1.3.6.1.4.1.55555.1.0")
        self.snmp_notification_varbind_value = QLineEdit("7")
        self.snmp_notification_count = QSpinBox()
        self.snmp_notification_count.setRange(1, 100)
        self.snmp_notification_rate = QDoubleSpinBox()
        self.snmp_notification_rate.setRange(0.1, 100.0)
        self.snmp_notification_rate.setValue(10.0)
        self.snmp_notification_rate.setSuffix("/s")
        send_form.addRow("버전", self.snmp_notification_version)
        send_form.addRow("종류", self.snmp_notification_kind)
        send_form.addRow("알림 OID", self.snmp_notification_oid)
        send_form.addRow("VarBind OID", self.snmp_notification_varbind_oid)
        send_form.addRow("INTEGER 값", self.snmp_notification_varbind_value)
        send_form.addRow("개수", self.snmp_notification_count)
        send_form.addRow("전송률", self.snmp_notification_rate)
        self.snmp_notification_lab_opt_in = QCheckBox(
            "127.0.0.1 Lab 수신과 테스트 트래픽 전송에 동의합니다."
        )
        send_form.addRow("안전 동의", self.snmp_notification_lab_opt_in)
        self.snmp_notification_send_button = QPushButton("Trap / Inform 전송")
        self.snmp_notification_send_button.clicked.connect(self._send_snmp_notification)
        send_form.addRow("", self.snmp_notification_send_button)
        notification_layout.addWidget(send_group)

        self.snmp_notification_table = QTableWidget(0, 4)
        self.snmp_notification_table.setHorizontalHeaderLabels(
            ["방향", "버전", "종류", "상태"]
        )
        self.snmp_notification_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.snmp_notification_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.snmp_notification_table.currentCellChanged.connect(
            self._snmp_notification_selected
        )
        notification_layout.addWidget(self.snmp_notification_table, 1)
        self.snmp_notification_tab_index = tabs.addTab(notification_tab, "Trap / Inform")
        self.snmp_splitter.addWidget(tabs)

        response_pane = QWidget()
        response_pane.setMinimumWidth(self.tokens.number("size", "inspector_min"))
        response_layout = QVBoxLayout(response_pane)
        response_layout.setContentsMargins(12, 0, 0, 0)
        response_layout.addWidget(QLabel("조회 결과 및 실행 정보"))
        self.snmp_response_tabs = QTabWidget()

        snmp_result_page = QWidget()
        snmp_result_layout = QVBoxLayout(snmp_result_page)
        snmp_result_layout.setContentsMargins(0, 0, 0, 0)
        self.snmp_result_summary = QLabel("SNMP 조회 결과가 여기에 표시됩니다.")
        self.snmp_result_summary.setObjectName("MutedText")
        self.snmp_result_summary.setWordWrap(True)
        snmp_result_layout.addWidget(self.snmp_result_summary)
        self.snmp_result_table = QTableWidget(0, 4)
        self.snmp_result_table.setHorizontalHeaderLabels(["이름", "값", "형식", "OID"])
        self.snmp_result_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.snmp_result_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.snmp_result_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.snmp_result_table.setAlternatingRowColors(True)
        self.snmp_result_table.setWordWrap(False)
        self.snmp_result_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.snmp_result_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.snmp_result_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )
        self.snmp_result_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        self.snmp_result_table.currentCellChanged.connect(self._snmp_result_selected)
        snmp_result_layout.addWidget(self.snmp_result_table, 2)
        snmp_result_layout.addWidget(QLabel("선택한 값 전체 보기"))
        self.snmp_result_value = QPlainTextEdit()
        self.snmp_result_value.setReadOnly(True)
        self.snmp_result_value.setPlaceholderText("결과 행을 선택하면 전체 값이 표시됩니다.")
        _monospace(self.snmp_result_value)
        snmp_result_layout.addWidget(self.snmp_result_value, 1)
        self.snmp_response_tabs.addTab(snmp_result_page, "조회 결과")

        snmp_raw_page = QWidget()
        snmp_raw_layout = QVBoxLayout(snmp_raw_page)
        snmp_raw_layout.setContentsMargins(0, 0, 0, 0)
        self.snmp_response = QPlainTextEdit()
        self.snmp_response.setReadOnly(True)
        self.snmp_response.setPlaceholderText("전체 실행 정보가 여기에 표시됩니다.")
        _monospace(self.snmp_response)
        snmp_raw_layout.addWidget(self.snmp_response, 1)
        self.snmp_response_tabs.addTab(snmp_raw_page, "원본 / 실행 정보")
        response_layout.addWidget(self.snmp_response_tabs, 1)
        self.snmp_splitter.addWidget(response_pane)
        self.snmp_splitter.setStretchFactor(0, 3)
        self.snmp_splitter.setStretchFactor(1, 2)
        layout.addWidget(self.snmp_splitter, 1)
        return page

    def _syslog_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("Syslog 수신 및 생성"))

        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.syslog_project = QComboBox()
        self.syslog_project.currentIndexChanged.connect(self._syslog_project_changed)
        selector.addWidget(self.syslog_project, 1)
        refresh = QPushButton("이벤트 새로 고침")
        refresh.clicked.connect(self._load_syslog_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        self.syslog_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.syslog_splitter.setChildrenCollapsible(False)
        controls = QTabWidget()

        listener_tab = QWidget()
        listener_layout = QVBoxLayout(listener_tab)
        listener_form = QFormLayout()
        self.syslog_transport = QComboBox()
        self.syslog_transport.addItems(["udp", "tcp", "tls"])
        self.syslog_transport.currentTextChanged.connect(self._syslog_transport_changed)
        self.syslog_port = QSpinBox()
        self.syslog_port.setRange(0, 65535)
        self.syslog_port.setSpecialValueText("자동 할당")
        self.syslog_port.setValue(514)
        self.syslog_framing = QComboBox()
        self.syslog_framing.addItems(["octet-counting", "non-transparent", "auto-bounded"])
        listener_form.addRow("전송", self.syslog_transport)
        self.syslog_bind_host = QLineEdit("127.0.0.1")
        self.syslog_bind_host.setPlaceholderText("예: 172.20.4.138 또는 0.0.0.0")
        self.syslog_allowed_sources = QLineEdit("127.0.0.1/32")
        self.syslog_allowed_sources.setPlaceholderText(
            "예: 172.100.101.172/32 또는 172.100.101.0/24"
        )
        listener_form.addRow("수신 주소", self.syslog_bind_host)
        listener_form.addRow("수신 포트", self.syslog_port)
        listener_form.addRow("허용 출발지 CIDR", self.syslog_allowed_sources)
        listener_form.addRow("TCP/TLS framing", self.syslog_framing)
        self.syslog_server_certificate = QLineEdit()
        self.syslog_server_private_key = QLineEdit()
        self.syslog_client_trust_store = QLineEdit()
        self.syslog_expected_peer = QLineEdit()
        self.syslog_expected_peer.setPlaceholderText("클라이언트 SAN identity")
        self.syslog_cipher = QLineEdit("ECDHE-RSA-AES256-GCM-SHA384")
        self.syslog_tls_listener_fields: list[QWidget] = [
            self.syslog_server_certificate,
            self.syslog_server_private_key,
            self.syslog_client_trust_store,
            self.syslog_expected_peer,
            self.syslog_cipher,
        ]
        listener_form.addRow("TLS 서버 인증서", self.syslog_server_certificate)
        listener_form.addRow("TLS 서버 개인키", self.syslog_server_private_key)
        listener_form.addRow("TLS 클라이언트 CA", self.syslog_client_trust_store)
        listener_form.addRow("TLS 예상 peer", self.syslog_expected_peer)
        listener_form.addRow("TLS cipher", self.syslog_cipher)
        listener_layout.addLayout(listener_form)
        self.syslog_external_opt_in = QCheckBox(
            "외부 장비 Syslog 수신 승인"
        )
        self.syslog_wildcard_opt_in = QCheckBox(
            "모든 인터페이스/출발지 범위 승인"
        )
        self.syslog_bind_note = QLabel(
            "루프백 수신은 로컬 테스트 전용입니다. 외부 수신은 로컬 IP와 장비 CIDR을 입력하세요."
        )
        self.syslog_bind_note.setObjectName("MutedText")
        self.syslog_bind_note.setWordWrap(True)
        listener_layout.addWidget(self.syslog_external_opt_in)
        listener_layout.addWidget(self.syslog_wildcard_opt_in)
        listener_layout.addWidget(self.syslog_bind_note)
        self.syslog_start_button = QPushButton("루프백 수신기 시작")
        self.syslog_start_button.clicked.connect(self._start_syslog_listener)
        listener_layout.addWidget(self.syslog_start_button)
        listener_layout.addWidget(QLabel("실행 중 수신기"))
        self.syslog_listener_combo = QComboBox()
        self.syslog_listener_combo.currentIndexChanged.connect(
            self._syslog_listener_selection_changed
        )
        listener_layout.addWidget(self.syslog_listener_combo)
        self.syslog_listener_status = QLabel("실행 중인 수신기가 없습니다.")
        self.syslog_listener_status.setWordWrap(True)
        listener_layout.addWidget(self.syslog_listener_status)
        self.syslog_stop_button = QPushButton("선택 수신기 중지")
        self.syslog_stop_button.clicked.connect(self._stop_syslog_listener)
        listener_layout.addWidget(self.syslog_stop_button)
        listener_layout.addStretch(1)
        controls.addTab(listener_tab, "수신기")
        self.syslog_bind_host.textChanged.connect(self._syslog_bind_scope_changed)
        self.syslog_allowed_sources.textChanged.connect(self._syslog_bind_scope_changed)
        self._syslog_bind_scope_changed()

        generator_tab = QWidget()
        generator_layout = QVBoxLayout(generator_tab)
        generator_form = QFormLayout()
        self.syslog_generator_listener = QComboBox()
        self.syslog_generator_mode = QComboBox()
        self.syslog_generator_mode.addItem("새 RFC5424 메시지", "generate")
        self.syslog_generator_mode.addItem("선택 이벤트 의미 재생", "semantic-regenerate")
        self.syslog_source_event = QLineEdit()
        self.syslog_source_event.setReadOnly(True)
        self.syslog_source_event.setPlaceholderText("오른쪽 이벤트를 선택하세요")
        self.syslog_generate_count = QSpinBox()
        self.syslog_generate_count.setRange(1, 1000)
        self.syslog_generate_count.setValue(3)
        self.syslog_generate_rate = QDoubleSpinBox()
        self.syslog_generate_rate.setRange(0.1, 1000.0)
        self.syslog_generate_rate.setValue(10.0)
        self.syslog_generate_rate.setSuffix(" msg/s")
        self.syslog_generate_seed = QSpinBox()
        self.syslog_generate_seed.setRange(0, 2_147_483_647)
        self.syslog_generate_seed.setValue(1)
        self.syslog_malformed = QComboBox()
        self.syslog_malformed.addItem("정상 메시지만", "")
        self.syslog_malformed.addItem("Invalid UTF-8", "invalid-utf8")
        self.syslog_malformed.addItem("PRI 누락", "missing-pri")
        self.syslog_malformed.addItem("제어 문자", "control-character")
        self.syslog_malformed_every = QSpinBox()
        self.syslog_malformed_every.setRange(0, 1000)
        self.syslog_malformed_every.setSpecialValueText("사용 안 함")
        generator_form.addRow("대상 수신기", self.syslog_generator_listener)
        generator_form.addRow("모드", self.syslog_generator_mode)
        generator_form.addRow("원본 이벤트", self.syslog_source_event)
        generator_form.addRow("메시지 수", self.syslog_generate_count)
        generator_form.addRow("전송률", self.syslog_generate_rate)
        generator_form.addRow("결정적 seed", self.syslog_generate_seed)
        generator_form.addRow("오류 fixture", self.syslog_malformed)
        generator_form.addRow("오류 적용 간격", self.syslog_malformed_every)
        self.syslog_client_certificate = QLineEdit()
        self.syslog_client_private_key = QLineEdit()
        self.syslog_server_trust_store = QLineEdit()
        self.syslog_tls_server_hostname = QLineEdit()
        generator_form.addRow("TLS 클라이언트 인증서", self.syslog_client_certificate)
        generator_form.addRow("TLS 클라이언트 개인키", self.syslog_client_private_key)
        generator_form.addRow("TLS 서버 CA", self.syslog_server_trust_store)
        generator_form.addRow("TLS 서버 hostname", self.syslog_tls_server_hostname)
        generator_layout.addLayout(generator_form)
        self.syslog_lab_opt_in = QCheckBox(
            "루프백 테스트 Lab에 최대 30초 동안 메시지를 전송하는 데 동의합니다."
        )
        generator_layout.addWidget(self.syslog_lab_opt_in)
        self.syslog_generate_button = QPushButton("Syslog 생성 / 재생 실행")
        self.syslog_generate_button.clicked.connect(self._generate_syslog)
        generator_layout.addWidget(self.syslog_generate_button)
        controls.addTab(generator_tab, "생성기")
        self.syslog_splitter.addWidget(controls)

        events_pane = QTabWidget()
        self.syslog_live_viewer = LiveViewerWidget(self.tokens)
        self.syslog_live_viewer.setAccessibleName("Syslog 실시간 Viewer")
        self.syslog_live_viewer.setAccessibleDescription(
            "표시를 일시정지해도 Syslog 수집과 저장은 계속됩니다."
        )
        events_pane.addTab(self.syslog_live_viewer, "실시간 Viewer")

        detail_pane = QWidget()
        events_layout = QVBoxLayout(detail_pane)
        events_layout.setContentsMargins(0, 0, 0, 0)
        self.syslog_event_summary = QLabel("수신 이벤트 0건")
        events_layout.addWidget(self.syslog_event_summary)
        self.syslog_event_table = QTableWidget(0, 7)
        self.syslog_event_table.setHorizontalHeaderLabels(
            ["수신 시각", "등급", "호스트", "앱", "형식", "메시지", "이슈"]
        )
        self.syslog_event_table.setAlternatingRowColors(True)
        self.syslog_event_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.syslog_event_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.syslog_event_table.verticalHeader().setVisible(False)
        self.syslog_event_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self.syslog_event_table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch
        )
        for column, width in enumerate((150, 45, 70, 60, 65, 195, 40)):
            self.syslog_event_table.setColumnWidth(column, width)
        self.syslog_event_table.currentCellChanged.connect(self._syslog_event_selected)
        events_layout.addWidget(self.syslog_event_table, 2)
        events_layout.addWidget(QLabel("선택 이벤트 원문 및 정규화 정보"))
        self.syslog_event_detail = QPlainTextEdit()
        self.syslog_event_detail.setReadOnly(True)
        _monospace(self.syslog_event_detail)
        events_layout.addWidget(self.syslog_event_detail, 1)
        events_pane.addTab(detail_pane, "이벤트 상세")
        self.syslog_splitter.addWidget(events_pane)
        self.syslog_splitter.setStretchFactor(0, 1)
        self.syslog_splitter.setStretchFactor(1, 2)
        self.syslog_splitter.setSizes([430, 650])
        layout.addWidget(self.syslog_splitter, 1)
        self._syslog_transport_changed()
        return page

    def _file_transfer_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("SFTP · FTP · 명시적 FTPS · TFTP 파일 전송"))

        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.file_project = QComboBox()
        self.file_project.currentIndexChanged.connect(self._load_file_transfer_data)
        selector.addWidget(self.file_project, 1)
        refresh = QPushButton("상태 새로 고침")
        refresh.clicked.connect(self._load_file_transfer_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        self.file_mode_tabs = QTabWidget()
        self.file_mode_tabs.addTab(self._sftp_explorer_tab(), "SFTP 탐색기")
        self.file_mode_tabs.addTab(self._ftp_explorer_tab(), "FTP / FTPS 탐색기")
        legacy_tab = QWidget()
        legacy_layout = QVBoxLayout(legacy_tab)
        legacy_layout.setContentsMargins(0, 0, 0, 0)
        legacy_note = QLabel(
            "TFTP는 프로토콜에 디렉터리 목록과 폴더 이동 기능이 없습니다. "
            "TFTP와 고급 FTP/FTPS 작업은 경로를 직접 입력하여 실행합니다."
        )
        legacy_note.setObjectName("MutedText")
        legacy_note.setWordWrap(True)
        legacy_layout.addWidget(legacy_note)

        self.file_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.file_splitter.setChildrenCollapsible(False)
        controls = QTabWidget()

        client_tab = QWidget()
        client_layout = QVBoxLayout(client_tab)
        client_form = QFormLayout()
        self.file_protocol = QComboBox()
        self.file_protocol.addItem("FTP", "ftp")
        self.file_protocol.addItem("명시적 FTPS (AUTH TLS)", "ftps-explicit")
        self.file_protocol.addItem("TFTP", "tftp")
        self.file_protocol.currentIndexChanged.connect(self._file_protocol_changed)
        self.file_host = QLineEdit("127.0.0.1")
        self.file_port = QSpinBox()
        self.file_port.setRange(1, 65535)
        self.file_port.setValue(21)
        self.file_operation = QComboBox()
        self.file_operation.currentIndexChanged.connect(self._file_operation_changed)
        self.file_username = QLineEdit("operator")
        self.file_password = QLineEdit()
        self.file_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.file_password.setPlaceholderText("처음 실행할 때만 입력")
        self.file_username.textChanged.connect(self._clear_file_client_credential)
        self.file_password.textChanged.connect(self._clear_file_client_credential)
        self.file_remote_path = QLineEdit()
        self.file_remote_path.setPlaceholderText("서버 파일 또는 디렉터리")
        self.file_secondary_remote_path = QLineEdit()
        self.file_secondary_remote_path.setPlaceholderText("이름 변경 대상")
        self.file_local_path = QLineEdit()
        self.file_local_path.setPlaceholderText("로컬 원본 또는 저장 경로")
        self.file_secondary_local_path = QLineEdit()
        self.file_secondary_local_path.setPlaceholderText("이어받기 최종 저장 경로")
        self.file_data_mode = QComboBox()
        self.file_data_mode.addItem("Passive (권장)", "passive")
        self.file_data_mode.addItem("Active", "active")
        self.file_transfer_mode = QComboBox()
        self.file_transfer_mode.addItem("Binary / Image", "image")
        self.file_transfer_mode.addItem("ASCII", "ascii")
        client_form.addRow("프로토콜", self.file_protocol)
        client_form.addRow("대상 IP", self.file_host)
        client_form.addRow("포트", self.file_port)
        client_form.addRow("작업", self.file_operation)
        client_form.addRow("사용자", self.file_username)
        client_form.addRow("비밀번호", self.file_password)
        client_form.addRow("원격 경로", self.file_remote_path)
        client_form.addRow("두 번째 원격 경로", self.file_secondary_remote_path)
        client_form.addRow("로컬 경로", self._file_path_row(self.file_local_path, save=False))
        client_form.addRow(
            "두 번째 로컬 경로", self._file_path_row(self.file_secondary_local_path, save=True)
        )
        client_form.addRow("데이터 연결", self.file_data_mode)
        client_form.addRow("전송 모드", self.file_transfer_mode)
        client_layout.addLayout(client_form)

        self.file_ftps_group = QGroupBox("명시적 FTPS TLS 정책")
        tls_form = QFormLayout(self.file_ftps_group)
        self.file_trust_store = QLineEdit()
        self.file_expected_identity = QLineEdit("localhost")
        self.file_ciphers = QLineEdit(
            "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,"
            "ECDHE-RSA-AES256-GCM-SHA384,ECDHE-RSA-AES128-GCM-SHA256"
        )
        self.file_certificate_pin = QLineEdit()
        self.file_client_certificate = QLineEdit()
        self.file_client_private_key = QLineEdit()
        self.file_client_key_password = QLineEdit()
        self.file_client_key_password.setEchoMode(QLineEdit.EchoMode.Password)
        tls_form.addRow("신뢰 CA", self._file_path_row(self.file_trust_store, save=False))
        tls_form.addRow("예상 서버 identity", self.file_expected_identity)
        tls_form.addRow("Cipher allowlist", self.file_ciphers)
        tls_form.addRow("인증서 SHA-256 pin", self.file_certificate_pin)
        tls_form.addRow(
            "클라이언트 인증서", self._file_path_row(self.file_client_certificate, save=False)
        )
        tls_form.addRow(
            "클라이언트 개인키", self._file_path_row(self.file_client_private_key, save=False)
        )
        tls_form.addRow("개인키 비밀번호", self.file_client_key_password)
        client_layout.addWidget(self.file_ftps_group)
        self.file_verify = QCheckBox("업로드 후 다시 내려받아 SHA-256과 크기를 검증")
        self.file_verify.setChecked(True)
        self.file_allow_overwrite = QCheckBox("기존 로컬/TFTP 대상 덮어쓰기 허용")
        self.file_lab_opt_in = QCheckBox(
            "입력한 Lab 장비에서 FTP/FTPS/TFTP 파일을 읽거나 쓰는 데 동의합니다."
        )
        client_layout.addWidget(self.file_verify)
        client_layout.addWidget(self.file_allow_overwrite)
        client_layout.addWidget(self.file_lab_opt_in)
        self.file_execute_button = QPushButton("파일 전송 실행")
        self.file_execute_button.clicked.connect(self._execute_file_transfer)
        client_layout.addWidget(self.file_execute_button)
        client_layout.addStretch(1)
        controls.addTab(client_tab, "클라이언트")

        server_tab = QWidget()
        server_layout = QVBoxLayout(server_tab)
        server_form = QFormLayout()
        self.file_server_protocol = QComboBox()
        self.file_server_protocol.addItem("FTP", "ftp")
        self.file_server_protocol.addItem("TFTP", "tftp")
        self.file_server_protocol.currentIndexChanged.connect(self._file_server_protocol_changed)
        self.file_server_root = QLineEdit()
        self.file_server_bind_host = QLineEdit("127.0.0.1")
        self.file_server_bind_host.setPlaceholderText("이 PC의 Lab NIC 주소")
        self.file_server_port = QSpinBox()
        self.file_server_port.setRange(0, 65535)
        self.file_server_port.setSpecialValueText("자동 할당")
        self.file_server_username = QLineEdit("operator")
        self.file_server_password = QLineEdit()
        self.file_server_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.file_server_password.setPlaceholderText("FTP 서버에서만 필요")
        self.file_server_username.textChanged.connect(self._clear_file_server_credential)
        self.file_server_password.textChanged.connect(self._clear_file_server_credential)
        self.file_passive_min = QSpinBox()
        self.file_passive_min.setRange(1024, 65535)
        self.file_passive_min.setValue(50000)
        self.file_passive_max = QSpinBox()
        self.file_passive_max.setRange(1024, 65535)
        self.file_passive_max.setValue(50100)
        server_form.addRow("프로토콜", self.file_server_protocol)
        server_form.addRow("수신 주소", self.file_server_bind_host)
        server_form.addRow("서버 루트", self._file_directory_row(self.file_server_root))
        server_form.addRow("수신 포트", self.file_server_port)
        server_form.addRow("FTP 사용자", self.file_server_username)
        server_form.addRow("FTP 비밀번호", self.file_server_password)
        server_form.addRow("Passive 시작 포트", self.file_passive_min)
        server_form.addRow("Passive 끝 포트", self.file_passive_max)
        server_layout.addLayout(server_form)
        self.file_server_overwrite = QCheckBox("기존 파일 덮어쓰기 허용")
        self.file_server_lab_opt_in = QCheckBox(
            "127.0.0.1 전용 평문 테스트 서버를 최대 1시간 실행하는 데 동의합니다."
        )
        server_layout.addWidget(self.file_server_overwrite)
        server_layout.addWidget(self.file_server_lab_opt_in)
        self.file_server_start_button = QPushButton("로컬 서버 시작")
        self.file_server_start_button.clicked.connect(self._start_file_server)
        server_layout.addWidget(self.file_server_start_button)
        server_layout.addWidget(QLabel("실행 중 서버"))
        self.file_server_combo = QComboBox()
        self.file_server_combo.currentIndexChanged.connect(self._file_server_selected)
        server_layout.addWidget(self.file_server_combo)
        self.file_server_status = QLabel("실행 중인 파일 전송 서버가 없습니다.")
        self.file_server_status.setWordWrap(True)
        server_layout.addWidget(self.file_server_status)
        self.file_server_stop_button = QPushButton("선택 서버 중지")
        self.file_server_stop_button.clicked.connect(self._stop_file_server)
        server_layout.addWidget(self.file_server_stop_button)
        server_layout.addStretch(1)
        controls.addTab(server_tab, "로컬 서버")
        self.file_splitter.addWidget(controls)

        history = QWidget()
        history_layout = QVBoxLayout(history)
        history_layout.setContentsMargins(12, 0, 0, 0)
        history_layout.addWidget(QLabel("전송 기록"))
        self.file_history_table = QTableWidget(0, 5)
        self.file_history_table.setHorizontalHeaderLabels(
            ["상태", "프로토콜", "작업", "대상", "소요(ms)"]
        )
        self.file_history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.file_history_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.file_history_table.setAlternatingRowColors(True)
        self.file_history_table.verticalHeader().setVisible(False)
        self.file_history_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.file_history_table.currentCellChanged.connect(self._file_receipt_selected)
        history_layout.addWidget(self.file_history_table, 1)
        history_layout.addWidget(QLabel("선택 전송 결과 / ledger / TLS 증적"))
        self.file_result = QPlainTextEdit()
        self.file_result.setReadOnly(True)
        self.file_result.setPlaceholderText("전송 결과가 여기에 표시됩니다.")
        _monospace(self.file_result)
        history_layout.addWidget(self.file_result, 1)
        self.file_splitter.addWidget(history)
        self.file_splitter.setStretchFactor(0, 1)
        self.file_splitter.setStretchFactor(1, 1)
        self.file_splitter.setSizes([540, 540])
        legacy_layout.addWidget(self.file_splitter, 1)
        self.file_mode_tabs.addTab(legacy_tab, "고급 전송 / TFTP")
        layout.addWidget(self.file_mode_tabs, 1)
        self._file_protocol_changed()
        self._file_server_protocol_changed()
        return page

    def _sftp_explorer_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        target_row = QHBoxLayout()
        target_row.addWidget(QLabel("SSH 장비"))
        self.file_sftp_target = QComboBox()
        self.file_sftp_target.currentIndexChanged.connect(self._sftp_target_changed)
        target_row.addWidget(self.file_sftp_target, 1)
        self.file_sftp_add_target = QPushButton("대상 추가")
        self.file_sftp_add_target.clicked.connect(lambda: self._open_quick_target("sftp"))
        target_row.addWidget(self.file_sftp_add_target)
        layout.addLayout(target_row)

        connection_row = QHBoxLayout()
        self.file_sftp_status = QLabel("연결할 SSH 장비를 선택하세요.")
        self.file_sftp_status.setWordWrap(True)
        connection_row.addWidget(self.file_sftp_status, 1)
        self.file_sftp_connect = QPushButton("연결")
        self.file_sftp_connect.clicked.connect(self._connect_sftp)
        connection_row.addWidget(self.file_sftp_connect)
        self.file_sftp_disconnect = QPushButton("연결 끊기")
        self.file_sftp_disconnect.clicked.connect(self._disconnect_sftp)
        connection_row.addWidget(self.file_sftp_disconnect)
        layout.addLayout(connection_row)

        navigation = QHBoxLayout()
        self.file_sftp_back = QPushButton("뒤로")
        self.file_sftp_back.clicked.connect(self._sftp_go_back)
        self.file_sftp_up = QPushButton("위로")
        self.file_sftp_up.clicked.connect(self._sftp_go_up)
        self.file_sftp_home = QPushButton("홈")
        self.file_sftp_home.clicked.connect(self._sftp_go_home)
        self.file_sftp_refresh = QPushButton("새로 고침")
        self.file_sftp_refresh.clicked.connect(self._refresh_sftp_directory)
        for button in (
            self.file_sftp_back,
            self.file_sftp_up,
            self.file_sftp_home,
            self.file_sftp_refresh,
        ):
            navigation.addWidget(button)
        navigation.addStretch(1)
        layout.addLayout(navigation)

        path_row = QHBoxLayout()
        path_row.addWidget(QLabel("경로"))
        self.file_sftp_path = QLineEdit()
        self.file_sftp_path.setPlaceholderText("연결 후 원격 경로가 표시됩니다.")
        self.file_sftp_path.returnPressed.connect(self._sftp_go_to_path)
        path_row.addWidget(self.file_sftp_path, 1)
        self.file_sftp_go = QPushButton("이동")
        self.file_sftp_go.clicked.connect(self._sftp_go_to_path)
        path_row.addWidget(self.file_sftp_go)
        layout.addLayout(path_row)

        actions = QHBoxLayout()
        self.file_sftp_upload = QPushButton("파일 선택 업로드")
        self.file_sftp_upload.clicked.connect(self._choose_sftp_upload_files)
        self.file_sftp_download = QPushButton("선택 다운로드")
        self.file_sftp_download.clicked.connect(self._download_sftp_selection)
        self.file_sftp_new_folder = QPushButton("새 폴더")
        self.file_sftp_new_folder.clicked.connect(self._create_sftp_directory)
        actions.addWidget(self.file_sftp_upload)
        actions.addWidget(self.file_sftp_download)
        actions.addWidget(self.file_sftp_new_folder)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.file_sftp_tree = _SftpBrowserTree()
        self.file_sftp_tree.setHeaderLabels(["이름", "유형", "크기", "수정한 날짜", "권한"])
        self.file_sftp_tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.file_sftp_tree.setAlternatingRowColors(True)
        self.file_sftp_tree.setRootIsDecorated(False)
        self.file_sftp_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in range(1, 5):
            self.file_sftp_tree.header().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.file_sftp_tree.itemDoubleClicked.connect(self._sftp_item_opened)
        self.file_sftp_tree.itemSelectionChanged.connect(self._sftp_selection_changed)
        self.file_sftp_tree.filesDropped.connect(self._upload_sftp_files)
        layout.addWidget(self.file_sftp_tree, 1)

        self.file_sftp_hint = QLabel(
            "Windows 탐색기에서 파일을 이 목록 또는 원하는 폴더 행으로 끌어 업로드할 수 있습니다."
        )
        self.file_sftp_hint.setObjectName("MutedText")
        self.file_sftp_hint.setWordWrap(True)
        layout.addWidget(self.file_sftp_hint)
        self._clear_sftp_directory()
        return tab

    def _ftp_explorer_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        connection = QGridLayout()
        self.file_ftp_browser_protocol = QComboBox()
        self.file_ftp_browser_protocol.addItem("FTP", "ftp")
        self.file_ftp_browser_protocol.addItem("명시적 FTPS", "ftps-explicit")
        self.file_ftp_browser_protocol.currentIndexChanged.connect(
            self._ftp_browser_protocol_changed
        )
        self.file_ftp_browser_host = QLineEdit("127.0.0.1")
        self.file_ftp_browser_port = QSpinBox()
        self.file_ftp_browser_port.setRange(1, 65535)
        self.file_ftp_browser_port.setValue(21)
        self.file_ftp_browser_username = QLineEdit("operator")
        self.file_ftp_browser_password = QLineEdit()
        self.file_ftp_browser_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.file_ftp_browser_password.setPlaceholderText("첫 연결 시 입력")
        self.file_ftp_browser_username.textChanged.connect(
            self._clear_ftp_browser_credential
        )
        self.file_ftp_browser_password.textChanged.connect(
            self._clear_ftp_browser_credential
        )
        self.file_ftp_browser_protocol_label = QLabel("프로토콜")
        self.file_ftp_browser_host_label = QLabel("대상 IP")
        self.file_ftp_browser_port_label = QLabel("포트")
        connection.addWidget(self.file_ftp_browser_protocol_label, 0, 0)
        connection.addWidget(self.file_ftp_browser_protocol, 0, 1)
        connection.addWidget(self.file_ftp_browser_host_label, 0, 2)
        connection.addWidget(self.file_ftp_browser_host, 0, 3)
        connection.addWidget(self.file_ftp_browser_port_label, 0, 4)
        connection.addWidget(self.file_ftp_browser_port, 0, 5)
        connection.addWidget(QLabel("사용자"), 1, 0)
        connection.addWidget(self.file_ftp_browser_username, 1, 1)
        connection.addWidget(QLabel("비밀번호"), 1, 2)
        connection.addWidget(self.file_ftp_browser_password, 1, 3, 1, 3)
        connection.setColumnStretch(3, 1)
        layout.addLayout(connection)

        self.file_ftp_browser_tls_group = QGroupBox("FTPS TLS 연결 정보")
        tls = QFormLayout(self.file_ftp_browser_tls_group)
        self.file_ftp_browser_ca = QLineEdit()
        self.file_ftp_browser_identity = QLineEdit("localhost")
        self.file_ftp_browser_pin = QLineEdit()
        tls.addRow("신뢰 CA", self._file_path_row(self.file_ftp_browser_ca, save=False))
        tls.addRow("예상 서버 identity", self.file_ftp_browser_identity)
        tls.addRow("인증서 SHA-256 pin", self.file_ftp_browser_pin)
        layout.addWidget(self.file_ftp_browser_tls_group)

        consent_row = QHBoxLayout()
        self.file_ftp_browser_lab = QCheckBox(
            "입력한 Lab 장비에서 FTP/FTPS 파일을 읽거나 쓰는 데 동의합니다."
        )
        consent_row.addWidget(self.file_ftp_browser_lab, 1)
        self.file_ftp_browser_connect = QPushButton("연결")
        self.file_ftp_browser_connect.clicked.connect(self._connect_ftp_browser)
        consent_row.addWidget(self.file_ftp_browser_connect)
        self.file_ftp_browser_disconnect = QPushButton("연결 끊기")
        self.file_ftp_browser_disconnect.clicked.connect(self._disconnect_ftp_browser)
        consent_row.addWidget(self.file_ftp_browser_disconnect)
        layout.addLayout(consent_row)

        self.file_ftp_browser_status = QLabel("연결 정보를 입력하고 연결을 누르세요.")
        self.file_ftp_browser_status.setWordWrap(True)
        layout.addWidget(self.file_ftp_browser_status)

        navigation = QHBoxLayout()
        self.file_ftp_browser_back = QPushButton("뒤로")
        self.file_ftp_browser_back.clicked.connect(self._ftp_browser_go_back)
        self.file_ftp_browser_up = QPushButton("위로")
        self.file_ftp_browser_up.clicked.connect(self._ftp_browser_go_up)
        self.file_ftp_browser_home = QPushButton("홈")
        self.file_ftp_browser_home.clicked.connect(self._ftp_browser_go_home)
        self.file_ftp_browser_refresh = QPushButton("새로 고침")
        self.file_ftp_browser_refresh.clicked.connect(self._refresh_ftp_browser)
        for button in (
            self.file_ftp_browser_back,
            self.file_ftp_browser_up,
            self.file_ftp_browser_home,
            self.file_ftp_browser_refresh,
        ):
            navigation.addWidget(button)
        navigation.addStretch(1)
        layout.addLayout(navigation)

        path_row = QHBoxLayout()
        path_row.addWidget(QLabel("경로"))
        self.file_ftp_browser_path = QLineEdit()
        self.file_ftp_browser_path.setPlaceholderText("연결 후 원격 경로가 표시됩니다.")
        self.file_ftp_browser_path.returnPressed.connect(self._ftp_browser_go_to_path)
        path_row.addWidget(self.file_ftp_browser_path, 1)
        self.file_ftp_browser_go = QPushButton("이동")
        self.file_ftp_browser_go.clicked.connect(self._ftp_browser_go_to_path)
        path_row.addWidget(self.file_ftp_browser_go)
        layout.addLayout(path_row)

        actions = QHBoxLayout()
        self.file_ftp_browser_upload = QPushButton("파일 선택 업로드")
        self.file_ftp_browser_upload.clicked.connect(self._choose_ftp_browser_upload)
        self.file_ftp_browser_download = QPushButton("선택 다운로드")
        self.file_ftp_browser_download.clicked.connect(self._download_ftp_browser_selection)
        self.file_ftp_browser_new_folder = QPushButton("새 폴더")
        self.file_ftp_browser_new_folder.clicked.connect(self._create_ftp_browser_directory)
        actions.addWidget(self.file_ftp_browser_upload)
        actions.addWidget(self.file_ftp_browser_download)
        actions.addWidget(self.file_ftp_browser_new_folder)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.file_ftp_browser_tree = _SftpBrowserTree()
        self.file_ftp_browser_tree.setHeaderLabels(
            ["이름", "유형", "크기", "수정한 날짜", "권한"]
        )
        self.file_ftp_browser_tree.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.file_ftp_browser_tree.setAlternatingRowColors(True)
        self.file_ftp_browser_tree.setRootIsDecorated(False)
        self.file_ftp_browser_tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        for column in range(1, 5):
            self.file_ftp_browser_tree.header().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.file_ftp_browser_tree.itemDoubleClicked.connect(
            self._ftp_browser_item_opened
        )
        self.file_ftp_browser_tree.itemSelectionChanged.connect(
            self._ftp_browser_selection_changed
        )
        self.file_ftp_browser_tree.filesDropped.connect(
            self._upload_ftp_browser_files
        )
        layout.addWidget(self.file_ftp_browser_tree, 1)

        hint = QLabel(
            "Windows 탐색기에서 파일을 이 목록 또는 원하는 폴더 행으로 끌어 업로드할 수 있습니다. "
            "FTPS 상호 TLS 인증은 고급 전송 탭을 사용하세요."
        )
        hint.setObjectName("MutedText")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self._ftp_browser_protocol_changed()
        self._clear_ftp_browser()
        return tab

    def _file_path_row(self, editor: QLineEdit, *, save: bool) -> QWidget:
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.addWidget(editor, 1)
        browse = QPushButton("찾기")
        browse.clicked.connect(lambda: self._browse_file(editor, save=save))
        row_layout.addWidget(browse)
        return row

    def _file_directory_row(self, editor: QLineEdit) -> QWidget:
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.addWidget(editor, 1)
        browse = QPushButton("찾기")
        browse.clicked.connect(lambda: self._browse_directory(editor))
        row_layout.addWidget(browse)
        return row

    def _flow_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("NetFlow / IPFIX 수집 및 검증"))

        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.flow_project = QComboBox()
        self.flow_project.currentIndexChanged.connect(self._load_flow_data)
        selector.addWidget(self.flow_project, 1)
        refresh = QPushButton("수집 상태 새로 고침")
        refresh.clicked.connect(self._load_flow_data)
        selector.addWidget(refresh)
        self.flow_clear_button = QPushButton("수신 관측 지우기")
        self.flow_clear_button.clicked.connect(self._clear_flow_observations)
        selector.addWidget(self.flow_clear_button)
        self.flow_expand_results_button = QPushButton("데이터 크게")
        self.flow_expand_results_button.clicked.connect(self._expand_flow_results)
        selector.addWidget(self.flow_expand_results_button)
        self.flow_balance_button = QPushButton("균등 보기")
        self.flow_balance_button.clicked.connect(self._balance_flow_panels)
        selector.addWidget(self.flow_balance_button)
        layout.addLayout(selector)

        self.flow_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.flow_splitter.setChildrenCollapsible(False)
        self.flow_splitter.setHandleWidth(8)
        tabs = QTabWidget()
        self.flow_tabs = tabs

        collector_tab = QWidget()
        collector_layout = QVBoxLayout(collector_tab)
        collector_form = QFormLayout()
        self.flow_protocol = QComboBox()
        self.flow_protocol.addItem("NetFlow v5", "netflow-v5")
        self.flow_protocol.addItem("NetFlow v9", "netflow-v9")
        self.flow_protocol.addItem("IPFIX", "ipfix")
        self.flow_protocol.currentIndexChanged.connect(self._flow_protocol_changed)
        self.flow_port = QSpinBox()
        self.flow_port.setRange(0, 65_535)
        self.flow_port.setSpecialValueText("자동 할당")
        self.flow_port.setValue(2055)
        self.flow_bind_host = QLineEdit("0.0.0.0")
        self.flow_bind_host.setPlaceholderText("0.0.0.0 또는 이 PC의 VPN/Lab NIC 주소")
        collector_form.addRow("프로토콜", self.flow_protocol)
        collector_form.addRow("수신 주소", self.flow_bind_host)
        collector_form.addRow("UDP 포트", self.flow_port)
        collector_layout.addLayout(collector_form)
        self.flow_collector_lab = QCheckBox(
            "선택한 로컬 NIC에서 실제 Lab 장비의 UDP Flow 수신을 승인합니다. "
            "장비 IP가 아니라 0.0.0.0 또는 이 PC의 VPN/Lab IP를 입력하세요."
        )
        collector_layout.addWidget(self.flow_collector_lab)
        self.flow_start_button = QPushButton("Flow 수집기 시작")
        self.flow_start_button.clicked.connect(self._start_flow_collector)
        collector_layout.addWidget(self.flow_start_button)
        collector_layout.addSpacing(8)
        collector_layout.addWidget(QLabel("실행 중인 수집기"))
        self.flow_collector_combo = QComboBox()
        self.flow_collector_combo.currentIndexChanged.connect(
            self._flow_collector_selection_changed
        )
        collector_layout.addWidget(self.flow_collector_combo)
        self.flow_collector_status = QLabel("실행 중인 수집기가 없습니다.")
        self.flow_collector_status.setWordWrap(True)
        collector_layout.addWidget(self.flow_collector_status)
        self.flow_stop_button = QPushButton("선택한 수집기 중지")
        self.flow_stop_button.clicked.connect(self._stop_flow_collector)
        collector_layout.addWidget(self.flow_stop_button)
        collector_layout.addStretch(1)
        tabs.addTab(collector_tab, "수집기")

        generator_tab = QWidget()
        generator_layout = QVBoxLayout(generator_tab)
        generator_form = QFormLayout()
        self.flow_generator_collector = QComboBox()
        self.flow_generator_collector.currentIndexChanged.connect(
            self._flow_generator_selection_changed
        )
        self.flow_unit_count = QSpinBox()
        self.flow_unit_count.setRange(1, 1_000)
        self.flow_unit_count.setValue(3)
        self.flow_records_per_unit = QSpinBox()
        self.flow_records_per_unit.setRange(1, 30)
        self.flow_records_per_unit.setValue(2)
        self.flow_seed = QSpinBox()
        self.flow_seed.setRange(0, 2_147_483_647)
        self.flow_seed.setValue(77)
        self.flow_initial_sequence = QSpinBox()
        self.flow_initial_sequence.setRange(0, 2_147_483_647)
        self.flow_initial_sequence.setValue(100)
        self.flow_rate = QDoubleSpinBox()
        self.flow_rate.setRange(0.1, 1_000)
        self.flow_rate.setDecimals(1)
        self.flow_rate.setValue(10)
        self.flow_rate.setSuffix(" unit/s")
        generator_form.addRow("대상 수집기", self.flow_generator_collector)
        generator_form.addRow("Wire unit 수", self.flow_unit_count)
        generator_form.addRow("단위당 레코드", self.flow_records_per_unit)
        generator_form.addRow("결정적 seed", self.flow_seed)
        generator_form.addRow("초기 sequence", self.flow_initial_sequence)
        generator_form.addRow("전송률", self.flow_rate)
        generator_layout.addLayout(generator_form)
        self.flow_include_options = QCheckBox("Options template 포함")
        self.flow_include_redefinition = QCheckBox("Template 재정의 포함")
        self.flow_include_reboot = QCheckBox("Exporter 재부팅 시나리오 포함")
        for checkbox in (
            self.flow_include_options,
            self.flow_include_redefinition,
            self.flow_include_reboot,
        ):
            generator_layout.addWidget(checkbox)
        self.flow_generator_lab = QCheckBox(
            "선택한 로컬 수집기로 테스트 fixture 전송을 승인합니다."
        )
        generator_layout.addWidget(self.flow_generator_lab)
        self.flow_generate_button = QPushButton("Fixture 생성 및 UDP 전송")
        self.flow_generate_button.clicked.connect(self._generate_flow)
        generator_layout.addWidget(self.flow_generate_button)
        generator_layout.addStretch(1)
        tabs.addTab(generator_tab, "생성기")

        pcap_tab = QWidget()
        pcap_layout = QVBoxLayout(pcap_tab)
        pcap_layout.addWidget(QLabel("PCAPNG 파일"))
        pcap_path_row = QWidget()
        pcap_path_layout = QHBoxLayout(pcap_path_row)
        pcap_path_layout.setContentsMargins(0, 0, 0, 0)
        self.flow_pcap_path = QLineEdit()
        self.flow_pcap_path.setPlaceholderText("분석할 .pcapng 파일을 선택하세요")
        pcap_path_layout.addWidget(self.flow_pcap_path, 1)
        self.flow_pcap_browse_button = QPushButton("찾기")
        self.flow_pcap_browse_button.clicked.connect(self._browse_flow_pcap)
        pcap_path_layout.addWidget(self.flow_pcap_browse_button)
        pcap_layout.addWidget(pcap_path_row)
        pcap_note = QLabel(
            "파일을 오프라인으로만 해석합니다. 네트워크 전송은 0건이며, "
            "Packet 판정과 정규화 레코드는 페이지 단위로 모두 조회할 수 있습니다."
        )
        pcap_note.setWordWrap(True)
        pcap_layout.addWidget(pcap_note)
        self.flow_pcap_analyze_button = QPushButton("PCAPNG 오프라인 분석")
        self.flow_pcap_analyze_button.clicked.connect(self._analyze_flow_pcap)
        pcap_layout.addWidget(self.flow_pcap_analyze_button)
        self.flow_pcap_control_summary = QLabel("분석 결과가 없습니다.")
        self.flow_pcap_control_summary.setWordWrap(True)
        pcap_layout.addWidget(self.flow_pcap_control_summary)
        pcap_layout.addStretch(1)
        tabs.addTab(pcap_tab, "PCAPNG 분석")
        self.flow_splitter.addWidget(tabs)

        result_tabs = QTabWidget()
        self.flow_result_tabs = result_tabs
        observations = QWidget()
        observation_layout = QVBoxLayout(observations)
        self.flow_observation_summary = QLabel("수신 관측 0건")
        observation_layout.addWidget(self.flow_observation_summary)
        self.flow_observation_table = QTableWidget(0, 7)
        self.flow_observation_table.setHorizontalHeaderLabels(
            ["수신 시각", "프로토콜", "Exporter", "Sequence", "레코드", "Template", "격리"]
        )
        self.flow_observation_table.setAlternatingRowColors(True)
        self.flow_observation_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.flow_observation_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.flow_observation_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.flow_observation_table.currentCellChanged.connect(self._flow_observation_selected)
        observation_layout.addWidget(self.flow_observation_table, 2)
        observation_layout.addWidget(QLabel("선택 패킷 상세"))
        self.flow_packet_tabs = QTabWidget()
        self.flow_packet_tree = QTreeWidget()
        self.flow_packet_tree.setHeaderLabels(["프로토콜 필드", "값"])
        self.flow_packet_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.flow_packet_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.flow_packet_tree.setAlternatingRowColors(True)
        self.flow_packet_tabs.addTab(self.flow_packet_tree, "패킷 구조")
        self.flow_packet_hex = QPlainTextEdit()
        self.flow_packet_hex.setReadOnly(True)
        self.flow_packet_hex.setPlaceholderText("원본 패킷 바이트를 Hex / ASCII로 표시합니다.")
        _monospace(self.flow_packet_hex)
        self.flow_packet_tabs.addTab(self.flow_packet_hex, "패킷 바이트")
        self.flow_observation_detail = QPlainTextEdit()
        self.flow_observation_detail.setReadOnly(True)
        self.flow_observation_detail.setPlaceholderText(
            "관측을 선택하면 header, template event, 정규화 레코드, raw SHA-256/hex가 표시됩니다."
        )
        _monospace(self.flow_observation_detail)
        self.flow_packet_tabs.addTab(self.flow_observation_detail, "정규화 JSON")
        observation_layout.addWidget(self.flow_packet_tabs, 2)
        result_tabs.addTab(observations, "실시간 관측")

        pcap_results = QWidget()
        pcap_result_layout = QVBoxLayout(pcap_results)
        self.flow_pcap_summary = QLabel("PCAPNG 파일을 분석하면 결과가 표시됩니다.")
        self.flow_pcap_summary.setWordWrap(True)
        pcap_result_layout.addWidget(self.flow_pcap_summary)
        pcap_toolbar = QHBoxLayout()
        self.flow_pcap_view = QComboBox()
        self.flow_pcap_view.addItem("정규화 레코드", "records")
        self.flow_pcap_view.addItem("Packet 판정", "packets")
        self.flow_pcap_view.currentIndexChanged.connect(self._flow_pcap_view_changed)
        pcap_toolbar.addWidget(self.flow_pcap_view, 1)
        self.flow_pcap_previous_button = QPushButton("이전")
        self.flow_pcap_previous_button.setEnabled(False)
        self.flow_pcap_previous_button.clicked.connect(self._flow_pcap_previous)
        pcap_toolbar.addWidget(self.flow_pcap_previous_button)
        self.flow_pcap_page_label = QLabel("0 / 0")
        pcap_toolbar.addWidget(self.flow_pcap_page_label)
        self.flow_pcap_next_button = QPushButton("다음")
        self.flow_pcap_next_button.setEnabled(False)
        self.flow_pcap_next_button.clicked.connect(self._flow_pcap_next)
        pcap_toolbar.addWidget(self.flow_pcap_next_button)
        pcap_result_layout.addLayout(pcap_toolbar)
        self.flow_pcap_table = QTableWidget(0, 7)
        self.flow_pcap_table.setAlternatingRowColors(True)
        self.flow_pcap_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.flow_pcap_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.flow_pcap_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.flow_pcap_table.currentCellChanged.connect(self._flow_pcap_item_selected)
        pcap_result_layout.addWidget(self.flow_pcap_table, 2)
        self.flow_pcap_detail = QPlainTextEdit()
        self.flow_pcap_detail.setReadOnly(True)
        self.flow_pcap_detail.setPlaceholderText(
            "Packet 또는 정규화 레코드를 선택하면 exact hash와 필드가 표시됩니다."
        )
        _monospace(self.flow_pcap_detail)
        pcap_result_layout.addWidget(self.flow_pcap_detail, 1)
        result_tabs.addTab(pcap_results, "PCAPNG 결과")
        self.flow_splitter.addWidget(result_tabs)
        self.flow_splitter.setStretchFactor(0, 1)
        self.flow_splitter.setStretchFactor(1, 2)
        self.flow_splitter.setSizes([360, 820])
        layout.addWidget(self.flow_splitter, 1)
        return page

    def _expand_flow_results(self) -> None:
        total = max(self.flow_splitter.width(), 900)
        self.flow_splitter.setSizes([max(240, total // 5), max(600, total * 4 // 5)])

    def _balance_flow_panels(self) -> None:
        total = max(self.flow_splitter.width(), 800)
        self.flow_splitter.setSizes([total // 2, total // 2])

    def _ntp_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("NTPv4 로컬 시각 검증"))

        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.ntp_project = QComboBox()
        self.ntp_project.currentIndexChanged.connect(self._load_ntp_data)
        selector.addWidget(self.ntp_project, 1)
        refresh = QPushButton("NTP 상태 새로 고침")
        refresh.clicked.connect(self._load_ntp_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        self.ntp_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.ntp_splitter.setChildrenCollapsible(False)
        controls = QTabWidget()

        responder_tab = QWidget()
        responder_layout = QVBoxLayout(responder_tab)
        responder_form = QFormLayout()
        self.ntp_bind_host = QLineEdit("127.0.0.1")
        self.ntp_bind_host.setPlaceholderText("이 PC의 VPN/Lab IP, 예: 172.20.4.138")
        self.ntp_client_cidrs = QLineEdit("127.0.0.0/8")
        self.ntp_client_cidrs.setPlaceholderText("허용 장비 IP/CIDR, 쉼표 구분")
        self.ntp_port = QSpinBox()
        self.ntp_port.setRange(0, 65_535)
        self.ntp_port.setSpecialValueText("자동 할당")
        self.ntp_lease = QSpinBox()
        self.ntp_lease.setRange(1, 86_400)
        self.ntp_lease.setValue(300)
        self.ntp_lease.setSuffix("초")
        self.ntp_rate_limit = QSpinBox()
        self.ntp_rate_limit.setRange(1, 10_000)
        self.ntp_rate_limit.setValue(100)
        self.ntp_rate_limit.setSuffix(" req/s")
        self.ntp_offset_ms = QDoubleSpinBox()
        self.ntp_offset_ms.setRange(-86_400_000, 86_400_000)
        self.ntp_offset_ms.setDecimals(3)
        self.ntp_offset_ms.setValue(250)
        self.ntp_offset_ms.setSuffix(" ms")
        self.ntp_drift_ppb = QSpinBox()
        self.ntp_drift_ppb.setRange(-1_000_000_000, 1_000_000_000)
        self.ntp_drift_ppb.setValue(1_000)
        self.ntp_drift_ppb.setSuffix(" ppb")
        self.ntp_jitter_ns = QSpinBox()
        self.ntp_jitter_ns.setRange(0, 1_000_000_000)
        self.ntp_jitter_ns.setValue(100_000)
        self.ntp_jitter_ns.setSuffix(" ns")
        self.ntp_jitter_seed = QSpinBox()
        self.ntp_jitter_seed.setRange(0, 2_147_483_647)
        self.ntp_jitter_seed.setValue(7)
        self.ntp_stratum = QSpinBox()
        self.ntp_stratum.setRange(1, 16)
        self.ntp_stratum.setValue(2)
        self.ntp_leap = QComboBox()
        self.ntp_leap.addItem("0 · 정상", 0)
        self.ntp_leap.addItem("1 · 마지막 분 61초", 1)
        self.ntp_leap.addItem("2 · 마지막 분 59초", 2)
        self.ntp_leap.addItem("3 · 비동기", 3)
        self.ntp_kiss_code = QLineEdit()
        self.ntp_kiss_code.setMaxLength(4)
        self.ntp_kiss_code.setPlaceholderText("선택 사항: RATE")
        self.ntp_response_delay_ms = QDoubleSpinBox()
        self.ntp_response_delay_ms.setRange(0, 60_000)
        self.ntp_response_delay_ms.setDecimals(3)
        self.ntp_response_delay_ms.setValue(1)
        self.ntp_response_delay_ms.setSuffix(" ms")
        self.ntp_drop_every = QSpinBox()
        self.ntp_drop_every.setRange(0, 100_000)
        self.ntp_drop_every.setSpecialValueText("사용 안 함")
        self.ntp_malformed_every = QSpinBox()
        self.ntp_malformed_every.setRange(0, 100_000)
        self.ntp_malformed_every.setSpecialValueText("사용 안 함")
        responder_form.addRow("수신 주소", self.ntp_bind_host)
        responder_form.addRow("허용 장비 CIDR", self.ntp_client_cidrs)
        responder_form.addRow("UDP 포트", self.ntp_port)
        responder_form.addRow("실행 lease", self.ntp_lease)
        responder_form.addRow("요청 제한", self.ntp_rate_limit)
        responder_form.addRow("가상 offset", self.ntp_offset_ms)
        responder_form.addRow("Drift", self.ntp_drift_ppb)
        responder_form.addRow("Jitter", self.ntp_jitter_ns)
        responder_form.addRow("Jitter seed", self.ntp_jitter_seed)
        responder_form.addRow("Stratum", self.ntp_stratum)
        responder_form.addRow("Leap indicator", self.ntp_leap)
        responder_form.addRow("Kiss code", self.ntp_kiss_code)
        responder_form.addRow("응답 지연", self.ntp_response_delay_ms)
        responder_form.addRow("N번째 요청 drop", self.ntp_drop_every)
        responder_form.addRow("N번째 응답 변조", self.ntp_malformed_every)
        responder_layout.addLayout(responder_form)
        self.ntp_responder_lab = QCheckBox(
            "선택한 Lab NIC와 UDP 포트의 Windows 방화벽 허용을 확인했으며 "
            "가상 시각 responder 시작을 승인합니다."
        )
        responder_layout.addWidget(self.ntp_responder_lab)
        self.ntp_start_button = QPushButton("가상 시계 responder 시작")
        self.ntp_start_button.clicked.connect(self._start_ntp_responder)
        responder_layout.addWidget(self.ntp_start_button)
        responder_layout.addWidget(QLabel("실행 중인 responder"))
        self.ntp_responder_combo = QComboBox()
        self.ntp_responder_combo.currentIndexChanged.connect(self._ntp_responder_selection_changed)
        responder_layout.addWidget(self.ntp_responder_combo)
        self.ntp_responder_status = QLabel("실행 중인 responder가 없습니다.")
        self.ntp_responder_status.setWordWrap(True)
        responder_layout.addWidget(self.ntp_responder_status)
        self.ntp_stop_button = QPushButton("선택한 responder 중지")
        self.ntp_stop_button.clicked.connect(self._stop_ntp_responder)
        responder_layout.addWidget(self.ntp_stop_button)
        responder_layout.addStretch(1)
        responder_scroll = QScrollArea()
        responder_scroll.setWidgetResizable(True)
        responder_scroll.setFrameShape(QFrame.Shape.NoFrame)
        responder_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        responder_scroll.setWidget(responder_tab)
        controls.addTab(responder_scroll, "NTP 서버")

        query_tab = QWidget()
        query_layout = QVBoxLayout(query_tab)
        query_form = QFormLayout()
        self.ntp_query_responder = QComboBox()
        self.ntp_query_responder.currentIndexChanged.connect(self._ntp_query_responder_changed)
        self.ntp_host = QLineEdit("127.0.0.1")
        self.ntp_host.setPlaceholderText("127.0.0.1")
        self.ntp_query_port = QSpinBox()
        self.ntp_query_port.setRange(1, 65_535)
        self.ntp_query_port.setValue(12_312)
        self.ntp_samples = QSpinBox()
        self.ntp_samples.setRange(1, 99)
        self.ntp_samples.setSingleStep(2)
        self.ntp_samples.setValue(3)
        self.ntp_timeout = QDoubleSpinBox()
        self.ntp_timeout.setRange(0.01, 10)
        self.ntp_timeout.setDecimals(2)
        self.ntp_timeout.setValue(0.2)
        self.ntp_timeout.setSuffix("초")
        self.ntp_retries = QSpinBox()
        self.ntp_retries.setRange(0, 5)
        self.ntp_interval = QDoubleSpinBox()
        self.ntp_interval.setRange(0, 5)
        self.ntp_interval.setDecimals(3)
        self.ntp_interval.setValue(0.02)
        self.ntp_interval.setSuffix("초")
        query_form.addRow("로컬 responder", self.ntp_query_responder)
        query_form.addRow("대상 IP", self.ntp_host)
        query_form.addRow("대상 포트", self.ntp_query_port)
        query_form.addRow("샘플 수(홀수)", self.ntp_samples)
        query_form.addRow("Timeout", self.ntp_timeout)
        query_form.addRow("재시도", self.ntp_retries)
        query_form.addRow("샘플 간격", self.ntp_interval)
        query_layout.addLayout(query_form)
        boundary = QLabel(
            "읽기 전용: 호스트 시계 discipline과 Windows Time 설정은 변경하지 않습니다."
        )
        boundary.setWordWrap(True)
        query_layout.addWidget(boundary)
        self.ntp_query_button = QPushButton("NTPv4 다중 샘플 질의")
        self.ntp_query_button.clicked.connect(self._query_ntp)
        query_layout.addWidget(self.ntp_query_button)
        query_layout.addStretch(1)
        query_scroll = QScrollArea()
        query_scroll.setWidgetResizable(True)
        query_scroll.setFrameShape(QFrame.Shape.NoFrame)
        query_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        query_scroll.setWidget(query_tab)
        controls.addTab(query_scroll, "NTP 클라이언트")
        self.ntp_controls = controls
        self.ntp_splitter.addWidget(controls)

        results = QTabWidget()
        query_result = QWidget()
        result_layout = QVBoxLayout(query_result)
        summary = QGridLayout()
        summary.addWidget(QLabel("판정"), 0, 0)
        self.ntp_result_status = QLabel("질의 전")
        summary.addWidget(self.ntp_result_status, 0, 1)
        summary.addWidget(QLabel("유효 샘플"), 1, 0)
        self.ntp_valid_samples = QLabel("-")
        summary.addWidget(self.ntp_valid_samples, 1, 1)
        summary.addWidget(QLabel("Median offset"), 2, 0)
        self.ntp_median_offset = QLabel("-")
        summary.addWidget(self.ntp_median_offset, 2, 1)
        summary.addWidget(QLabel("Median delay"), 3, 0)
        self.ntp_median_delay = QLabel("-")
        summary.addWidget(self.ntp_median_delay, 3, 1)
        summary.addWidget(QLabel("Root distance"), 4, 0)
        self.ntp_root_distance = QLabel("-")
        summary.addWidget(self.ntp_root_distance, 4, 1)
        summary.addWidget(QLabel("Acceptance tolerance"), 5, 0)
        self.ntp_tolerance = QLabel("-")
        summary.addWidget(self.ntp_tolerance, 5, 1)
        summary.setColumnStretch(2, 1)
        result_layout.addLayout(summary)
        self.ntp_sample_table = QTableWidget(0, 7)
        self.ntp_sample_table.setHorizontalHeaderLabels(
            ["상태", "Stratum", "Offset(ms)", "Delay(ms)", "Root(ms)", "시도", "응답 endpoint"]
        )
        self.ntp_sample_table.setAlternatingRowColors(True)
        self.ntp_sample_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ntp_sample_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.ntp_sample_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.ntp_sample_table.currentCellChanged.connect(self._ntp_sample_selected)
        result_layout.addWidget(self.ntp_sample_table, 2)
        result_layout.addWidget(QLabel("선택 샘플 · 고정소수점 시각 / raw wire 증적"))
        self.ntp_sample_detail = QPlainTextEdit()
        self.ntp_sample_detail.setReadOnly(True)
        self.ntp_sample_detail.setPlaceholderText(
            "질의를 실행하면 요청·응답 SHA-256, raw hex, 네 개 시각과 계산값이 표시됩니다."
        )
        _monospace(self.ntp_sample_detail)
        result_layout.addWidget(self.ntp_sample_detail, 1)
        results.addTab(query_result, "클라이언트 질의 결과")

        ledger_result = QWidget()
        ledger_layout = QVBoxLayout(ledger_result)
        self.ntp_ledger_summary = QLabel("서버 요청 기록 0건")
        ledger_layout.addWidget(self.ntp_ledger_summary)
        self.ntp_ledger_table = QTableWidget(0, 6)
        self.ntp_ledger_table.setHorizontalHeaderLabels(
            ["Sequence", "처리", "클라이언트", "요청 bytes", "응답 bytes", "사유"]
        )
        self.ntp_ledger_table.setAlternatingRowColors(True)
        self.ntp_ledger_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ntp_ledger_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.ntp_ledger_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.ntp_ledger_table.currentCellChanged.connect(self._ntp_ledger_selected)
        ledger_layout.addWidget(self.ntp_ledger_table, 2)
        self.ntp_ledger_detail = QPlainTextEdit()
        self.ntp_ledger_detail.setReadOnly(True)
        self.ntp_ledger_detail.setPlaceholderText(
            "Responder 요청을 선택하면 profile hash와 주입된 지연·jitter가 표시됩니다."
        )
        _monospace(self.ntp_ledger_detail)
        ledger_layout.addWidget(self.ntp_ledger_detail, 1)
        results.addTab(ledger_result, "서버 요청 기록")
        results.setCurrentWidget(ledger_result)
        self.ntp_results = results
        self.ntp_splitter.addWidget(results)
        self.ntp_splitter.setStretchFactor(0, 1)
        self.ntp_splitter.setStretchFactor(1, 2)
        self.ntp_splitter.setSizes([480, 700])
        layout.addWidget(self.ntp_splitter, 1)
        return page

    def _radius_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("RADIUS AAA 및 Dynamic Authorization"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.radius_project = QComboBox()
        self.radius_project.currentIndexChanged.connect(self._load_radius_data)
        selector.addWidget(self.radius_project, 1)
        refresh = QPushButton("RADIUS 상태 새로 고침")
        refresh.clicked.connect(self._load_radius_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        self.radius_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.radius_splitter.setChildrenCollapsible(False)

        controls_scroll = QScrollArea()
        controls_scroll.setWidgetResizable(True)
        controls_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        controls = QWidget()
        controls.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        controls_layout = QVBoxLayout(controls)
        controls_layout.setContentsMargins(0, 0, 8, 0)
        controls_layout.setSpacing(12)

        credential_group = QGroupBox("DPAPI 공유 비밀")
        credential_form = QFormLayout(credential_group)
        self.radius_credential_combo = QComboBox()
        self.radius_credential_label = QLineEdit("로컬 RADIUS Lab")
        self.radius_shared_secret = QLineEdit()
        self.radius_shared_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.radius_shared_secret.setPlaceholderText("서버·NAS·CoA가 함께 사용할 공유 비밀")
        self.radius_create_credential_button = QPushButton("공유 비밀 암호화 저장")
        self.radius_create_credential_button.clicked.connect(self._create_radius_credential)
        credential_form.addRow("저장된 자격증명", self.radius_credential_combo)
        credential_form.addRow("표시 이름", self.radius_credential_label)
        credential_form.addRow("공유 비밀", self.radius_shared_secret)
        credential_form.addRow("", self.radius_create_credential_button)
        controls_layout.addWidget(credential_group)

        control_tabs = QTabWidget()

        server_tab = QWidget()
        server_layout = QVBoxLayout(server_tab)
        server_form = QFormLayout()
        self.radius_server_port = QSpinBox()
        self.radius_server_port.setRange(0, 65_535)
        self.radius_server_port.setSpecialValueText("자동 할당")
        self.radius_server_bind_host = QLineEdit("127.0.0.1")
        self.radius_server_bind_host.setPlaceholderText("이 PC의 Lab NIC 주소")
        self.radius_server_client_cidr = QLineEdit("127.0.0.0/8")
        self.radius_server_client_cidr.setPlaceholderText("허용 NAS CIDR")
        self.radius_server_username = QLineEdit("alice")
        self.radius_server_password = QLineEdit("radius-lab-password")
        self.radius_server_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.radius_default_outcome = QComboBox()
        self.radius_default_outcome.addItem("Access-Accept", "accept")
        self.radius_default_outcome.addItem("Access-Reject", "reject")
        self.radius_server_lease = QSpinBox()
        self.radius_server_lease.setRange(1, 86_400)
        self.radius_server_lease.setValue(300)
        self.radius_server_lease.setSuffix("초")
        self.radius_server_rate = QDoubleSpinBox()
        self.radius_server_rate.setRange(1, 10_000)
        self.radius_server_rate.setValue(100)
        self.radius_server_rate.setSuffix(" req/s")
        self.radius_server_packets = QSpinBox()
        self.radius_server_packets.setRange(1, 100_000)
        self.radius_server_packets.setValue(1_000)
        self.radius_server_delay = QDoubleSpinBox()
        self.radius_server_delay.setRange(0, 60_000)
        self.radius_server_delay.setDecimals(1)
        self.radius_server_delay.setSuffix(" ms")
        self.radius_server_drop = QSpinBox()
        self.radius_server_drop.setRange(0, 100_000)
        self.radius_server_drop.setSpecialValueText("사용 안 함")
        for label, widget in (
            ("수신 주소", self.radius_server_bind_host),
            ("허용 NAS CIDR", self.radius_server_client_cidr),
            ("UDP 포트", self.radius_server_port),
            ("테스트 사용자", self.radius_server_username),
            ("사용자 암호", self.radius_server_password),
            ("정책 결과", self.radius_default_outcome),
            ("실행 lease", self.radius_server_lease),
            ("요청 제한", self.radius_server_rate),
            ("패킷 제한", self.radius_server_packets),
            ("응답 지연", self.radius_server_delay),
            ("N번째 요청 drop", self.radius_server_drop),
        ):
            server_form.addRow(label, widget)
        server_layout.addLayout(server_form)
        self.radius_server_lab = QCheckBox("선택한 NIC와 NAS 범위에서 RADIUS 서버 시작을 승인합니다.")
        server_layout.addWidget(self.radius_server_lab)
        self.radius_server_start_button = QPushButton("AAA 서버 시작")
        self.radius_server_start_button.clicked.connect(self._start_radius_server)
        server_layout.addWidget(self.radius_server_start_button)
        self.radius_server_combo = QComboBox()
        self.radius_server_combo.currentIndexChanged.connect(self._radius_server_selected)
        server_layout.addWidget(self.radius_server_combo)
        self.radius_server_status = QLabel("실행 중인 AAA 서버가 없습니다.")
        self.radius_server_status.setWordWrap(True)
        server_layout.addWidget(self.radius_server_status)
        self.radius_server_stop_button = QPushButton("선택한 AAA 서버 중지")
        self.radius_server_stop_button.clicked.connect(self._stop_radius_server)
        server_layout.addWidget(self.radius_server_stop_button)
        server_layout.addStretch(1)
        control_tabs.addTab(server_tab, "AAA 서버")

        nas_tab = QWidget()
        nas_layout = QVBoxLayout(nas_tab)
        nas_form = QFormLayout()
        self.radius_nas_server = QComboBox()
        self.radius_nas_server.currentIndexChanged.connect(self._radius_nas_server_selected)
        self.radius_nas_port = QSpinBox()
        self.radius_nas_port.setRange(1, 65_535)
        self.radius_nas_port.setValue(18_120)
        self.radius_nas_action = QComboBox()
        self.radius_nas_action.addItem("Access-Request", "access")
        self.radius_nas_action.addItem("Accounting-Request", "accounting")
        self.radius_nas_action.currentIndexChanged.connect(self._radius_nas_action_changed)
        self.radius_nas_username = QLineEdit("alice")
        self.radius_nas_password = QLineEdit("radius-lab-password")
        self.radius_nas_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.radius_nas_auth = QComboBox()
        self.radius_nas_auth.addItem("PAP", "pap")
        self.radius_nas_auth.addItem("CHAP", "chap")
        self.radius_accounting_event = QComboBox()
        self.radius_accounting_event.addItems(["start", "interim", "stop"])
        self.radius_session_id = QLineEdit("workbench-session-1")
        self.radius_nas_count = QSpinBox()
        self.radius_nas_count.setRange(1, 100)
        self.radius_nas_count.setValue(1)
        self.radius_nas_rate = QDoubleSpinBox()
        self.radius_nas_rate.setRange(0.1, 500)
        self.radius_nas_rate.setValue(10)
        self.radius_nas_rate.setSuffix(" req/s")
        self.radius_nas_duplicates = QSpinBox()
        self.radius_nas_duplicates.setRange(0, 16)
        self.radius_nas_timeout = QDoubleSpinBox()
        self.radius_nas_timeout.setRange(0.05, 10)
        self.radius_nas_timeout.setValue(1)
        self.radius_nas_timeout.setSuffix("초")
        self.radius_nas_seed = QSpinBox()
        self.radius_nas_seed.setRange(0, 2_147_483_647)
        self.radius_nas_seed.setValue(7)
        for label, widget in (
            ("로컬 AAA 서버", self.radius_nas_server),
            ("대상 포트", self.radius_nas_port),
            ("요청 유형", self.radius_nas_action),
            ("사용자", self.radius_nas_username),
            ("사용자 암호", self.radius_nas_password),
            ("Access 인증", self.radius_nas_auth),
            ("Accounting 이벤트", self.radius_accounting_event),
            ("세션 ID", self.radius_session_id),
            ("워크플로 수", self.radius_nas_count),
            ("전송 속도", self.radius_nas_rate),
            ("중복 요청", self.radius_nas_duplicates),
            ("Timeout", self.radius_nas_timeout),
            ("Seed", self.radius_nas_seed),
        ):
            nas_form.addRow(label, widget)
        nas_layout.addLayout(nas_form)
        self.radius_nas_lab = QCheckBox("RADIUS NAS 테스트 트래픽 전송을 승인합니다.")
        nas_layout.addWidget(self.radius_nas_lab)
        self.radius_nas_run_button = QPushButton("Access / Accounting 실행")
        self.radius_nas_run_button.clicked.connect(self._run_radius_nas)
        nas_layout.addWidget(self.radius_nas_run_button)
        nas_layout.addStretch(1)
        control_tabs.addTab(nas_tab, "NAS 생성기")

        coa_tab = QWidget()
        coa_layout = QVBoxLayout(coa_tab)
        peer_group = QGroupBox("로컬 RFC 5176 피어")
        peer_form = QFormLayout(peer_group)
        self.radius_peer_port = QSpinBox()
        self.radius_peer_port.setRange(0, 65_535)
        self.radius_peer_port.setSpecialValueText("자동 할당")
        self.radius_peer_outcome = QComboBox()
        self.radius_peer_outcome.addItem("ACK", "ack")
        self.radius_peer_outcome.addItem("NAK", "nak")
        self.radius_peer_error_cause = QSpinBox()
        self.radius_peer_error_cause.setRange(0, 2_147_483_647)
        self.radius_peer_error_cause.setValue(503)
        peer_form.addRow("UDP 포트", self.radius_peer_port)
        peer_form.addRow("응답 결과", self.radius_peer_outcome)
        peer_form.addRow("NAK Error-Cause", self.radius_peer_error_cause)
        self.radius_peer_lab = QCheckBox("로컬 CoA/Disconnect 피어 시작을 승인합니다.")
        peer_form.addRow("", self.radius_peer_lab)
        self.radius_peer_start_button = QPushButton("Dynamic Authorization 피어 시작")
        self.radius_peer_start_button.clicked.connect(self._start_radius_peer)
        peer_form.addRow("", self.radius_peer_start_button)
        self.radius_peer_combo = QComboBox()
        self.radius_peer_combo.currentIndexChanged.connect(self._radius_peer_selected)
        peer_form.addRow("실행 중인 피어", self.radius_peer_combo)
        self.radius_peer_status = QLabel("실행 중인 피어가 없습니다.")
        self.radius_peer_status.setWordWrap(True)
        peer_form.addRow("상태", self.radius_peer_status)
        self.radius_peer_stop_button = QPushButton("선택한 피어 중지")
        self.radius_peer_stop_button.clicked.connect(self._stop_radius_peer)
        peer_form.addRow("", self.radius_peer_stop_button)
        coa_layout.addWidget(peer_group)

        originator_group = QGroupBox("CoA / Disconnect 송신")
        originator_form = QFormLayout(originator_group)
        self.radius_coa_port = QSpinBox()
        self.radius_coa_port.setRange(1, 65_535)
        self.radius_coa_port.setValue(37_990)
        self.radius_coa_action = QComboBox()
        self.radius_coa_action.addItem("CoA-Request", "coa")
        self.radius_coa_action.addItem("Disconnect-Request", "disconnect")
        self.radius_coa_selector = QComboBox()
        self.radius_coa_selector.addItems(["Acct-Session-Id", "User-Name", "NAS-Identifier"])
        self.radius_coa_value = QLineEdit("workbench-session-1")
        self.radius_coa_duplicates = QSpinBox()
        self.radius_coa_duplicates.setRange(0, 16)
        self.radius_coa_replays = QSpinBox()
        self.radius_coa_replays.setRange(0, 16)
        self.radius_coa_rate = QDoubleSpinBox()
        self.radius_coa_rate.setRange(0.1, 500)
        self.radius_coa_rate.setValue(10)
        self.radius_coa_rate.setSuffix(" req/s")
        self.radius_coa_timeout = QDoubleSpinBox()
        self.radius_coa_timeout.setRange(0.05, 10)
        self.radius_coa_timeout.setValue(1)
        self.radius_coa_timeout.setSuffix("초")
        self.radius_coa_seed = QSpinBox()
        self.radius_coa_seed.setRange(0, 2_147_483_647)
        self.radius_coa_seed.setValue(9)
        for label, widget in (
            ("대상 피어 포트", self.radius_coa_port),
            ("작업", self.radius_coa_action),
            ("세션 선택 속성", self.radius_coa_selector),
            ("선택 값", self.radius_coa_value),
            ("중복 요청", self.radius_coa_duplicates),
            ("재생 요청", self.radius_coa_replays),
            ("전송 속도", self.radius_coa_rate),
            ("Timeout", self.radius_coa_timeout),
            ("Seed", self.radius_coa_seed),
        ):
            originator_form.addRow(label, widget)
        self.radius_coa_lab = QCheckBox("CoA/Disconnect 상태 변경 테스트를 승인합니다.")
        originator_form.addRow("", self.radius_coa_lab)
        self.radius_coa_run_button = QPushButton("CoA / Disconnect 실행")
        self.radius_coa_run_button.clicked.connect(self._run_radius_coa)
        originator_form.addRow("", self.radius_coa_run_button)
        coa_layout.addWidget(originator_group)
        coa_layout.addStretch(1)
        control_tabs.addTab(coa_tab, "CoA / Disconnect")

        for form in (credential_form, server_form, nas_form, peer_form, originator_form):
            form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
            form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        control_tabs.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        control_tabs.tabBar().setElideMode(Qt.TextElideMode.ElideRight)
        control_tabs.tabBar().setUsesScrollButtons(True)
        self.radius_control_tabs = control_tabs
        controls_layout.addWidget(control_tabs)
        controls_layout.addStretch(1)
        controls_scroll.setWidget(controls)
        self.radius_controls = controls_scroll
        self.radius_splitter.addWidget(controls_scroll)

        results = QTabWidget()
        receipt_tab = QWidget()
        receipt_layout = QVBoxLayout(receipt_tab)
        self.radius_result_summary = QLabel("RADIUS 실행 기록 0건")
        receipt_layout.addWidget(self.radius_result_summary)
        self.radius_receipt_table = QTableWidget(0, 6)
        self.radius_receipt_table.setHorizontalHeaderLabels(
            ["상태", "작업", "대상", "소요(ms)", "실행 시각", "증적"]
        )
        self.radius_receipt_table.setAlternatingRowColors(True)
        self.radius_receipt_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.radius_receipt_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.radius_receipt_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.radius_receipt_table.currentCellChanged.connect(self._radius_receipt_selected)
        receipt_layout.addWidget(self.radius_receipt_table, 2)
        self.radius_receipt_detail = QPlainTextEdit()
        self.radius_receipt_detail.setReadOnly(True)
        self.radius_receipt_detail.setPlaceholderText(
            "Access, Accounting, CoA 또는 Disconnect 실행 결과를 선택하세요."
        )
        _monospace(self.radius_receipt_detail)
        receipt_layout.addWidget(self.radius_receipt_detail, 1)
        results.addTab(receipt_tab, "실행 결과")

        aaa_tab = QWidget()
        aaa_layout = QVBoxLayout(aaa_tab)
        self.radius_aaa_ledger_summary = QLabel("AAA 서버 ledger 0건")
        aaa_layout.addWidget(self.radius_aaa_ledger_summary)
        self.radius_aaa_ledger_table = QTableWidget(0, 6)
        self.radius_aaa_ledger_table.setHorizontalHeaderLabels(
            ["Sequence", "Code", "처리", "결정", "사용자 hash", "사유"]
        )
        self.radius_aaa_ledger_table.setAlternatingRowColors(True)
        self.radius_aaa_ledger_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.radius_aaa_ledger_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.radius_aaa_ledger_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.radius_aaa_ledger_table.currentCellChanged.connect(self._radius_aaa_ledger_selected)
        aaa_layout.addWidget(self.radius_aaa_ledger_table, 2)
        self.radius_aaa_ledger_detail = QPlainTextEdit()
        self.radius_aaa_ledger_detail.setReadOnly(True)
        _monospace(self.radius_aaa_ledger_detail)
        aaa_layout.addWidget(self.radius_aaa_ledger_detail, 1)
        results.addTab(aaa_tab, "AAA ledger")

        coa_result_tab = QWidget()
        coa_result_layout = QVBoxLayout(coa_result_tab)
        self.radius_coa_ledger_summary = QLabel("CoA 피어 ledger 0건")
        coa_result_layout.addWidget(self.radius_coa_ledger_summary)
        self.radius_coa_ledger_table = QTableWidget(0, 5)
        self.radius_coa_ledger_table.setHorizontalHeaderLabels(
            ["Sequence", "처리", "클라이언트", "요청 bytes", "응답 bytes"]
        )
        self.radius_coa_ledger_table.setAlternatingRowColors(True)
        self.radius_coa_ledger_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.radius_coa_ledger_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.radius_coa_ledger_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.radius_coa_ledger_table.currentCellChanged.connect(self._radius_coa_ledger_selected)
        coa_result_layout.addWidget(self.radius_coa_ledger_table, 2)
        self.radius_coa_ledger_detail = QPlainTextEdit()
        self.radius_coa_ledger_detail.setReadOnly(True)
        _monospace(self.radius_coa_ledger_detail)
        coa_result_layout.addWidget(self.radius_coa_ledger_detail, 1)
        results.addTab(coa_result_tab, "CoA ledger")

        self.radius_results = results
        self.radius_splitter.addWidget(results)
        self.radius_splitter.setStretchFactor(0, 1)
        self.radius_splitter.setStretchFactor(1, 2)
        self.radius_splitter.setSizes([500, 700])
        layout.addWidget(self.radius_splitter, 1)
        self._radius_nas_action_changed()
        return page

    def _tacacs_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("TACACS+ AAA 테스트"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.tacacs_project = QComboBox()
        self.tacacs_project.currentIndexChanged.connect(self._load_tacacs_data)
        selector.addWidget(self.tacacs_project, 1)
        refresh = QPushButton("TACACS+ 상태 새로 고침")
        refresh.clicked.connect(self._load_tacacs_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        self.tacacs_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.tacacs_splitter.setChildrenCollapsible(False)

        controls_scroll = QScrollArea()
        controls_scroll.setWidgetResizable(True)
        controls_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        controls = QWidget()
        controls.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        controls_layout = QVBoxLayout(controls)
        controls_layout.setContentsMargins(0, 0, 8, 0)
        controls_layout.setSpacing(12)

        credential_group = QGroupBox("DPAPI 공유 비밀")
        credential_form = QFormLayout(credential_group)
        self.tacacs_credential_combo = QComboBox()
        self.tacacs_credential_label = QLineEdit("로컬 TACACS+ Lab")
        self.tacacs_shared_secret = QLineEdit()
        self.tacacs_shared_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.tacacs_shared_secret.setPlaceholderText("서버와 클라이언트가 함께 사용할 공유 비밀")
        self.tacacs_create_credential_button = QPushButton("공유 비밀 암호화 저장")
        self.tacacs_create_credential_button.clicked.connect(self._create_tacacs_credential)
        credential_form.addRow("저장된 자격증명", self.tacacs_credential_combo)
        credential_form.addRow("표시 이름", self.tacacs_credential_label)
        credential_form.addRow("공유 비밀", self.tacacs_shared_secret)
        credential_form.addRow("", self.tacacs_create_credential_button)
        controls_layout.addWidget(credential_group)

        control_tabs = QTabWidget()

        server_tab = QWidget()
        server_layout = QVBoxLayout(server_tab)
        server_form = QFormLayout()
        self.tacacs_server_port = QSpinBox()
        self.tacacs_server_port.setRange(0, 65_535)
        self.tacacs_server_port.setSpecialValueText("자동 할당")
        self.tacacs_server_bind_host = QLineEdit("127.0.0.1")
        self.tacacs_server_bind_host.setPlaceholderText("이 PC의 Lab NIC 주소")
        self.tacacs_server_client_cidr = QLineEdit("127.0.0.0/8")
        self.tacacs_server_client_cidr.setPlaceholderText("허용 클라이언트 CIDR")
        self.tacacs_server_username = QLineEdit("alice")
        self.tacacs_server_password = QLineEdit("tacacs-lab-password")
        self.tacacs_server_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.tacacs_server_otp = QLineEdit("otp-123")
        self.tacacs_server_otp.setEchoMode(QLineEdit.EchoMode.Password)
        self.tacacs_authorized_command = QLineEdit("show")
        self.tacacs_authorized_argument = QLineEdit("version")
        self.tacacs_server_lease = QSpinBox()
        self.tacacs_server_lease.setRange(1, 86_400)
        self.tacacs_server_lease.setValue(300)
        self.tacacs_server_lease.setSuffix("초")
        self.tacacs_server_rate = QDoubleSpinBox()
        self.tacacs_server_rate.setRange(1, 10_000)
        self.tacacs_server_rate.setValue(100)
        self.tacacs_server_rate.setSuffix(" req/s")
        self.tacacs_server_connections = QSpinBox()
        self.tacacs_server_connections.setRange(1, 1_000)
        self.tacacs_server_connections.setValue(8)
        self.tacacs_server_sessions = QSpinBox()
        self.tacacs_server_sessions.setRange(1, 1_000)
        self.tacacs_server_sessions.setValue(16)
        self.tacacs_server_idle = QDoubleSpinBox()
        self.tacacs_server_idle.setRange(0.1, 3_600)
        self.tacacs_server_idle.setValue(30)
        self.tacacs_server_idle.setSuffix("초")
        self.tacacs_server_delay = QDoubleSpinBox()
        self.tacacs_server_delay.setRange(0, 60_000)
        self.tacacs_server_delay.setDecimals(1)
        self.tacacs_server_delay.setSuffix(" ms")
        self.tacacs_server_drop = QSpinBox()
        self.tacacs_server_drop.setRange(0, 100_000)
        self.tacacs_server_drop.setSpecialValueText("사용 안 함")
        self.tacacs_server_disconnect = QSpinBox()
        self.tacacs_server_disconnect.setRange(0, 100_000)
        self.tacacs_server_disconnect.setSpecialValueText("사용 안 함")
        for label, widget in (
            ("수신 주소", self.tacacs_server_bind_host),
            ("허용 Client CIDR", self.tacacs_server_client_cidr),
            ("TCP 포트", self.tacacs_server_port),
            ("테스트 사용자", self.tacacs_server_username),
            ("사용자 비밀번호", self.tacacs_server_password),
            ("선택 OTP", self.tacacs_server_otp),
            ("허용 명령", self.tacacs_authorized_command),
            ("허용 명령 인자", self.tacacs_authorized_argument),
            ("실행 lease", self.tacacs_server_lease),
            ("요청 제한", self.tacacs_server_rate),
            ("최대 연결", self.tacacs_server_connections),
            ("연결당 세션", self.tacacs_server_sessions),
            ("유휴 Timeout", self.tacacs_server_idle),
            ("응답 지연", self.tacacs_server_delay),
            ("N번째 요청 drop", self.tacacs_server_drop),
            ("N번째 요청 연결 종료", self.tacacs_server_disconnect),
        ):
            server_form.addRow(label, widget)
        server_layout.addLayout(server_form)
        self.tacacs_server_lab = QCheckBox("선택한 NIC와 클라이언트 범위에서 TACACS+ 서버 시작을 승인합니다.")
        server_layout.addWidget(self.tacacs_server_lab)
        self.tacacs_server_start_button = QPushButton("AAA 서버 시작")
        self.tacacs_server_start_button.clicked.connect(self._start_tacacs_server)
        server_layout.addWidget(self.tacacs_server_start_button)
        self.tacacs_server_combo = QComboBox()
        self.tacacs_server_combo.currentIndexChanged.connect(self._tacacs_server_selected)
        server_layout.addWidget(self.tacacs_server_combo)
        self.tacacs_server_status = QLabel("실행 중인 TACACS+ 서버가 없습니다.")
        self.tacacs_server_status.setWordWrap(True)
        server_layout.addWidget(self.tacacs_server_status)
        self.tacacs_server_stop_button = QPushButton("선택한 AAA 서버 중지")
        self.tacacs_server_stop_button.clicked.connect(self._stop_tacacs_server)
        server_layout.addWidget(self.tacacs_server_stop_button)
        server_layout.addStretch(1)
        control_tabs.addTab(server_tab, "AAA 서버")

        generator_tab = QWidget()
        generator_layout = QVBoxLayout(generator_tab)
        generator_form = QFormLayout()
        self.tacacs_generator_server = QComboBox()
        self.tacacs_generator_server.currentIndexChanged.connect(
            self._tacacs_generator_server_selected
        )
        self.tacacs_generator_port = QSpinBox()
        self.tacacs_generator_port.setRange(1, 65_535)
        self.tacacs_generator_port.setValue(49)
        self.tacacs_action = QComboBox()
        self.tacacs_action.addItem("Authentication", "authentication")
        self.tacacs_action.addItem("Authorization", "authorization")
        self.tacacs_action.addItem("Accounting", "accounting")
        self.tacacs_action.currentIndexChanged.connect(self._tacacs_action_changed)
        self.tacacs_auth_type = QComboBox()
        self.tacacs_auth_type.addItem("ASCII", "ascii")
        self.tacacs_auth_type.addItem("PAP", "pap")
        self.tacacs_generator_username = QLineEdit("alice")
        self.tacacs_generator_password = QLineEdit("tacacs-lab-password")
        self.tacacs_generator_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.tacacs_generator_otp = QLineEdit("otp-123")
        self.tacacs_generator_otp.setEchoMode(QLineEdit.EchoMode.Password)
        self.tacacs_generator_command = QLineEdit("show")
        self.tacacs_generator_argument = QLineEdit("version")
        self.tacacs_accounting_event = QComboBox()
        self.tacacs_accounting_event.addItems(["start", "watchdog", "stop"])
        self.tacacs_task_id = QLineEdit("workbench-task-1")
        self.tacacs_generator_count = QSpinBox()
        self.tacacs_generator_count.setRange(1, 100)
        self.tacacs_generator_count.setValue(1)
        self.tacacs_generator_rate = QDoubleSpinBox()
        self.tacacs_generator_rate.setRange(0.1, 500)
        self.tacacs_generator_rate.setValue(10)
        self.tacacs_generator_rate.setSuffix(" session/s")
        self.tacacs_generator_timeout = QDoubleSpinBox()
        self.tacacs_generator_timeout.setRange(0.05, 10)
        self.tacacs_generator_timeout.setValue(1)
        self.tacacs_generator_timeout.setSuffix("초")
        self.tacacs_generator_seed = QSpinBox()
        self.tacacs_generator_seed.setRange(0, 2_147_483_647)
        self.tacacs_generator_seed.setValue(11)
        self.tacacs_single_connection = QCheckBox("single-connection 협상 사용")
        self.tacacs_single_connection.setChecked(True)
        for label, widget in (
            ("로컬 AAA 서버", self.tacacs_generator_server),
            ("대상 포트", self.tacacs_generator_port),
            ("작업", self.tacacs_action),
            ("인증 유형", self.tacacs_auth_type),
            ("사용자", self.tacacs_generator_username),
            ("사용자 비밀번호", self.tacacs_generator_password),
            ("선택 OTP", self.tacacs_generator_otp),
            ("명령", self.tacacs_generator_command),
            ("명령 인자", self.tacacs_generator_argument),
            ("Accounting 이벤트", self.tacacs_accounting_event),
            ("Task ID", self.tacacs_task_id),
            ("세션 수", self.tacacs_generator_count),
            ("전송 속도", self.tacacs_generator_rate),
            ("Timeout", self.tacacs_generator_timeout),
            ("Seed", self.tacacs_generator_seed),
            ("연결 모드", self.tacacs_single_connection),
        ):
            generator_form.addRow(label, widget)
        generator_layout.addLayout(generator_form)
        self.tacacs_generator_lab = QCheckBox("TACACS+ 테스트 세션 전송에 동의합니다.")
        generator_layout.addWidget(self.tacacs_generator_lab)
        self.tacacs_generator_run_button = QPushButton("AAA 세션 실행")
        self.tacacs_generator_run_button.clicked.connect(self._run_tacacs_generator)
        generator_layout.addWidget(self.tacacs_generator_run_button)
        generator_layout.addStretch(1)
        control_tabs.addTab(generator_tab, "세션 생성기")

        for form in (credential_form, server_form, generator_form):
            form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
            form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        control_tabs.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        control_tabs.tabBar().setElideMode(Qt.TextElideMode.ElideRight)
        control_tabs.tabBar().setUsesScrollButtons(True)
        self.tacacs_control_tabs = control_tabs
        controls_layout.addWidget(control_tabs)
        controls_layout.addStretch(1)
        controls_scroll.setWidget(controls)
        self.tacacs_controls = controls_scroll
        self.tacacs_splitter.addWidget(controls_scroll)

        results = QTabWidget()
        receipt_tab = QWidget()
        receipt_layout = QVBoxLayout(receipt_tab)
        self.tacacs_result_summary = QLabel("TACACS+ 실행 기록 0건")
        receipt_layout.addWidget(self.tacacs_result_summary)
        self.tacacs_receipt_table = QTableWidget(0, 6)
        self.tacacs_receipt_table.setHorizontalHeaderLabels(
            ["상태", "작업", "대상", "소요(ms)", "실행 시각", "증적"]
        )
        self.tacacs_receipt_table.setAlternatingRowColors(True)
        self.tacacs_receipt_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tacacs_receipt_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tacacs_receipt_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.tacacs_receipt_table.currentCellChanged.connect(self._tacacs_receipt_selected)
        receipt_layout.addWidget(self.tacacs_receipt_table, 2)
        self.tacacs_receipt_detail = QPlainTextEdit()
        self.tacacs_receipt_detail.setReadOnly(True)
        self.tacacs_receipt_detail.setPlaceholderText(
            "Authentication, Authorization 또는 Accounting 결과를 선택하세요."
        )
        _monospace(self.tacacs_receipt_detail)
        receipt_layout.addWidget(self.tacacs_receipt_detail, 1)
        results.addTab(receipt_tab, "실행 결과")

        ledger_tab = QWidget()
        ledger_layout = QVBoxLayout(ledger_tab)
        self.tacacs_ledger_summary = QLabel("TACACS+ 서버 ledger 0건")
        ledger_layout.addWidget(self.tacacs_ledger_summary)
        self.tacacs_ledger_table = QTableWidget(0, 6)
        self.tacacs_ledger_table.setHorizontalHeaderLabels(
            ["Sequence", "유형", "처리", "결정", "세션", "사유"]
        )
        self.tacacs_ledger_table.setAlternatingRowColors(True)
        self.tacacs_ledger_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tacacs_ledger_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tacacs_ledger_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.tacacs_ledger_table.currentCellChanged.connect(self._tacacs_ledger_selected)
        ledger_layout.addWidget(self.tacacs_ledger_table, 2)
        self.tacacs_ledger_detail = QPlainTextEdit()
        self.tacacs_ledger_detail.setReadOnly(True)
        _monospace(self.tacacs_ledger_detail)
        ledger_layout.addWidget(self.tacacs_ledger_detail, 1)
        results.addTab(ledger_tab, "서버 ledger")

        self.tacacs_results = results
        self.tacacs_splitter.addWidget(results)
        self.tacacs_splitter.setStretchFactor(0, 1)
        self.tacacs_splitter.setStretchFactor(1, 2)
        self.tacacs_splitter.setSizes([500, 700])
        layout.addWidget(self.tacacs_splitter, 1)
        self._tacacs_action_changed()
        return page

    def _nms_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("NMS 관찰"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.nms_project = QComboBox()
        self.nms_project.currentIndexChanged.connect(self._nms_project_changed)
        selector.addWidget(self.nms_project, 1)
        refresh = QPushButton("NMS 새로 고침")
        refresh.clicked.connect(self._load_nms_data)
        selector.addWidget(refresh)
        layout.addLayout(selector)

        tabs = QTabWidget()

        inventory_tab = QWidget()
        inventory_layout = QVBoxLayout(inventory_tab)
        inventory_toolbar = QHBoxLayout()
        self.nms_inventory_search = QLineEdit()
        self.nms_inventory_search.setPlaceholderText("장비명, 주소, 벤더, 태그 검색")
        self.nms_inventory_search.returnPressed.connect(self._search_nms_inventory)
        inventory_toolbar.addWidget(self.nms_inventory_search, 2)
        search_button = QPushButton("검색")
        search_button.clicked.connect(self._search_nms_inventory)
        inventory_toolbar.addWidget(search_button)
        reset_button = QPushButton("초기화")
        reset_button.clicked.connect(self._reset_nms_inventory_search)
        inventory_toolbar.addWidget(reset_button)
        self.nms_inventory_next_button = QPushButton("다음 200개")
        self.nms_inventory_next_button.clicked.connect(self._next_nms_inventory_page)
        inventory_toolbar.addWidget(self.nms_inventory_next_button)
        inventory_layout.addLayout(inventory_toolbar)
        field_bar = QHBoxLayout()
        field_bar.addWidget(QLabel("상세 필드"))
        self.nms_inventory_endpoints = QCheckBox("Endpoint")
        self.nms_inventory_endpoints.setChecked(True)
        self.nms_inventory_profiles = QCheckBox("Profile")
        self.nms_inventory_profiles.setChecked(True)
        self.nms_inventory_capabilities = QCheckBox("Capability")
        self.nms_inventory_capabilities.setChecked(True)
        for checkbox in (
            self.nms_inventory_endpoints,
            self.nms_inventory_profiles,
            self.nms_inventory_capabilities,
        ):
            checkbox.toggled.connect(self._search_nms_inventory)
            field_bar.addWidget(checkbox)
        field_bar.addStretch(1)
        self.nms_inventory_actions = QLabel("안전 bulk action: 없음")
        field_bar.addWidget(self.nms_inventory_actions)
        inventory_layout.addLayout(field_bar)
        self.nms_inventory_summary = QLabel("Inventory snapshot 0개")
        inventory_layout.addWidget(self.nms_inventory_summary)
        inventory_splitter = QSplitter(Qt.Orientation.Horizontal)
        inventory_splitter.setChildrenCollapsible(False)
        self.nms_inventory_table = QTableWidget(0, 6)
        self.nms_inventory_table.setHorizontalHeaderLabels(
            ["장비", "관리 주소", "벤더", "제품", "Endpoint", "태그"]
        )
        self.nms_inventory_table.setAlternatingRowColors(True)
        self.nms_inventory_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.nms_inventory_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.nms_inventory_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.nms_inventory_table.currentCellChanged.connect(self._nms_inventory_selected)
        inventory_splitter.addWidget(self.nms_inventory_table)
        self.nms_inventory_detail = QPlainTextEdit()
        self.nms_inventory_detail.setReadOnly(True)
        self.nms_inventory_detail.setPlaceholderText("장비 snapshot을 선택하세요.")
        _monospace(self.nms_inventory_detail)
        inventory_splitter.addWidget(self.nms_inventory_detail)
        inventory_splitter.setStretchFactor(0, 2)
        inventory_splitter.setStretchFactor(1, 1)
        inventory_layout.addWidget(inventory_splitter, 1)
        tabs.addTab(inventory_tab, "인벤토리")

        status_tab = QWidget()
        status_layout = QVBoxLayout(status_tab)
        status_toolbar = QHBoxLayout()
        status_toolbar.addWidget(QLabel("Stale 기준"))
        self.nms_stale_seconds = QSpinBox()
        self.nms_stale_seconds.setRange(1, 86_400)
        self.nms_stale_seconds.setValue(300)
        self.nms_stale_seconds.setSuffix("초")
        status_toolbar.addWidget(self.nms_stale_seconds)
        self.nms_status_refresh_button = QPushButton("최근 검증 영수증으로 상태 snapshot")
        self.nms_status_refresh_button.clicked.connect(self._refresh_nms_status)
        status_toolbar.addWidget(self.nms_status_refresh_button)
        status_toolbar.addStretch(1)
        status_layout.addLayout(status_toolbar)
        self.nms_status_summary = QLabel(
            "상태 snapshot이 없습니다. 24x7 polling은 V1에서 꺼져 있습니다."
        )
        self.nms_status_summary.setWordWrap(True)
        status_layout.addWidget(self.nms_status_summary)
        status_splitter = QSplitter(Qt.Orientation.Horizontal)
        status_splitter.setChildrenCollapsible(False)
        self.nms_status_table = QTableWidget(0, 7)
        self.nms_status_table.setHorizontalHeaderLabels(
            ["상태", "장비", "KPI", "값", "Source", "관측 시각", "사유"]
        )
        self.nms_status_table.setAlternatingRowColors(True)
        self.nms_status_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.nms_status_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.nms_status_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.nms_status_table.currentCellChanged.connect(self._nms_status_selected)
        status_splitter.addWidget(self.nms_status_table)
        self.nms_status_detail = QPlainTextEdit()
        self.nms_status_detail.setReadOnly(True)
        self.nms_status_detail.setPlaceholderText(
            "KPI 상태를 선택하면 profile과 audit가 표시됩니다."
        )
        _monospace(self.nms_status_detail)
        status_splitter.addWidget(self.nms_status_detail)
        status_splitter.setStretchFactor(0, 2)
        status_splitter.setStretchFactor(1, 1)
        status_layout.addWidget(status_splitter, 1)
        tabs.addTab(status_tab, "상태")

        alarm_tab = QWidget()
        alarm_layout = QVBoxLayout(alarm_tab)
        alarm_toolbar = QGridLayout()
        self.nms_alarm_sync_limit = QSpinBox()
        self.nms_alarm_sync_limit.setRange(1, 1_000)
        self.nms_alarm_sync_limit.setValue(200)
        self.nms_alarm_sync_limit.setSuffix("건")
        alarm_toolbar.addWidget(self.nms_alarm_sync_limit, 0, 0)
        self.nms_alarm_sync_button = QPushButton("Syslog 원본 알람 동기화")
        self.nms_alarm_sync_button.clicked.connect(self._sync_nms_alarms)
        alarm_toolbar.addWidget(self.nms_alarm_sync_button, 0, 1)
        self.nms_alarm_state = QComboBox()
        self.nms_alarm_state.addItem("모든 상태", "")
        self.nms_alarm_state.addItem("Active", "active")
        self.nms_alarm_state.addItem("Cleared", "cleared")
        alarm_toolbar.addWidget(self.nms_alarm_state, 1, 0)
        self.nms_alarm_severity = QComboBox()
        self.nms_alarm_severity.addItem("모든 심각도", "")
        for value in ("critical", "major", "minor", "warning", "info"):
            self.nms_alarm_severity.addItem(value.title(), value)
        alarm_toolbar.addWidget(self.nms_alarm_severity, 1, 1)
        self.nms_alarm_stale = QComboBox()
        self.nms_alarm_stale.addItem("전체 stale", "")
        self.nms_alarm_stale.addItem("Stale", "true")
        self.nms_alarm_stale.addItem("Current", "false")
        alarm_toolbar.addWidget(self.nms_alarm_stale, 1, 2)
        filter_button = QPushButton("필터 적용")
        filter_button.clicked.connect(self._load_nms_alarms)
        alarm_toolbar.addWidget(filter_button, 1, 3)
        self.nms_alarm_next_button = QPushButton("다음 200개")
        self.nms_alarm_next_button.clicked.connect(self._next_nms_alarm_page)
        alarm_toolbar.addWidget(self.nms_alarm_next_button, 1, 4)
        alarm_toolbar.setColumnStretch(5, 1)
        alarm_layout.addLayout(alarm_toolbar)
        self.nms_alarm_summary = QLabel("알람 0건 · acknowledge/assignment 기능 없음")
        alarm_layout.addWidget(self.nms_alarm_summary)
        alarm_splitter = QSplitter(Qt.Orientation.Horizontal)
        alarm_splitter.setChildrenCollapsible(False)
        self.nms_alarm_table = QTableWidget(0, 8)
        self.nms_alarm_table.setHorizontalHeaderLabels(
            ["심각도", "상태", "장비", "알람", "객체", "횟수", "최근", "Stale"]
        )
        self.nms_alarm_table.setAlternatingRowColors(True)
        self.nms_alarm_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.nms_alarm_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.nms_alarm_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.nms_alarm_table.currentCellChanged.connect(self._nms_alarm_selected)
        alarm_splitter.addWidget(self.nms_alarm_table)
        self.nms_alarm_detail = QPlainTextEdit()
        self.nms_alarm_detail.setReadOnly(True)
        self.nms_alarm_detail.setPlaceholderText(
            "알람을 선택하면 dedup·원본 hash·전이가 표시됩니다."
        )
        _monospace(self.nms_alarm_detail)
        alarm_splitter.addWidget(self.nms_alarm_detail)
        alarm_splitter.setStretchFactor(0, 2)
        alarm_splitter.setStretchFactor(1, 1)
        alarm_layout.addWidget(alarm_splitter, 1)
        tabs.addTab(alarm_tab, "알람")

        timeline_tab = QWidget()
        timeline_layout = QVBoxLayout(timeline_tab)
        timeline_toolbar = QHBoxLayout()
        self.nms_timeline_kind = QComboBox()
        self.nms_timeline_kind.addItem("모든 이벤트", "")
        for label, value in (
            ("장비 상태", "device_status"),
            ("알람", "alarm"),
            ("수집기 상태", "collector_health"),
            ("Run 작업", "run_action"),
        ):
            self.nms_timeline_kind.addItem(label, value)
        timeline_toolbar.addWidget(self.nms_timeline_kind)
        timeline_refresh = QPushButton("타임라인 새로 고침")
        timeline_refresh.clicked.connect(self._reset_nms_timeline)
        timeline_toolbar.addWidget(timeline_refresh)
        self.nms_timeline_next_button = QPushButton("다음 200개")
        self.nms_timeline_next_button.clicked.connect(self._next_nms_timeline_page)
        timeline_toolbar.addWidget(self.nms_timeline_next_button)
        timeline_toolbar.addStretch(1)
        timeline_layout.addLayout(timeline_toolbar)
        self.nms_timeline_summary = QLabel("타임라인 0건")
        timeline_layout.addWidget(self.nms_timeline_summary)
        timeline_splitter = QSplitter(Qt.Orientation.Horizontal)
        timeline_splitter.setChildrenCollapsible(False)
        self.nms_timeline_table = QTableWidget(0, 7)
        self.nms_timeline_table.setHorizontalHeaderLabels(
            ["종류", "이벤트", "장비/Run", "수신 시각", "순서 근거", "불확실", "Drill-down"]
        )
        self.nms_timeline_table.setAlternatingRowColors(True)
        self.nms_timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.nms_timeline_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.nms_timeline_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.nms_timeline_table.currentCellChanged.connect(self._nms_timeline_selected)
        timeline_splitter.addWidget(self.nms_timeline_table)
        self.nms_timeline_detail = QPlainTextEdit()
        self.nms_timeline_detail.setReadOnly(True)
        self.nms_timeline_detail.setPlaceholderText(
            "이벤트를 선택하면 clock scope, uncertainty와 원본/run 링크가 표시됩니다."
        )
        _monospace(self.nms_timeline_detail)
        timeline_splitter.addWidget(self.nms_timeline_detail)
        timeline_splitter.setStretchFactor(0, 2)
        timeline_splitter.setStretchFactor(1, 1)
        timeline_layout.addWidget(timeline_splitter, 1)
        tabs.addTab(timeline_tab, "타임라인")

        self.nms_tabs = tabs
        self.nms_splitters = (
            inventory_splitter,
            status_splitter,
            alarm_splitter,
            timeline_splitter,
        )
        layout.addWidget(tabs, 1)
        return page

    def _netconf_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("NETCONF 작업"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.netconf_project = QComboBox()
        self.netconf_project.currentIndexChanged.connect(self._project_changed)
        selector.addWidget(self.netconf_project, 1)
        selector.addWidget(QLabel("대상"))
        self.target_combo = QComboBox()
        self.target_combo.currentIndexChanged.connect(self._netconf_target_changed)
        selector.addWidget(self.target_combo, 2)
        self.netconf_quick_target_button = QPushButton("빠른 대상 추가")
        self.netconf_quick_target_button.clicked.connect(
            lambda: self._open_quick_target("netconf")
        )
        selector.addWidget(self.netconf_quick_target_button)
        layout.addLayout(selector)

        self.netconf_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.netconf_splitter.setChildrenCollapsible(False)
        tabs = QTabWidget()
        tabs.addTab(self._read_tab(), "읽기")
        tabs.addTab(self._write_tab(), "쓰기")
        tabs.addTab(self._notification_tab(), "알림 구독")
        tabs.addTab(self._yang_library_tab(), "YANG Library")
        self.netconf_tabs = tabs
        self.netconf_splitter.addWidget(tabs)
        response_pane = QWidget()
        response_layout = QVBoxLayout(response_pane)
        response_layout.setContentsMargins(12, 0, 0, 0)
        response_header = QVBoxLayout()
        response_header.addWidget(QLabel("조회 결과"))
        self.netconf_response_state_label = QLabel("아직 실행하지 않음")
        self.netconf_response_state_label.setWordWrap(True)
        self.netconf_response_state_label.setAccessibleName("NETCONF 최근 작업 상태")
        response_header.addWidget(self.netconf_response_state_label)
        response_layout.addLayout(response_header)
        self.netconf_result_tabs = QTabWidget()

        structure_tab = QWidget()
        structure_layout = QVBoxLayout(structure_tab)
        structure_layout.setContentsMargins(0, 8, 0, 0)
        structure_layout.setSpacing(8)
        self.netconf_structure_summary = QLabel("조회 결과가 없습니다.")
        self.netconf_structure_summary.setWordWrap(True)
        structure_layout.addWidget(self.netconf_structure_summary)
        structure_actions = QHBoxLayout()
        self.netconf_tree_search = QLineEdit()
        self.netconf_tree_search.setPlaceholderText("항목 또는 값 찾기")
        self.netconf_tree_search.setClearButtonEnabled(True)
        self.netconf_tree_search.textChanged.connect(self._filter_netconf_result_tree)
        structure_actions.addWidget(self.netconf_tree_search, 1)
        self.netconf_expand_button = QPushButton("펼치기")
        self.netconf_expand_button.clicked.connect(
            lambda: self.netconf_result_tree.expandAll()
        )
        self.netconf_expand_button.setEnabled(False)
        structure_actions.addWidget(self.netconf_expand_button)
        self.netconf_collapse_button = QPushButton("접기")
        self.netconf_collapse_button.clicked.connect(
            lambda: self.netconf_result_tree.collapseAll()
        )
        self.netconf_collapse_button.setEnabled(False)
        structure_actions.addWidget(self.netconf_collapse_button)
        structure_layout.addLayout(structure_actions)
        self.netconf_result_tree = QTreeWidget()
        self.netconf_result_tree.setHeaderLabels(["항목", "값"])
        self.netconf_result_tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.netconf_result_tree.header().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.netconf_result_tree.setUniformRowHeights(True)
        self.netconf_result_tree.setAccessibleName("NETCONF 응답 구조")
        structure_layout.addWidget(self.netconf_result_tree, 1)
        self.netconf_result_tabs.addTab(structure_tab, "구조 보기")

        self.netconf_xml_text = QPlainTextEdit()
        self.netconf_xml_text.setReadOnly(True)
        self.netconf_xml_text.setPlaceholderText("NETCONF XML 응답이 여기에 표시됩니다.")
        _monospace(self.netconf_xml_text)
        self.netconf_result_tabs.addTab(self.netconf_xml_text, "XML 원문")

        self.response_text = QPlainTextEdit()
        self.response_text.setReadOnly(True)
        self.response_text.setPlaceholderText("실행 시간과 연결 정보가 여기에 표시됩니다.")
        _monospace(self.response_text)
        self.netconf_result_tabs.addTab(self.response_text, "실행 정보")
        response_layout.addWidget(self.netconf_result_tabs, 1)
        self.netconf_splitter.addWidget(response_pane)
        self.netconf_splitter.setStretchFactor(0, 1)
        self.netconf_splitter.setStretchFactor(1, 1)
        layout.addWidget(self.netconf_splitter, 1)
        return page

    def _read_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        form = QFormLayout()
        self.netconf_read_example = QComboBox()
        for label, key in (
            ("직접 입력", "custom"),
            ("Nokia 전체 설정", "nokia-full-config"),
            ("Nokia 버전 정보", "nokia-version"),
            ("Nokia 포트 운영 상태", "nokia-port-state"),
            ("Nokia 포트 설정", "nokia-port-config"),
            ("NETCONF 세션", "netconf-sessions"),
        ):
            self.netconf_read_example.addItem(label, key)
        self.netconf_read_example.currentIndexChanged.connect(
            self._apply_netconf_read_example
        )
        self.read_operation = QComboBox()
        self.read_operation.addItems(["get", "get-config"])
        self.read_operation.currentTextChanged.connect(
            self._netconf_read_operation_changed
        )
        self.read_datastore = QComboBox()
        self.read_datastore.addItems(["running", "candidate", "startup"])
        form.addRow("조회 예시", self.netconf_read_example)
        form.addRow("작업", self.read_operation)
        form.addRow("Datastore", self.read_datastore)
        layout.addLayout(form)
        self.netconf_example_note = QLabel(
            "XML을 직접 입력하거나 수정합니다. 예시를 선택하면 작업과 XML을 자동으로 채웁니다."
        )
        self.netconf_example_note.setWordWrap(True)
        layout.addWidget(self.netconf_example_note)
        self.netconf_filter_label = QLabel("Subtree filter 내부 XML (선택)")
        layout.addWidget(self.netconf_filter_label)
        self.filter_xml = QPlainTextEdit()
        self.filter_xml.setPlaceholderText("비워두면 전체 데이터를 요청합니다.")
        self.filter_xml.setPlainText(
            '<netconf-state xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring">'
            "<sessions/>"
            "</netconf-state>"
        )
        self.filter_xml.textChanged.connect(self._netconf_filter_edited)
        _monospace(self.filter_xml)
        layout.addWidget(self.filter_xml, 1)
        self.read_button = QPushButton("읽기 실행")
        self.read_button.clicked.connect(self._execute_read)
        layout.addWidget(self.read_button)
        self._netconf_read_operation_changed(self.read_operation.currentText())
        return tab

    def _write_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.netconf_write_mode_note = QLabel(
            "candidate datastore + confirmed-commit만 허용합니다. 사전 확인 시 "
            "장비 capability와 현재 candidate 스냅샷을 다시 검증합니다. "
            "Nokia MD-CLI에서 복사한 rpc/edit-config 전체 XML도 입력할 수 있습니다."
        )
        self.netconf_write_mode_note.setWordWrap(True)
        layout.addWidget(self.netconf_write_mode_note)
        form = QFormLayout()
        self.netconf_write_mode = QComboBox()
        self.netconf_write_mode.addItem("안전 잠금", "locked")
        self.netconf_write_mode.addItem("Nokia Global 공유", "global-shared")
        self.netconf_write_mode.currentIndexChanged.connect(
            self._netconf_write_mode_changed
        )
        form.addRow("쓰기 모드", self.netconf_write_mode)
        self.confirmed_timeout = QSpinBox()
        self.confirmed_timeout.setRange(30, 600)
        self.confirmed_timeout.setValue(120)
        self.confirmed_timeout.valueChanged.connect(self._clear_preflight)
        form.addRow("Confirmed timeout(초)", self.confirmed_timeout)
        layout.addLayout(form)
        layout.addWidget(QLabel("Config XML"))
        self.config_xml = QPlainTextEdit()
        self.config_xml.setPlaceholderText(
            '<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf">...</configure>'
        )
        self.config_xml.textChanged.connect(self._clear_preflight)
        _monospace(self.config_xml)
        layout.addWidget(self.config_xml, 1)
        self.preflight_label = QLabel("사전 확인을 실행해야 쓰기를 승인할 수 있습니다.")
        self.preflight_label.setWordWrap(True)
        layout.addWidget(self.preflight_label)
        self.global_shared_opt_in = QCheckBox(
            "다른 Global 사용자의 candidate 변경이 함께 commit될 수 있음을 이해하고 승인합니다."
        )
        self.global_shared_opt_in.stateChanged.connect(self._update_write_enabled)
        layout.addWidget(self.global_shared_opt_in)
        self.lab_opt_in = QCheckBox("이 장비는 테스트용 Lab 대상이며 위 변경 실행을 승인합니다.")
        self.lab_opt_in.stateChanged.connect(self._update_write_enabled)
        layout.addWidget(self.lab_opt_in)
        actions = QHBoxLayout()
        self.preflight_button = QPushButton("사전 확인")
        self.preflight_button.clicked.connect(self._preflight_write)
        actions.addWidget(self.preflight_button)
        self.write_button = QPushButton("Confirmed-commit 쓰기 실행")
        self.write_button.setEnabled(False)
        self.write_button.clicked.connect(self._execute_write)
        actions.addWidget(self.write_button)
        layout.addLayout(actions)
        self._netconf_write_mode_changed()
        return tab

    def _notification_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        stream_row = QHBoxLayout()
        self.netconf_discover_button = QPushButton("스트림 검색")
        self.netconf_discover_button.clicked.connect(self._discover_netconf_streams)
        stream_row.addWidget(self.netconf_discover_button)
        self.netconf_stream_combo = QComboBox()
        self.netconf_stream_combo.setPlaceholderText("먼저 스트림을 검색하세요")
        stream_row.addWidget(self.netconf_stream_combo, 1)
        self.netconf_stream_summary = QLabel("검색 전")
        stream_row.addWidget(self.netconf_stream_summary)
        layout.addLayout(stream_row)

        form = QFormLayout()
        self.netconf_notification_filter_kind = QComboBox()
        self.netconf_notification_filter_kind.addItems(["none", "subtree", "xpath"])
        form.addRow("필터", self.netconf_notification_filter_kind)
        self.netconf_notification_filter = QPlainTextEdit()
        self.netconf_notification_filter.setMaximumHeight(78)
        self.netconf_notification_filter.setPlaceholderText(
            '<link-state xmlns="urn:example:events"/> 또는 /if:interfaces/if:interface'
        )
        _monospace(self.netconf_notification_filter)
        form.addRow("필터 값", self.netconf_notification_filter)
        self.netconf_xpath_namespaces = QLineEdit()
        self.netconf_xpath_namespaces.setPlaceholderText('{"if":"urn:ietf:params:xml:ns:yang:ietf-interfaces"}')
        form.addRow("XPath namespace(JSON)", self.netconf_xpath_namespaces)
        self.netconf_replay_start = QLineEdit()
        self.netconf_replay_start.setPlaceholderText("선택 · 2026-08-07T00:00:00Z")
        form.addRow("Replay 시작", self.netconf_replay_start)
        self.netconf_replay_stop = QLineEdit()
        self.netconf_replay_stop.setPlaceholderText("선택 · 시작 시각보다 이후")
        form.addRow("Replay 종료", self.netconf_replay_stop)
        layout.addLayout(form)

        actions = QHBoxLayout()
        self.netconf_subscribe_button = QPushButton("구독 시작")
        self.netconf_subscribe_button.clicked.connect(self._start_netconf_subscription)
        actions.addWidget(self.netconf_subscribe_button)
        self.netconf_stop_subscription_button = QPushButton("선택 구독 종료")
        self.netconf_stop_subscription_button.clicked.connect(self._stop_netconf_subscription)
        actions.addWidget(self.netconf_stop_subscription_button)
        self.netconf_refresh_notifications_button = QPushButton("상태 새로 고침")
        self.netconf_refresh_notifications_button.clicked.connect(
            self._load_netconf_notification_data
        )
        actions.addWidget(self.netconf_refresh_notifications_button)
        actions.addStretch(1)
        self.netconf_notification_count = QLabel("구독 0 / 알림 0")
        actions.addWidget(self.netconf_notification_count)
        layout.addLayout(actions)

        tables = QSplitter(Qt.Orientation.Vertical)
        tables.setChildrenCollapsible(False)
        self.netconf_subscription_table = QTableWidget(0, 5)
        self.netconf_subscription_table.setHorizontalHeaderLabels(
            ["장비", "스트림", "상태", "알림", "오류"]
        )
        self.netconf_subscription_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.netconf_subscription_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.netconf_subscription_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.netconf_subscription_table.cellClicked.connect(
            self._netconf_subscription_selected
        )
        tables.addWidget(self.netconf_subscription_table)

        notification_panel = QWidget()
        notification_layout = QVBoxLayout(notification_panel)
        notification_layout.setContentsMargins(0, 0, 0, 0)
        notification_header = QHBoxLayout()
        notification_header.addWidget(QLabel("수신 알림 · 원문은 암호화 증적에 저장"))
        notification_header.addStretch(1)
        self.netconf_notification_evidence_button = QPushButton("선택 원문 증적 보기")
        self.netconf_notification_evidence_button.clicked.connect(
            self._view_netconf_notification_evidence
        )
        notification_header.addWidget(self.netconf_notification_evidence_button)
        notification_layout.addLayout(notification_header)
        self.netconf_notification_table = QTableWidget(0, 5)
        self.netconf_notification_table.setHorizontalHeaderLabels(
            ["Event time", "종류", "장비", "상태", "Payload SHA-256"]
        )
        self.netconf_notification_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.netconf_notification_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.netconf_notification_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.netconf_notification_table.cellClicked.connect(
            self._netconf_notification_selected
        )
        notification_layout.addWidget(self.netconf_notification_table)
        tables.addWidget(notification_panel)
        tables.setStretchFactor(0, 1)
        tables.setStretchFactor(1, 2)
        layout.addWidget(tables, 1)
        return tab

    def _yang_library_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        toolbar = QHBoxLayout()
        self.netconf_yang_query_button = QPushButton("인벤토리 조회")
        self.netconf_yang_query_button.clicked.connect(self._execute_yang_library)
        toolbar.addWidget(self.netconf_yang_query_button)
        self.netconf_yang_filter_label = QLabel("모듈 필터")
        toolbar.addWidget(self.netconf_yang_filter_label)
        self.netconf_yang_filter = QLineEdit()
        self.netconf_yang_filter.setPlaceholderText("이름, namespace, module-set 검색")
        self.netconf_yang_filter.textChanged.connect(self._render_yang_inventory)
        toolbar.addWidget(self.netconf_yang_filter, 1)
        self.netconf_yang_summary = QLabel("조회 전")
        toolbar.addWidget(self.netconf_yang_summary)
        layout.addLayout(toolbar)

        self.netconf_yang_identity = QLabel(
            "RFC 8525 content-id와 inventory hash가 여기에 표시됩니다."
        )
        self.netconf_yang_identity.setWordWrap(True)
        layout.addWidget(self.netconf_yang_identity)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        self.netconf_yang_module_table = QTableWidget(0, 7)
        self.netconf_yang_module_table.setHorizontalHeaderLabels(
            ["Module set", "Module", "Revision", "구분", "Features", "Deviations", "Namespace"]
        )
        self.netconf_yang_module_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.netconf_yang_module_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.netconf_yang_module_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.netconf_yang_module_table.cellClicked.connect(self._yang_module_selected)
        splitter.addWidget(self.netconf_yang_module_table)

        metadata_panel = QWidget()
        metadata_layout = QVBoxLayout(metadata_panel)
        metadata_layout.setContentsMargins(0, 0, 0, 0)
        metadata_layout.addWidget(QLabel("Schema, datastore 및 보존된 unknown XML"))
        self.netconf_yang_metadata_table = QTableWidget(0, 4)
        self.netconf_yang_metadata_table.setHorizontalHeaderLabels(
            ["종류", "이름", "연결", "SHA-256 / 정보"]
        )
        self.netconf_yang_metadata_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.netconf_yang_metadata_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.netconf_yang_metadata_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.netconf_yang_metadata_table.cellClicked.connect(
            self._yang_metadata_selected
        )
        metadata_layout.addWidget(self.netconf_yang_metadata_table)
        splitter.addWidget(metadata_panel)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)
        return tab

    def _scenario_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        heading = QHBoxLayout()
        self.scenario_page_title = _page_title("시나리오 작성 및 안전 실행")
        heading.addWidget(self.scenario_page_title)
        heading.addStretch(1)
        self.scenario_project_label = QLabel("프로젝트")
        heading.addWidget(self.scenario_project_label)
        self.scenario_project = QComboBox()
        self.scenario_project.setMaximumWidth(240)
        self.scenario_project.currentIndexChanged.connect(self._scenario_project_changed)
        heading.addWidget(self.scenario_project)
        self.scenario_actor_label = QLabel("실행자")
        heading.addWidget(self.scenario_actor_label)
        self.scenario_actor = QLineEdit("local-operator")
        self.scenario_actor.setMaximumWidth(150)
        heading.addWidget(self.scenario_actor)
        self.scenario_seed_label = QLabel("Seed")
        heading.addWidget(self.scenario_seed_label)
        self.scenario_seed = QSpinBox()
        self.scenario_seed.setRange(0, 2_147_483_647)
        self.scenario_seed.setValue(42)
        heading.addWidget(self.scenario_seed)
        layout.addLayout(heading)

        toolbar = QHBoxLayout()
        self.scenario_validate_button = QPushButton("검증")
        self.scenario_validate_button.clicked.connect(self._validate_scenario)
        toolbar.addWidget(self.scenario_validate_button)
        self.scenario_preflight_button = QPushButton("사전 확인 및 버전 저장")
        self.scenario_preflight_button.clicked.connect(self._preflight_scenario)
        toolbar.addWidget(self.scenario_preflight_button)
        self.scenario_approve_button = QPushButton("안전 승인")
        self.scenario_approve_button.setEnabled(False)
        self.scenario_approve_button.clicked.connect(self._approve_scenario)
        toolbar.addWidget(self.scenario_approve_button)
        self.scenario_run_button = QPushButton("실행")
        self.scenario_run_button.setEnabled(False)
        self.scenario_run_button.clicked.connect(self._run_scenario)
        toolbar.addWidget(self.scenario_run_button)
        toolbar.addStretch(1)
        self.scenario_version_label = QLabel("저장 버전")
        toolbar.addWidget(self.scenario_version_label)
        self.scenario_versions = QComboBox()
        self.scenario_versions.setMinimumWidth(220)
        toolbar.addWidget(self.scenario_versions)
        layout.addLayout(toolbar)

        self.scenario_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.scenario_splitter.setChildrenCollapsible(False)

        tree_panel = QWidget()
        tree_layout = QVBoxLayout(tree_panel)
        tree_layout.setContentsMargins(0, 0, 0, 0)
        tree_layout.addWidget(QLabel("단계 구조"))
        self.scenario_tree = QTreeWidget()
        self.scenario_tree.setHeaderLabels(["단계", "Action"])
        self.scenario_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.scenario_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        tree_layout.addWidget(self.scenario_tree, 1)
        tree_panel.setMinimumWidth(220)
        self.scenario_splitter.addWidget(tree_panel)

        editor_panel = QWidget()
        editor_layout = QVBoxLayout(editor_panel)
        editor_layout.setContentsMargins(0, 0, 0, 0)
        editor_layout.addWidget(QLabel("Scenario DSL (안전 YAML)"))
        self.scenario_source = QPlainTextEdit()
        self.scenario_source.setPlainText(_default_scenario_yaml())
        self.scenario_source.textChanged.connect(self._clear_scenario_preflight)
        _monospace(self.scenario_source)
        editor_layout.addWidget(self.scenario_source, 1)
        editor_layout.addWidget(QLabel("Parameters (JSON 객체)"))
        self.scenario_parameters = QPlainTextEdit('{"expected": "ready"}')
        self.scenario_parameters.setMaximumHeight(90)
        self.scenario_parameters.textChanged.connect(self._clear_scenario_preflight)
        _monospace(self.scenario_parameters)
        editor_layout.addWidget(self.scenario_parameters)
        self.scenario_splitter.addWidget(editor_panel)

        self.scenario_inspector = QTabWidget()
        safety_tab = QWidget()
        safety_layout = QVBoxLayout(safety_tab)
        self.scenario_safety = QPlainTextEdit()
        self.scenario_safety.setReadOnly(True)
        self.scenario_safety.setPlainText("검증 전 · 안전 등급과 해시 결합 정보가 여기에 표시됩니다.")
        _monospace(self.scenario_safety)
        safety_layout.addWidget(self.scenario_safety)
        self.scenario_lab_opt_in = QCheckBox(
            "테스트용 Lab 대상에서 위험 단계 실행을 확인합니다."
        )
        self.scenario_lab_opt_in.stateChanged.connect(self._update_scenario_actions)
        safety_layout.addWidget(self.scenario_lab_opt_in)
        self.scenario_inspector.addTab(safety_tab, "안전")

        action_tab = QWidget()
        action_layout = QVBoxLayout(action_tab)
        self.scenario_action_table = QTableWidget(0, 3)
        self.scenario_action_table.setHorizontalHeaderLabels(["Action", "안전 등급", "재시도 안전"])
        self.scenario_action_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.scenario_action_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.scenario_action_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.scenario_action_table.itemSelectionChanged.connect(
            self._scenario_action_selected
        )
        action_layout.addWidget(self.scenario_action_table)
        self.scenario_action_help = QPlainTextEdit()
        self.scenario_action_help.setReadOnly(True)
        self.scenario_action_help.setMaximumHeight(180)
        self.scenario_action_help.setPlainText(
            "Action을 선택하면 target과 입력 필드를 확인할 수 있습니다."
        )
        _monospace(self.scenario_action_help)
        action_layout.addWidget(self.scenario_action_help)
        self.scenario_inspector.addTab(action_tab, "Action 목록")

        output_tab = QWidget()
        output_layout = QVBoxLayout(output_tab)
        self.scenario_output = QPlainTextEdit()
        self.scenario_output.setReadOnly(True)
        _monospace(self.scenario_output)
        output_layout.addWidget(self.scenario_output)
        self.scenario_inspector.addTab(output_tab, "실행 출력")
        self.scenario_inspector.setMinimumWidth(280)
        self.scenario_splitter.addWidget(self.scenario_inspector)
        self.scenario_splitter.setSizes([260, 560, 360])
        layout.addWidget(self.scenario_splitter, 1)

        layout.addWidget(QLabel("검증 메시지"))
        self.scenario_validation = QPlainTextEdit()
        self.scenario_validation.setReadOnly(True)
        self.scenario_validation.setMaximumHeight(100)
        self.scenario_validation.setPlainText("YAML을 검증하면 구조·안전 등급·오류 위치를 확인할 수 있습니다.")
        _monospace(self.scenario_validation)
        layout.addWidget(self.scenario_validation)
        return page

    def _run_monitor_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        heading = QHBoxLayout()
        self.run_page_title = _page_title("실행 및 단계 모니터")
        heading.addWidget(self.run_page_title)
        heading.addStretch(1)
        self.run_project_label = QLabel("프로젝트")
        heading.addWidget(self.run_project_label)
        self.run_project = QComboBox()
        self.run_project.setMaximumWidth(240)
        self.run_project.currentIndexChanged.connect(self._load_scenario_runs)
        heading.addWidget(self.run_project)
        self.run_refresh_button = QPushButton("새로 고침")
        self.run_refresh_button.clicked.connect(self._load_scenario_runs)
        heading.addWidget(self.run_refresh_button)
        self.run_auto_refresh = QCheckBox("자동 갱신")
        self.run_auto_refresh.setChecked(True)
        self.run_auto_refresh.toggled.connect(self._toggle_run_auto_refresh)
        heading.addWidget(self.run_auto_refresh)
        self.run_last_refresh = QLabel("갱신 대기")
        heading.addWidget(self.run_last_refresh)
        layout.addLayout(heading)

        actions = QHBoxLayout()
        self.run_action_label = QLabel("선택 Run 증적")
        actions.addWidget(self.run_action_label)
        actions.addStretch(1)
        self.run_verify_button = QPushButton("증적 검증")
        self.run_verify_button.setEnabled(False)
        self.run_verify_button.clicked.connect(self._verify_scenario_evidence)
        actions.addWidget(self.run_verify_button)
        self.run_export_button = QPushButton("번들 저장")
        self.run_export_button.setEnabled(False)
        self.run_export_button.clicked.connect(self._export_scenario_bundle)
        actions.addWidget(self.run_export_button)
        self.run_cancel_button = QPushButton("선택 실행 취소")
        self.run_cancel_button.setEnabled(False)
        self.run_cancel_button.clicked.connect(self._cancel_scenario_run)
        actions.addWidget(self.run_cancel_button)
        layout.addLayout(actions)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        self.run_table = QTableWidget(0, 6)
        self.run_table.setHorizontalHeaderLabels(
            ["상태", "Run ID", "Scenario 버전", "종료 사유", "Seed", "시작 시각"]
        )
        self.run_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.run_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.run_table.setAlternatingRowColors(True)
        self.run_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.run_table.itemSelectionChanged.connect(self._scenario_run_selected)
        splitter.addWidget(self.run_table)

        self.run_detail_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.run_detail_splitter.setChildrenCollapsible(False)
        self.run_step_tree = QTreeWidget()
        self.run_step_tree.setHeaderLabels(["Step", "Action", "상태", "사유", "시도"])
        self.run_step_tree.header().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.run_step_tree.itemSelectionChanged.connect(self._scenario_step_selected)
        self.run_detail_splitter.addWidget(self.run_step_tree)
        self.run_inspector = QPlainTextEdit()
        self.run_inspector.setReadOnly(True)
        self.run_inspector.setPlainText("실행 또는 단계를 선택하면 정확한 상태와 증적 정보를 표시합니다.")
        _monospace(self.run_inspector)
        self.run_detail_splitter.addWidget(self.run_inspector)
        self.run_detail_splitter.setSizes([760, 380])
        splitter.addWidget(self.run_detail_splitter)
        splitter.setSizes([300, 380])
        layout.addWidget(splitter, 1)
        return page

    def _results_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(_page_title("프로토콜 실행 결과"))
        selector = QHBoxLayout()
        selector.addWidget(QLabel("프로젝트"))
        self.results_project = QComboBox()
        self.results_project.currentIndexChanged.connect(self._load_receipts)
        selector.addWidget(self.results_project, 1)
        selector.addStretch(1)
        layout.addLayout(selector)
        self.results_table = QTableWidget(0, 7)
        self.results_table.setHorizontalHeaderLabels(
            ["상태", "프로토콜", "작업", "장비", "대상", "소요(ms)", "실행 시각"]
        )
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.results_table, 1)
        actions = QHBoxLayout()
        self.results_evidence_button = QPushButton("선택한 보호 증적 열기")
        self.results_evidence_button.clicked.connect(self._open_evidence)
        actions.addWidget(self.results_evidence_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        return page

    def _analytics_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        self.analytics_page_title = _page_title("저장 분석")
        heading.addWidget(self.analytics_page_title)
        heading.addStretch(1)
        self.analytics_retention_button = QPushButton("Retention 관리")
        self.analytics_retention_button.clicked.connect(self._open_analytics_retention)
        heading.addWidget(self.analytics_retention_button)
        self.analytics_backup_button = QPushButton("Closed backup")
        self.analytics_backup_button.clicked.connect(self._open_analytics_backup)
        heading.addWidget(self.analytics_backup_button)
        self.portability_button = QPushButton("Workspace 이동")
        self.portability_button.clicked.connect(self._open_portability_dialog)
        heading.addWidget(self.portability_button)
        self.analytics_project_label = QLabel("프로젝트")
        heading.addWidget(self.analytics_project_label)
        self.analytics_project = QComboBox()
        self.analytics_project.setMaximumWidth(240)
        self.analytics_project.currentIndexChanged.connect(self._reset_analytics_query)
        heading.addWidget(self.analytics_project)
        layout.addLayout(heading)

        actions = QHBoxLayout()
        self.analytics_import_button = QPushButton("Canonical JSONL 가져오기")
        self.analytics_import_button.clicked.connect(self._import_analytics_jsonl)
        actions.addWidget(self.analytics_import_button)
        self.analytics_sync_button = QPushButton("SQLite 수집 동기화")
        self.analytics_sync_button.clicked.connect(self._sync_analytics_observations)
        actions.addWidget(self.analytics_sync_button)
        self.analytics_query_button = QPushButton("조회")
        self.analytics_query_button.clicked.connect(self._query_analytics)
        actions.addWidget(self.analytics_query_button)
        self.analytics_next_button = QPushButton("다음 페이지")
        self.analytics_next_button.setEnabled(False)
        self.analytics_next_button.clicked.connect(self._query_analytics_next)
        actions.addWidget(self.analytics_next_button)
        self.analytics_export_button = QPushButton("현재 페이지 저장")
        self.analytics_export_button.setEnabled(False)
        self.analytics_export_button.clicked.connect(self._export_analytics_page)
        actions.addWidget(self.analytics_export_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        filters = QGroupBox("유한 필터 (사용자 SQL은 실행하지 않음)")
        filter_form = QFormLayout(filters)
        self.analytics_protocol = QComboBox()
        self.analytics_protocol.addItem("전체", None)
        for protocol in ("SYSLOG", "FLOW", "METRIC"):
            self.analytics_protocol.addItem(protocol, protocol)
        filter_form.addRow("프로토콜", self.analytics_protocol)
        self.analytics_run_ids = QLineEdit()
        self.analytics_run_ids.setPlaceholderText("Run UUIDv7, 쉼표로 여러 개 입력")
        filter_form.addRow("Run ID", self.analytics_run_ids)
        self.analytics_device_ids = QLineEdit()
        self.analytics_device_ids.setPlaceholderText("Device UUIDv7, 쉼표로 여러 개 입력")
        filter_form.addRow("Device ID", self.analytics_device_ids)
        self.analytics_schema_versions = QLineEdit()
        self.analytics_schema_versions.setPlaceholderText("예: 2,3")
        filter_form.addRow("Schema version", self.analytics_schema_versions)
        time_range = QWidget()
        time_layout = QHBoxLayout(time_range)
        time_layout.setContentsMargins(0, 0, 0, 0)
        self.analytics_start_ns = QLineEdit()
        self.analytics_start_ns.setPlaceholderText("시작 ns (포함)")
        self.analytics_end_ns = QLineEdit()
        self.analytics_end_ns.setPlaceholderText("종료 ns (미포함)")
        time_layout.addWidget(self.analytics_start_ns)
        time_layout.addWidget(self.analytics_end_ns)
        filter_form.addRow("수신 시각", time_range)
        self.analytics_page_size = QSpinBox()
        self.analytics_page_size.setRange(1, 500)
        self.analytics_page_size.setValue(200)
        filter_form.addRow("페이지 행 수", self.analytics_page_size)
        self.analytics_sync_limit = QSpinBox()
        self.analytics_sync_limit.setRange(1, 10_000)
        self.analytics_sync_limit.setValue(1_000)
        filter_form.addRow("동기화 최대 행", self.analytics_sync_limit)
        self.analytics_protocol.currentIndexChanged.connect(self._analytics_filter_changed)
        self.analytics_run_ids.textChanged.connect(self._analytics_filter_changed)
        self.analytics_device_ids.textChanged.connect(self._analytics_filter_changed)
        self.analytics_schema_versions.textChanged.connect(self._analytics_filter_changed)
        self.analytics_start_ns.textChanged.connect(self._analytics_filter_changed)
        self.analytics_end_ns.textChanged.connect(self._analytics_filter_changed)
        self.analytics_page_size.valueChanged.connect(self._analytics_filter_changed)
        layout.addWidget(filters)

        self.analytics_sync_summary = QLabel(
            "SQLite Syslog/Flow 원본은 아직 동기화 상태를 확인하지 않았습니다."
        )
        self.analytics_sync_summary.setWordWrap(True)
        layout.addWidget(self.analytics_sync_summary)

        self.analytics_summary = QLabel(
            "프로젝트를 선택하고 조회하거나 canonical observation JSONL을 가져오세요."
        )
        self.analytics_summary.setWordWrap(True)
        layout.addWidget(self.analytics_summary)

        self.analytics_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.analytics_splitter.setChildrenCollapsible(False)
        self.analytics_table = QTableWidget(0, 6)
        self.analytics_table.setHorizontalHeaderLabels(
            ["수신 시각", "프로토콜", "Event ID", "Device ID", "Schema", "Payload"]
        )
        self.analytics_table.setAlternatingRowColors(True)
        self.analytics_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.analytics_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.analytics_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.analytics_table.itemSelectionChanged.connect(self._analytics_row_selected)
        self.analytics_splitter.addWidget(self.analytics_table)
        self.analytics_detail = QPlainTextEdit()
        self.analytics_detail.setReadOnly(True)
        self.analytics_detail.setPlainText("행을 선택하여 세부 정보 보기")
        _monospace(self.analytics_detail)
        self.analytics_splitter.addWidget(self.analytics_detail)
        self.analytics_splitter.setStretchFactor(0, 2)
        self.analytics_splitter.setStretchFactor(1, 1)
        layout.addWidget(self.analytics_splitter, 1)
        return page

    def _windows_preflight_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        outer = self.tokens.number("space", "4")
        gap = self.tokens.number("space", "3")
        layout.setContentsMargins(outer, outer, outer, outer)
        layout.setSpacing(gap)
        layout.addWidget(_page_title("Windows 환경 사전점검"))
        description = QLabel(
            "서비스나 방화벽을 변경하지 않고 listener 계획의 포트 소유자, 제외·동적 범위, "
            "LAB NIC와 route, 방화벽 rule/GPO, exclusive bind 가능성을 확인합니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        self.windows_preflight_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.windows_preflight_splitter.setChildrenCollapsible(False)

        editor_scroll = QScrollArea()
        editor_scroll.setWidgetResizable(True)
        editor_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        editor = QWidget()
        editor_layout = QVBoxLayout(editor)
        editor_layout.setContentsMargins(gap, gap, gap, gap)
        editor_layout.setSpacing(self.tokens.number("space", "2"))
        editor_layout.addWidget(QLabel("Endpoint 계획 편집"))
        form = QFormLayout()
        self.windows_preflight_endpoint_id = QLineEdit("listener-1")
        self.windows_preflight_family = QComboBox()
        self.windows_preflight_family.addItem("IPv4", "IPV4")
        self.windows_preflight_family.addItem("IPv6", "IPV6")
        self.windows_preflight_family.currentIndexChanged.connect(
            self._windows_preflight_family_changed
        )
        self.windows_preflight_protocol = QComboBox()
        self.windows_preflight_protocol.addItem("TCP", "TCP")
        self.windows_preflight_protocol.addItem("UDP", "UDP")
        self.windows_preflight_scope = QComboBox()
        self.windows_preflight_scope.addItem("Loopback", "LOOPBACK")
        self.windows_preflight_scope.addItem("LAB NIC", "LAB_NIC")
        self.windows_preflight_scope.currentIndexChanged.connect(
            self._windows_preflight_scope_changed
        )
        self.windows_preflight_address = QLineEdit("127.0.0.1")
        self.windows_preflight_port = QSpinBox()
        self.windows_preflight_port.setRange(1, 65535)
        self.windows_preflight_port.setValue(5514)
        self.windows_preflight_dual_stack = QCheckBox("IPv6 dual-stack bind 검사")
        self.windows_preflight_interface = QSpinBox()
        self.windows_preflight_interface.setRange(0, 2_147_483_647)
        self.windows_preflight_interface.setSpecialValueText("주소로 자동 확인")
        self.windows_preflight_dynamic = QCheckBox("동적 포트 범위 사용 허용")
        self.windows_preflight_remote_cidrs = QLineEdit()
        self.windows_preflight_remote_cidrs.setPlaceholderText("예: 192.0.2.0/24, 198.51.100.10/32")
        self.windows_preflight_firewall_rule = QLineEdit()
        self.windows_preflight_firewall_rule.setPlaceholderText("기존 inbound rule의 정확한 이름")
        self.windows_preflight_program = QLineEdit()
        self.windows_preflight_program.setPlaceholderText("선택 사항, rule에 고정된 실행 파일 경로")
        self.windows_preflight_lease_id = QLineEdit()
        self.windows_preflight_lease_id.setPlaceholderText("기존 rule owner tag와 일치")
        self.windows_preflight_lease_seconds = QSpinBox()
        self.windows_preflight_lease_seconds.setRange(1, 24 * 60 * 60)
        self.windows_preflight_lease_seconds.setValue(300)
        self.windows_preflight_lease_seconds.setSuffix("초")
        form.addRow("Endpoint ID", self.windows_preflight_endpoint_id)
        form.addRow("주소 계열", self.windows_preflight_family)
        form.addRow("프로토콜", self.windows_preflight_protocol)
        form.addRow("Listener 범위", self.windows_preflight_scope)
        form.addRow("Bind 주소", self.windows_preflight_address)
        form.addRow("Bind 포트", self.windows_preflight_port)
        form.addRow("Dual stack", self.windows_preflight_dual_stack)
        form.addRow("Interface index", self.windows_preflight_interface)
        form.addRow("포트 정책", self.windows_preflight_dynamic)
        form.addRow("원격 CIDR", self.windows_preflight_remote_cidrs)
        form.addRow("방화벽 rule", self.windows_preflight_firewall_rule)
        form.addRow("Program 경로", self.windows_preflight_program)
        form.addRow("Lease ID", self.windows_preflight_lease_id)
        form.addRow("Lease 유효시간", self.windows_preflight_lease_seconds)
        editor_layout.addLayout(form)
        self.windows_preflight_scope_note = QLabel()
        self.windows_preflight_scope_note.setWordWrap(True)
        editor_layout.addWidget(self.windows_preflight_scope_note)
        editor_actions = QVBoxLayout()
        self.windows_preflight_add_button = QPushButton("Endpoint 추가 또는 갱신")
        self.windows_preflight_add_button.clicked.connect(self._windows_preflight_add_endpoint)
        editor_actions.addWidget(self.windows_preflight_add_button)
        self.windows_preflight_remove_button = QPushButton("선택 삭제")
        self.windows_preflight_remove_button.setEnabled(False)
        self.windows_preflight_remove_button.clicked.connect(
            self._windows_preflight_remove_endpoint
        )
        editor_actions.addWidget(self.windows_preflight_remove_button)
        editor_layout.addLayout(editor_actions)
        self.windows_preflight_external_confirm = QCheckBox(
            "LAB NIC와 기존 firewall rule 읽기 전용 검사 동의"
        )
        editor_layout.addWidget(self.windows_preflight_external_confirm)
        self.windows_preflight_run_button = QPushButton("계획 전체 사전점검 실행")
        self.windows_preflight_run_button.setEnabled(False)
        self.windows_preflight_run_button.setAccessibleName("Windows 환경 사전점검 실행")
        self.windows_preflight_run_button.clicked.connect(self._run_windows_preflight)
        editor_layout.addWidget(self.windows_preflight_run_button)
        editor_layout.addStretch(1)
        editor_scroll.setWidget(editor)
        self.windows_preflight_splitter.addWidget(editor_scroll)

        result = QWidget()
        result_layout = QVBoxLayout(result)
        result_layout.setContentsMargins(gap, gap, gap, gap)
        result_layout.setSpacing(self.tokens.number("space", "2"))
        result_layout.addWidget(QLabel("검사할 endpoint"))
        self.windows_preflight_table = QTableWidget(0, 6)
        self.windows_preflight_table.setHorizontalHeaderLabels(
            ["ID", "계열", "프로토콜", "주소", "포트", "범위"]
        )
        self.windows_preflight_table.setAlternatingRowColors(True)
        self.windows_preflight_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.windows_preflight_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.windows_preflight_table.setAccessibleName("Windows 사전점검 endpoint 계획")
        self.windows_preflight_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.windows_preflight_table.itemSelectionChanged.connect(
            self._windows_preflight_endpoint_selected
        )
        result_layout.addWidget(self.windows_preflight_table, 1)
        self.windows_preflight_summary = QLabel(
            "Endpoint를 하나 이상 추가한 뒤 사전점검을 실행하세요."
        )
        self.windows_preflight_summary.setWordWrap(True)
        result_layout.addWidget(self.windows_preflight_summary)
        self.windows_preflight_result = QTreeWidget()
        self.windows_preflight_result.setHeaderLabels(
            ["구분", "상태", "코드 또는 대상", "설명"]
        )
        self.windows_preflight_result.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.windows_preflight_result.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.windows_preflight_result.header().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.windows_preflight_result.header().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )
        self.windows_preflight_result.header().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.windows_preflight_result.setAlternatingRowColors(True)
        self.windows_preflight_result.setAccessibleName("Windows 사전점검 readiness 결과")
        self.windows_preflight_result.addTopLevelItem(
            QTreeWidgetItem(["상태", "실행 전", "-", "아직 검사 결과가 없습니다."])
        )
        result_layout.addWidget(self.windows_preflight_result, 1)
        hash_row = QFormLayout()
        self.windows_preflight_hash = QLineEdit()
        self.windows_preflight_hash.setReadOnly(True)
        self.windows_preflight_hash.setPlaceholderText("실행 후 endpoint set SHA-256 표시")
        _monospace(self.windows_preflight_hash)
        hash_row.addRow("계획 hash", self.windows_preflight_hash)
        result_layout.addLayout(hash_row)
        remote_note = QLabel(
            "원격 장비 경로 probe는 프로토콜별 실제 시작 단계에서 수행하며, 이 화면은 호스트와 "
            "listener 경계를 진단합니다. Wildcard listener는 검증된 서명 정책 발급 경로에서만 허용합니다."
        )
        remote_note.setWordWrap(True)
        result_layout.addWidget(remote_note)
        self.windows_preflight_splitter.addWidget(result)
        self.windows_preflight_splitter.setStretchFactor(0, 1)
        self.windows_preflight_splitter.setStretchFactor(1, 2)
        layout.addWidget(self.windows_preflight_splitter, 1)
        self.windows_preflight_endpoints: list[dict[str, object]] = []
        self._windows_preflight_family_changed()
        self._windows_preflight_scope_changed()
        return page

    def _windows_preflight_scope_changed(self, *_: object) -> None:
        external = self.windows_preflight_scope.currentData() == "LAB_NIC"
        for widget in (
            self.windows_preflight_interface,
            self.windows_preflight_remote_cidrs,
            self.windows_preflight_firewall_rule,
            self.windows_preflight_program,
            self.windows_preflight_lease_id,
            self.windows_preflight_lease_seconds,
        ):
            widget.setEnabled(external)
        self.windows_preflight_external_confirm.setEnabled(external or any(
            endpoint.get("scope") == "LAB_NIC"
            for endpoint in getattr(self, "windows_preflight_endpoints", [])
        ))
        if external:
            self.windows_preflight_scope_note.setText(
                "LAB NIC는 exact unicast 주소, 원격 CIDR, 기존 firewall rule과 lease가 모두 필요합니다."
            )
        else:
            self.windows_preflight_scope_note.setText(
                "Loopback은 inbound firewall 노출 없이 포트 소유·범위와 exclusive bind를 검사합니다."
            )

    def _windows_preflight_family_changed(self, *_: object) -> None:
        ipv6 = self.windows_preflight_family.currentData() == "IPV6"
        self.windows_preflight_dual_stack.setEnabled(ipv6)
        if not ipv6:
            self.windows_preflight_dual_stack.setChecked(False)
        current = self.windows_preflight_address.text().strip()
        if current in {"127.0.0.1", "::1"}:
            self.windows_preflight_address.setText("::1" if ipv6 else "127.0.0.1")

    def _windows_preflight_current_endpoint(self) -> dict[str, object]:
        external = self.windows_preflight_scope.currentData() == "LAB_NIC"
        cidrs = [
            item.strip()
            for item in self.windows_preflight_remote_cidrs.text().split(",")
            if item.strip()
        ]
        return {
            "endpoint_id": self.windows_preflight_endpoint_id.text().strip(),
            "family": self.windows_preflight_family.currentData(),
            "protocol": self.windows_preflight_protocol.currentData(),
            "address": self.windows_preflight_address.text().strip(),
            "port": self.windows_preflight_port.value(),
            "scope": self.windows_preflight_scope.currentData(),
            "dual_stack": self.windows_preflight_dual_stack.isChecked(),
            "selected_interface_index": (
                self.windows_preflight_interface.value()
                if external and self.windows_preflight_interface.value()
                else None
            ),
            "remote_cidrs": cidrs if external else [],
            "firewall_rule_name": (
                self.windows_preflight_firewall_rule.text().strip() if external else ""
            ),
            "program_path": self.windows_preflight_program.text().strip() if external else "",
            "lease_id": self.windows_preflight_lease_id.text().strip() if external else "",
            "lease_seconds": (
                self.windows_preflight_lease_seconds.value() if external else None
            ),
            "allow_dynamic_port": self.windows_preflight_dynamic.isChecked(),
        }

    def _windows_preflight_add_endpoint(self) -> None:
        endpoint = self._windows_preflight_current_endpoint()
        if not endpoint["endpoint_id"] or not endpoint["address"]:
            self._show_error(
                "WINDOWS_PREFLIGHT_ENDPOINT_REQUIRED",
                "Endpoint ID와 bind 주소를 입력하세요.",
            )
            return
        existing = next(
            (
                index
                for index, item in enumerate(self.windows_preflight_endpoints)
                if item.get("endpoint_id") == endpoint["endpoint_id"]
            ),
            None,
        )
        if existing is None:
            self.windows_preflight_endpoints.append(endpoint)
        else:
            self.windows_preflight_endpoints[existing] = endpoint
        self._render_windows_preflight_endpoints()
        row = existing if existing is not None else len(self.windows_preflight_endpoints) - 1
        self.windows_preflight_table.selectRow(row)
        self.windows_preflight_summary.setText(
            "계획이 변경되었습니다. 현재 endpoint 전체를 다시 점검하세요."
        )
        self.windows_preflight_hash.clear()
        self.windows_preflight_run_button.setEnabled(True)

    def _render_windows_preflight_endpoints(self) -> None:
        self.windows_preflight_table.setRowCount(len(self.windows_preflight_endpoints))
        for row, endpoint in enumerate(self.windows_preflight_endpoints):
            values = (
                endpoint.get("endpoint_id"),
                endpoint.get("family"),
                endpoint.get("protocol"),
                endpoint.get("address"),
                endpoint.get("port"),
                endpoint.get("scope"),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, endpoint)
                self.windows_preflight_table.setItem(row, column, item)
        has_external = any(
            endpoint.get("scope") == "LAB_NIC"
            for endpoint in self.windows_preflight_endpoints
        )
        self.windows_preflight_external_confirm.setEnabled(has_external)
        if not has_external:
            self.windows_preflight_external_confirm.setChecked(False)
        self.windows_preflight_run_button.setEnabled(bool(self.windows_preflight_endpoints))
        self.windows_preflight_remove_button.setEnabled(
            self.windows_preflight_table.currentRow() >= 0
        )

    def _windows_preflight_endpoint_selected(self) -> None:
        row = self.windows_preflight_table.currentRow()
        self.windows_preflight_remove_button.setEnabled(row >= 0)
        if not 0 <= row < len(self.windows_preflight_endpoints):
            return
        endpoint = self.windows_preflight_endpoints[row]
        self.windows_preflight_endpoint_id.setText(str(endpoint.get("endpoint_id", "")))
        for combo, value in (
            (self.windows_preflight_family, endpoint.get("family")),
            (self.windows_preflight_protocol, endpoint.get("protocol")),
            (self.windows_preflight_scope, endpoint.get("scope")),
        ):
            index = combo.findData(value)
            if index >= 0:
                combo.setCurrentIndex(index)
        self.windows_preflight_address.setText(str(endpoint.get("address", "")))
        self.windows_preflight_port.setValue(int(endpoint.get("port", 1)))
        self.windows_preflight_dual_stack.setChecked(bool(endpoint.get("dual_stack")))
        self.windows_preflight_interface.setValue(
            int(endpoint.get("selected_interface_index") or 0)
        )
        self.windows_preflight_dynamic.setChecked(bool(endpoint.get("allow_dynamic_port")))
        cidrs = endpoint.get("remote_cidrs", [])
        self.windows_preflight_remote_cidrs.setText(
            ", ".join(str(value) for value in cidrs) if isinstance(cidrs, list) else ""
        )
        self.windows_preflight_firewall_rule.setText(
            str(endpoint.get("firewall_rule_name") or "")
        )
        self.windows_preflight_program.setText(str(endpoint.get("program_path") or ""))
        self.windows_preflight_lease_id.setText(str(endpoint.get("lease_id") or ""))
        self.windows_preflight_lease_seconds.setValue(
            int(endpoint.get("lease_seconds") or 300)
        )
        self._windows_preflight_scope_changed()

    def _windows_preflight_remove_endpoint(self) -> None:
        row = self.windows_preflight_table.currentRow()
        if not 0 <= row < len(self.windows_preflight_endpoints):
            return
        del self.windows_preflight_endpoints[row]
        self._render_windows_preflight_endpoints()
        self.windows_preflight_summary.setText(
            "계획이 변경되었습니다. 남은 endpoint 전체를 다시 점검하세요."
            if self.windows_preflight_endpoints
            else "Endpoint를 하나 이상 추가한 뒤 사전점검을 실행하세요."
        )
        self.windows_preflight_hash.clear()

    def _run_windows_preflight(self) -> None:
        if not self.windows_preflight_endpoints:
            self._show_error(
                "WINDOWS_PREFLIGHT_ENDPOINTS_REQUIRED",
                "검사할 endpoint를 하나 이상 추가하세요.",
            )
            return
        external = any(
            endpoint.get("scope") == "LAB_NIC"
            for endpoint in self.windows_preflight_endpoints
        )
        if external and not self.windows_preflight_external_confirm.isChecked():
            self._show_error(
                "WINDOWS_PREFLIGHT_EXTERNAL_CONFIRMATION_REQUIRED",
                "LAB NIC와 기존 firewall rule을 검사하는 데 동의하세요.",
            )
            return
        payload = {
            "endpoints": self.windows_preflight_endpoints,
            "external_listener_confirmed": (
                self.windows_preflight_external_confirm.isChecked()
            ),
        }
        self._start(
            "Windows 환경 사전점검",
            lambda: self.client.request(
                "POST", "/v1/windows/preflights", payload=payload, mutation=True
            ),
            self._windows_preflight_finished,
            self.windows_preflight_run_button,
        )

    def _windows_preflight_finished(self, response: CliApiResponse) -> None:
        result = response.body.get("preflight", {})
        if not isinstance(result, dict):
            self._show_error(
                "WINDOWS_PREFLIGHT_RESPONSE_INVALID",
                "Windows 사전점검 결과가 없습니다.",
            )
            return
        self.windows_preflight_result.clear()
        for label, key in (("Local", "local"), ("Firewall", "firewall"), ("Remote", "remote")):
            axis = result.get(key, {})
            if not isinstance(axis, dict):
                continue
            state = str(axis.get("state", "-"))
            state_label = {
                "LOCAL_BOUND": "BOUND",
                "LOCAL_BIND_FAILED": "BIND FAILED",
                "FIREWALL_SCOPED": "SCOPED",
                "FIREWALL_BLOCKED": "BLOCKED",
                "FIREWALL_UNVERIFIED": "UNVERIFIED",
                "REMOTE_PROBE_VERIFIED": "VERIFIED",
                "REMOTE_PROBE_UNVERIFIED": "UNVERIFIED",
                "REMOTE_PROBE_FAILED": "FAILED",
            }.get(state, state)
            values = [
                label,
                state_label,
                str(axis.get("error_code") or "-"),
                str(axis.get("reason", "-")),
            ]
            item = QTreeWidgetItem(values)
            for column, value in enumerate(values):
                item.setToolTip(column, value)
            item.setToolTip(1, state)
            self.windows_preflight_result.addTopLevelItem(item)
        issues = result.get("issues", [])
        if isinstance(issues, list):
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                values = [
                    "Issue",
                    str(issue.get("code", "-")),
                    str(issue.get("endpoint_id") or "전체"),
                    str(issue.get("reason", "-")),
                ]
                item = QTreeWidgetItem(values)
                for column, value in enumerate(values):
                    item.setToolTip(column, value)
                self.windows_preflight_result.addTopLevelItem(item)
        ready = bool(result.get("ready"))
        released = bool(result.get("diagnostic_socket_released"))
        self.windows_preflight_summary.setText(
            f"{'READY' if ready else 'NOT READY'} | endpoint {len(self.windows_preflight_endpoints)}개 | "
            f"호스트 변경 없음 | 확인 socket {'해제됨' if released else '상태 불명'}"
        )
        self.windows_preflight_hash.setText(str(result.get("endpoint_set_sha256", "")))
        self.windows_preflight_hash.setCursorPosition(0)
        self.status_label.setText(
            "● Windows 환경 사전점검 READY"
            if ready
            else "! Windows 환경 사전점검 NOT READY, 결과를 확인하세요."
        )

    def _performance_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        self.performance_page_title = _page_title("성능 증거 판정")
        heading.addWidget(self.performance_page_title)
        heading.addStretch(1)
        self.performance_refresh_button = QPushButton("프로필 새로 고침")
        self.performance_refresh_button.clicked.connect(self._load_performance_profiles)
        heading.addWidget(self.performance_refresh_button)
        layout.addLayout(heading)
        description = QLabel(
            "고정 V1 프로필과 독립 generator가 수집한 환경·counter 측정 JSON을 대조합니다. "
            "Workbench는 부하나 측정값을 대신 만들지 않으며 PASS, UNSUPPORTED, "
            "INCONCLUSIVE 판정과 원인을 그대로 표시합니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        self.performance_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.performance_splitter.setChildrenCollapsible(False)

        catalog = QWidget()
        catalog_layout = QVBoxLayout(catalog)
        catalog_layout.setContentsMargins(0, 0, 0, 0)
        catalog_layout.setSpacing(8)
        catalog_layout.addWidget(QLabel("고정 V1 프로필 17개"))
        self.performance_profile_table = QTableWidget(0, 4)
        self.performance_profile_table.setHorizontalHeaderLabels(
            ["프로필", "프로토콜", "축", "지속 목표"]
        )
        self.performance_profile_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.performance_profile_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.performance_profile_table.setAlternatingRowColors(True)
        self.performance_profile_table.setAccessibleName("고정 V1 성능 프로필")
        self.performance_profile_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.performance_profile_table.itemSelectionChanged.connect(
            self._performance_profile_selected
        )
        catalog_layout.addWidget(self.performance_profile_table, 1)
        self.performance_profile_detail = QLabel("프로필을 선택하면 고정 입력 계약을 표시합니다.")
        self.performance_profile_detail.setWordWrap(True)
        catalog_layout.addWidget(self.performance_profile_detail)
        self.performance_template_button = QPushButton("선택 프로필 입력 템플릿")
        self.performance_template_button.setEnabled(False)
        self.performance_template_button.clicked.connect(self._load_performance_template)
        catalog_layout.addWidget(self.performance_template_button)
        self.performance_splitter.addWidget(catalog)

        evaluator = QWidget()
        evaluator_layout = QVBoxLayout(evaluator)
        evaluator_layout.setContentsMargins(0, 0, 0, 0)
        evaluator_layout.setSpacing(8)
        input_actions = QHBoxLayout()
        self.performance_open_plan_button = QPushButton("계획 JSON 열기")
        self.performance_open_plan_button.clicked.connect(self._open_performance_plan)
        input_actions.addWidget(self.performance_open_plan_button)
        self.performance_open_observations_button = QPushButton("측정 JSON 열기")
        self.performance_open_observations_button.clicked.connect(
            self._open_performance_observations
        )
        input_actions.addWidget(self.performance_open_observations_button)
        self.performance_evaluate_button = QPushButton("측정 증거 판정")
        self.performance_evaluate_button.setAccessibleName("성능 측정 증거 판정 실행")
        self.performance_evaluate_button.clicked.connect(self._evaluate_performance)
        input_actions.addWidget(self.performance_evaluate_button)
        input_actions.addStretch(1)
        evaluator_layout.addLayout(input_actions)

        self.performance_input_tabs = QTabWidget()
        self.performance_plan_editor = QPlainTextEdit()
        self.performance_plan_editor.setPlaceholderText(
            "netverify-performance-plan/v1 계획 JSON을 입력하거나 파일에서 여십시오."
        )
        self.performance_plan_editor.setAccessibleName("성능 측정 계획 JSON")
        _monospace(self.performance_plan_editor)
        self.performance_input_tabs.addTab(self.performance_plan_editor, "계획 JSON")
        self.performance_observations_editor = QPlainTextEdit()
        self.performance_observations_editor.setPlaceholderText(
            "sustained·burst 측정 observation 배열을 입력하거나 파일에서 여십시오."
        )
        self.performance_observations_editor.setAccessibleName("성능 측정 observation JSON")
        _monospace(self.performance_observations_editor)
        self.performance_input_tabs.addTab(
            self.performance_observations_editor, "측정 JSON"
        )
        evaluator_layout.addWidget(self.performance_input_tabs, 1)

        self.performance_result_summary = QLabel(
            "아직 판정하지 않았습니다. 템플릿의 빈 값은 실제 측정값으로 교체해야 합니다."
        )
        self.performance_result_summary.setWordWrap(True)
        evaluator_layout.addWidget(self.performance_result_summary)
        self.performance_result_tree = QTreeWidget()
        self.performance_result_tree.setHeaderLabels(
            ["구간", "판정", "달성 / 안정", "목표", "원인·경고·counter"]
        )
        self.performance_result_tree.setAlternatingRowColors(True)
        self.performance_result_tree.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.performance_result_tree.setAccessibleName("성능 증거 판정 결과")
        for column in range(4):
            self.performance_result_tree.header().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.performance_result_tree.header().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )
        evaluator_layout.addWidget(self.performance_result_tree, 1)
        result_footer = QHBoxLayout()
        result_footer.addWidget(QLabel("Manifest SHA-256"))
        self.performance_manifest_hash = QLineEdit()
        self.performance_manifest_hash.setReadOnly(True)
        self.performance_manifest_hash.setPlaceholderText("판정 후 표시")
        _monospace(self.performance_manifest_hash)
        result_footer.addWidget(self.performance_manifest_hash, 1)
        self.performance_save_button = QPushButton("판정 JSON 저장")
        self.performance_save_button.setEnabled(False)
        self.performance_save_button.clicked.connect(self._save_performance_evaluation)
        result_footer.addWidget(self.performance_save_button)
        evaluator_layout.addLayout(result_footer)
        self.performance_splitter.addWidget(evaluator)
        self.performance_splitter.setStretchFactor(0, 1)
        self.performance_splitter.setStretchFactor(1, 2)
        layout.addWidget(self.performance_splitter, 1)
        return page

    def _load_performance_profiles(self) -> None:
        self._start(
            "성능 프로필 불러오기",
            lambda: self.client.request("GET", "/v1/performance/profiles"),
            self._performance_profiles_loaded,
            self.performance_refresh_button,
        )

    def _performance_profiles_loaded(self, response: CliApiResponse) -> None:
        items = response.body.get("items", [])
        self.performance_profiles = [
            item for item in items if isinstance(item, dict)
        ] if isinstance(items, list) else []
        self.performance_profile_table.setRowCount(len(self.performance_profiles))
        for row, profile in enumerate(self.performance_profiles):
            target = f"{profile.get('sustained_target', '-')} {profile.get('target_unit', '')}"
            values = [
                profile.get("profile_id", "-"),
                profile.get("protocol", "-"),
                profile.get("axis", "-"),
                target,
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.performance_profile_table.setItem(row, column, item)
        if self.performance_profiles:
            self.performance_profile_table.selectRow(0)
        self.status_label.setText(
            f"● 고정 V1 성능 프로필 {len(self.performance_profiles)}개 준비됨"
        )

    def _performance_profile_selected(self) -> None:
        row = self.performance_profile_table.currentRow()
        valid = 0 <= row < len(self.performance_profiles)
        self.performance_template_button.setEnabled(valid)
        if not valid:
            self.performance_profile_detail.setText(
                "프로필을 선택하면 고정 입력 계약을 표시합니다."
            )
            return
        profile = self.performance_profiles[row]
        duration = _duration_label(profile.get("sustained_duration_ns"))
        burst = profile.get("burst_target")
        contract = profile.get("input_contract", {})
        contract_text = ", ".join(
            f"{key}={value}" for key, value in contract.items()
        ) if isinstance(contract, dict) else "-"
        self.performance_profile_detail.setText(
            f"지속 {duration} | burst {burst if burst is not None else '없음'} | "
            f"입력 계약: {contract_text or '-'}"
        )

    def _load_performance_template(self) -> None:
        row = self.performance_profile_table.currentRow()
        if not 0 <= row < len(self.performance_profiles):
            return
        profile_id = quote(str(self.performance_profiles[row].get("profile_id", "")), safe="")
        self._start(
            "성능 입력 템플릿 만들기",
            lambda: self.client.request(
                "GET", f"/v1/performance/template?profile_id={profile_id}"
            ),
            self._performance_template_loaded,
            self.performance_template_button,
        )

    def _performance_template_loaded(self, response: CliApiResponse) -> None:
        template = response.body.get("template", {})
        if not isinstance(template, dict):
            self._show_error(
                "PERFORMANCE_TEMPLATE_INVALID", "성능 입력 템플릿 응답이 올바르지 않습니다."
            )
            return
        self.performance_plan_editor.setPlainText(
            json.dumps(template.get("plan", {}), ensure_ascii=False, indent=2)
        )
        self.performance_observations_editor.setPlainText(
            json.dumps(template.get("observations", []), ensure_ascii=False, indent=2)
        )
        self.performance_input_tabs.setCurrentIndex(0)
        self.performance_result_summary.setText(str(template.get("instructions", "")))
        self.performance_result_tree.clear()
        self.performance_manifest_hash.clear()
        self.performance_evaluation = None
        self.performance_save_button.setEnabled(False)
        self.status_label.setText("● 성능 입력 템플릿 준비됨, 빈 값을 실제 측정값으로 교체하세요")

    def _open_performance_plan(self) -> None:
        value = self._read_performance_json_file("성능 계획 JSON 선택")
        if value is None:
            return
        if isinstance(value, dict) and isinstance(value.get("plan"), dict):
            value = value["plan"]
        if not isinstance(value, dict):
            self._show_error("PERFORMANCE_PLAN_INVALID", "계획 JSON 객체가 필요합니다.")
            return
        self.performance_plan_editor.setPlainText(
            json.dumps(value, ensure_ascii=False, indent=2)
        )

    def _open_performance_observations(self) -> None:
        value = self._read_performance_json_file("성능 측정 JSON 선택")
        if value is None:
            return
        if isinstance(value, dict) and isinstance(value.get("observations"), list):
            value = value["observations"]
        if not isinstance(value, list):
            self._show_error(
                "PERFORMANCE_OBSERVATIONS_INVALID", "측정 observation 배열이 필요합니다."
            )
            return
        self.performance_observations_editor.setPlainText(
            json.dumps(value, ensure_ascii=False, indent=2)
        )

    def _read_performance_json_file(self, title: str) -> object | None:
        file_path, _ = QFileDialog.getOpenFileName(
            self, title, "", "JSON (*.json);;모든 파일 (*)"
        )
        if not file_path:
            return None
        try:
            with open(file_path, encoding="utf-8-sig") as stream:
                source = stream.read(4 * 1024 * 1024 + 1)
            if len(source) > 4 * 1024 * 1024:
                raise ValueError("성능 JSON 파일은 4 MiB 이하여야 합니다.")
            return json.loads(source)
        except (OSError, UnicodeError, ValueError) as error:
            self._show_error("PERFORMANCE_JSON_INVALID", str(error))
            return None

    def _evaluate_performance(self) -> None:
        try:
            plan = json.loads(self.performance_plan_editor.toPlainText())
            observations = json.loads(
                self.performance_observations_editor.toPlainText()
            )
        except json.JSONDecodeError as error:
            self._show_error(
                "PERFORMANCE_JSON_INVALID",
                f"JSON {error.lineno}행 {error.colno}열: {error.msg}",
            )
            return
        if not isinstance(plan, dict) or not isinstance(observations, list):
            self._show_error(
                "PERFORMANCE_INPUT_INVALID", "계획 객체와 측정 observation 배열이 필요합니다."
            )
            return
        self._start(
            "성능 측정 증거 판정",
            lambda: self.client.request(
                "POST",
                "/v1/performance/evaluations",
                payload={"plan": plan, "observations": observations},
                mutation=True,
            ),
            self._performance_evaluated,
            self.performance_evaluate_button,
        )

    def _performance_evaluated(self, response: CliApiResponse) -> None:
        evaluation = response.body.get("evaluation", {})
        if not isinstance(evaluation, dict):
            self._show_error(
                "PERFORMANCE_RESPONSE_INVALID", "성능 판정 결과가 올바르지 않습니다."
            )
            return
        self.performance_evaluation = evaluation
        self.performance_result_tree.clear()
        results = evaluation.get("phase_results", [])
        for phase in results if isinstance(results, list) else []:
            if not isinstance(phase, dict):
                continue
            achieved = f"{phase.get('achieved_value', '-')} / {phase.get('actual_stable_value', '-')}"
            target = f"{phase.get('target_value', '-')} {phase.get('target_unit', '')}"
            causes = phase.get("causes", [])
            warnings = phase.get("warnings", [])
            checks = phase.get("counter_checks", [])
            details = []
            if isinstance(causes, list):
                details.extend(f"원인: {value}" for value in causes)
            if isinstance(warnings, list):
                details.extend(f"경고: {value}" for value in warnings)
            if not details:
                details.append("목표·손실·자원·필수 counter 기준 충족")
            values = [
                str(phase.get("phase", "-")),
                str(phase.get("verdict", "-")).upper(),
                achieved,
                target,
                " | ".join(details),
            ]
            item = QTreeWidgetItem(values)
            for column, value in enumerate(values):
                item.setToolTip(column, value)
            for check in checks if isinstance(checks, list) else []:
                if not isinstance(check, dict):
                    continue
                check_text = (
                    f"{check.get('left_stage', '-')} → {check.get('right_stage', '-')} | "
                    f"delta {check.get('delta', '-')} | {check.get('comparison_scope', '-')}"
                )
                child = QTreeWidgetItem(["counter", "", "", "", check_text])
                child.setToolTip(4, check_text)
                item.addChild(child)
            self.performance_result_tree.addTopLevelItem(item)
        verdict = str(evaluation.get("verdict", "-")).upper()
        profile_id = str(evaluation.get("profile_id", "-"))
        self.performance_result_summary.setText(
            f"{verdict} | {profile_id} | 제공된 독립 측정 증거만 판정했으며 "
            "Workbench가 부하 또는 측정을 실행하지 않았습니다."
        )
        self.performance_manifest_hash.setText(
            str(evaluation.get("manifest_sha256", ""))
        )
        self.performance_manifest_hash.setCursorPosition(0)
        self.performance_save_button.setEnabled(True)
        self.status_label.setText(f"● 성능 증거 판정 {verdict}")

    def _save_performance_evaluation(self) -> None:
        if self.performance_evaluation is None:
            return
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "성능 판정 JSON 저장",
            f"performance-{self.performance_evaluation.get('profile_id', 'result')}.json",
            "JSON (*.json)",
        )
        if not file_path:
            return
        try:
            with open(file_path, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(
                    self.performance_evaluation,
                    stream,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                stream.write("\n")
        except OSError as error:
            self._show_error("PERFORMANCE_SAVE_FAILED", str(error))
            return
        self.status_label.setText(f"● 성능 판정 JSON 저장 완료 · {file_path}")

    def _vault_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        self.vault_page_title = _page_title("자격 증명 Vault")
        heading.addWidget(self.vault_page_title)
        heading.addStretch(1)
        self.vault_refresh_button = QPushButton("Vault 새로 고침")
        self.vault_refresh_button.clicked.connect(self._load_vault_data)
        heading.addWidget(self.vault_refresh_button)
        layout.addLayout(heading)
        description = QLabel(
            "현재 Windows 사용자 DPAPI로 보호되는 프로토콜 자격 증명을 관리합니다. "
            "비밀값은 목록·응답·감사에 반환하지 않으며 같은 ID의 새 버전으로 교체하거나 "
            "명시적으로 폐기할 수 있습니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        self.vault_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.vault_splitter.setChildrenCollapsible(False)

        editor_scroll = QScrollArea()
        editor_scroll.setWidgetResizable(True)
        editor_scroll.setFrameShape(QFrame.Shape.NoFrame)
        editor_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        editor = QWidget()
        editor.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        editor_layout = QVBoxLayout(editor)
        editor_layout.setContentsMargins(0, 0, 8, 0)
        editor_layout.setSpacing(8)
        form = QFormLayout()
        self.vault_kind = QComboBox()
        for label, kind in (
            ("CLI 비밀번호", "CLI_PASSWORD"),
            ("파일 전송 비밀번호", "FILE_TRANSFER_PASSWORD"),
            ("NETCONF 비밀번호", "NETCONF_PASSWORD"),
            ("NETCONF 개인키", "NETCONF_PRIVATE_KEY"),
            ("SNMP community", "SNMP_COMMUNITY"),
            ("SNMPv3 USM", "SNMP_USM"),
            ("RADIUS 공유 비밀", "RADIUS_SHARED_SECRET"),
            ("TACACS+ 공유 비밀", "TACACS_SHARED_SECRET"),
        ):
            self.vault_kind.addItem(label, kind)
        self.vault_kind.currentIndexChanged.connect(self._vault_kind_changed)
        form.addRow("종류", self.vault_kind)
        self.vault_label = QLineEdit()
        self.vault_label.setPlaceholderText("운영자가 식별할 수 있는 이름")
        form.addRow("표시 이름", self.vault_label)
        self.vault_public_label = QLabel("사용자 이름")
        self.vault_public_value = QLineEdit()
        form.addRow(self.vault_public_label, self.vault_public_value)
        self.vault_primary_label = QLabel("비밀번호")
        self.vault_primary_secret = QLineEdit()
        self.vault_primary_secret.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(self.vault_primary_label, self.vault_primary_secret)
        self.vault_secondary_label = QLabel("암호화 암호")
        self.vault_secondary_secret = QLineEdit()
        self.vault_secondary_secret.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(self.vault_secondary_label, self.vault_secondary_secret)
        self.vault_private_key_label = QLabel("PEM 개인키")
        self.vault_private_key = QPlainTextEdit()
        self.vault_private_key.setPlaceholderText(
            "OpenSSH 또는 PEM 개인키를 입력하십시오. 저장 후 평문은 다시 표시되지 않습니다."
        )
        self.vault_private_key.setFixedHeight(
            self.tokens.number("size", "control") * 4
        )
        _monospace(self.vault_private_key)
        form.addRow(self.vault_private_key_label, self.vault_private_key)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        editor_layout.addLayout(form)
        self.vault_secret_note = QLabel(
            "교체할 때도 모든 비밀 필드를 다시 입력해야 합니다. 기존 비밀은 화면으로 복원하지 않습니다."
        )
        self.vault_secret_note.setWordWrap(True)
        editor_layout.addWidget(self.vault_secret_note)
        editor_actions = QVBoxLayout()
        self.vault_new_button = QPushButton("새 항목")
        self.vault_new_button.clicked.connect(self._new_vault_credential)
        editor_actions.addWidget(self.vault_new_button)
        self.vault_save_button = QPushButton("새 자격 증명 저장")
        self.vault_save_button.setAccessibleName("암호화 Vault 자격 증명 저장 또는 교체")
        self.vault_save_button.clicked.connect(self._save_vault_credential)
        editor_actions.addWidget(self.vault_save_button)
        editor_layout.addLayout(editor_actions)
        self.vault_editor_status = QLabel("새 자격 증명을 입력하십시오.")
        self.vault_editor_status.setWordWrap(True)
        editor_layout.addWidget(self.vault_editor_status)
        editor_layout.addStretch(1)
        editor_scroll.setWidget(editor)
        self.vault_splitter.addWidget(editor_scroll)

        records = QWidget()
        records_layout = QVBoxLayout(records)
        records_layout.setContentsMargins(0, 0, 0, 0)
        records_layout.setSpacing(8)
        self.vault_tabs = QTabWidget()
        credential_tab = QWidget()
        credential_layout = QVBoxLayout(credential_tab)
        credential_layout.setContentsMargins(0, 8, 0, 0)
        self.vault_table = QTableWidget(0, 6)
        self.vault_table.setHorizontalHeaderLabels(
            ["이름", "종류", "공개 필드", "버전", "비밀 필드", "갱신 시각"]
        )
        self.vault_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.vault_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.vault_table.setAlternatingRowColors(True)
        self.vault_table.setAccessibleName("DPAPI Vault 자격 증명 목록")
        self.vault_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.vault_table.itemSelectionChanged.connect(self._vault_credential_selected)
        credential_layout.addWidget(self.vault_table, 1)
        delete_row = QHBoxLayout()
        self.vault_delete_confirm = QCheckBox(
            "선택 자격 증명을 폐기하면 기존 참조가 실패할 수 있음을 확인합니다."
        )
        self.vault_delete_confirm.setEnabled(False)
        self.vault_delete_confirm.toggled.connect(self._vault_delete_confirmation_changed)
        delete_row.addWidget(self.vault_delete_confirm, 1)
        self.vault_delete_button = QPushButton("선택 항목 폐기")
        self.vault_delete_button.setEnabled(False)
        self.vault_delete_button.clicked.connect(self._delete_vault_credential)
        delete_row.addWidget(self.vault_delete_button)
        credential_layout.addLayout(delete_row)
        self.vault_tabs.addTab(credential_tab, "자격 증명")

        audit_tab = QWidget()
        audit_layout = QVBoxLayout(audit_tab)
        audit_layout.setContentsMargins(0, 8, 0, 0)
        audit_note = QLabel(
            "프로토콜이 비밀을 요청한 허용·거부 기록입니다. 평문 비밀과 Windows SID는 표시하지 않습니다."
        )
        audit_note.setWordWrap(True)
        audit_layout.addWidget(audit_note)
        self.vault_audit_table = QTableWidget(0, 6)
        self.vault_audit_table.setHorizontalHeaderLabels(
            ["시각", "자격 증명", "버전", "목적", "결과", "사유 코드"]
        )
        self.vault_audit_table.setAlternatingRowColors(True)
        self.vault_audit_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.vault_audit_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.vault_audit_table.setAccessibleName("Vault 비밀 접근 감사")
        self.vault_audit_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        audit_layout.addWidget(self.vault_audit_table, 1)
        self.vault_tabs.addTab(audit_tab, "접근 감사")
        records_layout.addWidget(self.vault_tabs, 1)
        self.vault_summary = QLabel("Vault 목록을 불러오는 중입니다.")
        self.vault_summary.setWordWrap(True)
        records_layout.addWidget(self.vault_summary)
        self.vault_splitter.addWidget(records)
        self.vault_splitter.setStretchFactor(0, 1)
        self.vault_splitter.setStretchFactor(1, 2)
        layout.addWidget(self.vault_splitter, 1)
        self._vault_kind_changed()
        return page

    def _vault_kind_changed(self, *_: object) -> None:
        kind = self.vault_kind.currentData()
        has_public = kind in {
            "CLI_PASSWORD",
            "FILE_TRANSFER_PASSWORD",
            "NETCONF_PASSWORD",
            "NETCONF_PRIVATE_KEY",
            "SNMP_USM",
        }
        private_key = kind == "NETCONF_PRIVATE_KEY"
        secondary = kind in {"NETCONF_PRIVATE_KEY", "SNMP_USM"}
        primary = not private_key
        self.vault_public_label.setVisible(has_public)
        self.vault_public_value.setVisible(has_public)
        self.vault_public_label.setText(
            "USM 사용자" if kind == "SNMP_USM" else "사용자 이름"
        )
        self.vault_primary_label.setVisible(primary)
        self.vault_primary_secret.setVisible(primary)
        self.vault_private_key_label.setVisible(private_key)
        self.vault_private_key.setVisible(private_key)
        self.vault_secondary_label.setVisible(secondary)
        self.vault_secondary_secret.setVisible(secondary)
        self.vault_primary_label.setText(
            {
                "SNMP_COMMUNITY": "Community",
                "SNMP_USM": "인증 암호",
                "RADIUS_SHARED_SECRET": "공유 비밀",
                "TACACS_SHARED_SECRET": "공유 비밀",
            }.get(str(kind), "비밀번호")
        )
        self.vault_secondary_label.setText(
            "개인키 Passphrase" if private_key else "암호화 암호"
        )

    def _load_vault_data(self) -> None:
        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            credentials = self.client.request("GET", "/v1/credentials")
            audits = self.client.request("GET", "/v1/credential-audits?limit=500")
            _require_ok(credentials)
            _require_ok(audits)
            return credentials, audits

        self._start(
            "자격 증명 Vault 불러오기",
            operation,
            self._vault_data_loaded,
            self.vault_refresh_button,
        )

    def _vault_data_loaded(self, responses: object) -> None:
        if not isinstance(responses, tuple) or len(responses) != 2:
            self._show_error("VAULT_RESPONSE_INVALID", "Vault 응답이 올바르지 않습니다.")
            return
        credentials, audits = responses
        self.vault_credentials = [
            item
            for item in credentials.body.get("items", [])
            if isinstance(item, dict)
        ]
        self.vault_audits = [
            item for item in audits.body.get("items", []) if isinstance(item, dict)
        ]
        self.vault_table.setRowCount(len(self.vault_credentials))
        for row, credential in enumerate(self.vault_credentials):
            public = credential.get("public_fields", {})
            public_text = ", ".join(
                f"{key}={value}" for key, value in public.items()
            ) if isinstance(public, dict) else ""
            secret_names = credential.get("secret_field_names", [])
            values = [
                credential.get("label", "-"),
                credential.get("kind", "-"),
                public_text or "없음",
                credential.get("version", "-"),
                ", ".join(str(value) for value in secret_names)
                if isinstance(secret_names, list)
                else "-",
                _timestamp_ns(credential.get("updated_at_ns")),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.vault_table.setItem(row, column, item)
        labels = {
            str(item.get("credential_id", "")): str(item.get("label", "-"))
            for item in self.vault_credentials
        }
        self.vault_audit_table.setRowCount(len(self.vault_audits))
        for row, audit in enumerate(self.vault_audits):
            credential_id = str(audit.get("credential_id", ""))
            values = [
                _timestamp_ns(audit.get("timestamp_ns")),
                labels.get(credential_id, credential_id),
                audit.get("credential_version") or "-",
                audit.get("purpose", "-"),
                audit.get("outcome", "-"),
                audit.get("reason_code", "-"),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.vault_audit_table.setItem(row, column, item)
        self.vault_summary.setText(
            f"현재 자격 증명 {len(self.vault_credentials)}개 | 비밀 접근 감사 {len(self.vault_audits)}건 | "
            "평문 비밀 반환 0건"
        )
        self.status_label.setText("● 자격 증명 Vault 준비됨")

    def _vault_credential_selected(self) -> None:
        row = self.vault_table.currentRow()
        if not 0 <= row < len(self.vault_credentials):
            return
        credential = self.vault_credentials[row]
        self.vault_selected_credential = credential
        kind = str(credential.get("kind", ""))
        index = self.vault_kind.findData(kind)
        self.vault_kind.setCurrentIndex(index if index >= 0 else 0)
        self.vault_kind.setEnabled(False)
        self.vault_label.setText(str(credential.get("label", "")))
        public = credential.get("public_fields", {})
        if isinstance(public, dict):
            self.vault_public_value.setText(
                str(public.get("username") or public.get("user_name") or "")
            )
        self._clear_vault_secret_inputs()
        self.vault_save_button.setText("선택 자격 증명 교체")
        self.vault_save_button.setEnabled(index >= 0)
        self.vault_delete_confirm.setChecked(False)
        self.vault_delete_confirm.setEnabled(True)
        self.vault_delete_button.setEnabled(False)
        self.vault_editor_status.setText(
            f"버전 {credential.get('version', '-')}을 선택했습니다. 교체하면 같은 ID의 다음 버전이 생성됩니다."
        )

    def _new_vault_credential(self) -> None:
        self.vault_table.clearSelection()
        self.vault_selected_credential = None
        self.vault_kind.setEnabled(True)
        self.vault_kind.setCurrentIndex(0)
        self.vault_label.clear()
        self.vault_public_value.clear()
        self._clear_vault_secret_inputs()
        self.vault_save_button.setText("새 자격 증명 저장")
        self.vault_save_button.setEnabled(True)
        self.vault_delete_confirm.setChecked(False)
        self.vault_delete_confirm.setEnabled(False)
        self.vault_delete_button.setEnabled(False)
        self.vault_editor_status.setText("새 자격 증명을 입력하십시오.")

    def _vault_payload(self) -> dict[str, object]:
        kind = str(self.vault_kind.currentData())
        payload: dict[str, object] = {
            "kind": kind,
            "label": self.vault_label.text().strip(),
        }
        public = self.vault_public_value.text().strip()
        primary = self.vault_primary_secret.text()
        secondary = self.vault_secondary_secret.text()
        if kind in {"CLI_PASSWORD", "FILE_TRANSFER_PASSWORD", "NETCONF_PASSWORD"}:
            payload.update({"username": public, "password": primary})
        elif kind == "NETCONF_PRIVATE_KEY":
            payload.update(
                {
                    "username": public,
                    "private_key": self.vault_private_key.toPlainText().strip(),
                    "passphrase": secondary,
                }
            )
        elif kind == "SNMP_COMMUNITY":
            payload["community"] = primary
        elif kind == "SNMP_USM":
            payload.update(
                {
                    "user_name": public,
                    "auth_passphrase": primary,
                    "privacy_passphrase": secondary,
                }
            )
        else:
            payload["shared_secret"] = primary
        return payload

    def _save_vault_credential(self) -> None:
        payload = self._vault_payload()
        selected = self.vault_selected_credential
        if selected is None:
            operation = lambda: self.client.request(
                "POST", "/v1/credentials", payload=payload, mutation=True
            )
            label = "자격 증명 저장"
        else:
            payload["expected_version"] = int(selected.get("version", 0))
            credential_id = quote(str(selected.get("credential_id", "")), safe="")
            operation = lambda: self.client.request(
                "POST",
                f"/v1/credentials/{credential_id}:rotate",
                payload=payload,
                mutation=True,
            )
            label = "자격 증명 교체"
        self._clear_vault_secret_inputs()
        self._start(
            label,
            operation,
            self._vault_credential_saved,
            self.vault_save_button,
        )

    def _vault_credential_saved(self, response: CliApiResponse) -> None:
        credential = response.body.get("credential", {})
        version = credential.get("version", "-") if isinstance(credential, dict) else "-"
        self._new_vault_credential()
        self._load_vault_data()
        self.status_label.setText(f"● 자격 증명 Vault 버전 {version} 저장 완료")

    def _clear_vault_secret_inputs(self) -> None:
        self.vault_primary_secret.clear()
        self.vault_secondary_secret.clear()
        self.vault_private_key.clear()

    def _vault_delete_confirmation_changed(self, checked: bool) -> None:
        self.vault_delete_button.setEnabled(
            checked and self.vault_selected_credential is not None
        )

    def _delete_vault_credential(self) -> None:
        credential = self.vault_selected_credential
        if credential is None or not self.vault_delete_confirm.isChecked():
            return
        credential_id = quote(str(credential.get("credential_id", "")), safe="")
        payload = {
            "expected_version": int(credential.get("version", 0)),
            "confirmed": True,
        }
        self._start(
            "자격 증명 폐기",
            lambda: self.client.request(
                "POST",
                f"/v1/credentials/{credential_id}:delete",
                payload=payload,
                mutation=True,
            ),
            self._vault_credential_deleted,
            self.vault_delete_button,
        )

    def _vault_credential_deleted(self, _: CliApiResponse) -> None:
        self._new_vault_credential()
        self._load_vault_data()
        self.status_label.setText("● 자격 증명이 폐기되었습니다")

    def _reset_analytics_query(self, *_: object) -> None:
        self.analytics_sync_epoch += 1
        self.analytics_items = []
        self.analytics_evidence = {}
        self.analytics_cursor = None
        self.analytics_last_query = None
        self.analytics_table.setRowCount(0)
        self.analytics_next_button.setEnabled(False)
        self.analytics_export_button.setEnabled(False)
        self.analytics_detail.setPlainText("행을 선택하여 세부 정보 보기")
        if self.analytics_project.currentData():
            self.analytics_summary.setText(
                "필터를 설정하고 조회하거나 canonical observation JSONL을 가져오세요."
            )
        else:
            self.analytics_summary.setText("먼저 프로젝트를 생성하고 선택하세요.")
        self._load_analytics_sync_status()

    def _load_analytics_sync_status(self) -> None:
        if not hasattr(self, "analytics_project"):
            return
        project_id = self.analytics_project.currentData()
        if not project_id:
            self.analytics_sync_summary.setText("동기화할 프로젝트가 없습니다.")
            return
        encoded = quote(str(project_id), safe="")
        epoch = self.analytics_sync_epoch
        self._start(
            "저장 분석 동기화 상태 조회",
            lambda: self.client.request(
                "GET", f"/v1/analytics/sync-status?project_id={encoded}"
            ),
            lambda response: self._analytics_sync_status_loaded(response, epoch),
        )

    def _analytics_sync_status_loaded(self, response: CliApiResponse, epoch: int) -> None:
        if epoch != self.analytics_sync_epoch:
            return
        status = response.body.get("status", {})
        sources = status.get("sources", []) if isinstance(status, dict) else []
        values = {
            str(item.get("protocol")): item.get("cursor")
            for item in sources
            if isinstance(item, dict)
        }
        self.analytics_sync_summary.setText(
            "SQLite 증분 cursor | "
            f"Syslog: {values.get('syslog') or '처음부터'} | "
            f"Flow: {values.get('flow') or '처음부터'}"
        )

    def _sync_analytics_observations(self) -> None:
        project_id = self.analytics_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 선택하세요.")
            return
        selected = self.analytics_protocol.currentData()
        protocols = ["syslog", "flow"] if selected is None else [str(selected).casefold()]
        payload = {
            "project_id": project_id,
            "protocols": protocols,
            "max_rows": self.analytics_sync_limit.value(),
        }
        self.analytics_sync_epoch += 1
        self._start(
            "SQLite observation Parquet 동기화",
            lambda: self.client.request(
                "POST", "/v1/analytics/sync", payload=payload, mutation=True
            ),
            self._analytics_observations_synced,
            self.analytics_sync_button,
        )

    def _analytics_observations_synced(self, response: CliApiResponse) -> None:
        result = response.body.get("sync", {})
        if not isinstance(result, dict):
            self._show_error("ANALYTICS_SYNC_RESPONSE_INVALID", "동기화 결과가 없습니다.")
            return
        self.analytics_sync_summary.setText(
            f"동기화 완료 | {result.get('row_count', 0)}행 | "
            f"{result.get('segment_count', 0)} segments | "
            f"추가 원본 {'있음' if result.get('has_more') else '없음'}"
        )
        self.status_label.setText("● SQLite observation Parquet 동기화 완료")
        self._query_analytics()

    def _analytics_filter_changed(self, *_: object) -> None:
        if self.analytics_last_query is None:
            return
        self.analytics_cursor = None
        self.analytics_last_query = None
        self.analytics_next_button.setEnabled(False)
        self.analytics_summary.setText("필터가 변경되었습니다. 조회를 다시 실행하세요.")

    def _import_analytics_jsonl(self) -> None:
        project_id = self.analytics_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 선택하세요.")
            return
        selected, _filter = QFileDialog.getOpenFileName(
            self,
            "Canonical observation JSONL 가져오기",
            "",
            "JSON Lines (*.jsonl *.ndjson);;모든 파일 (*)",
        )
        if not selected:
            return
        try:
            with open(selected, "rb") as stream:
                content = stream.read(16 * 1024 * 1024 + 1)
            if len(content) > 16 * 1024 * 1024:
                raise ValueError("Canonical JSONL 파일은 최대 16 MiB입니다.")
            source = content.decode("utf-8")
        except (OSError, UnicodeError, ValueError) as error:
            self._show_error("ANALYTICS_IMPORT_FILE_INVALID", str(error))
            return
        payload = {"project_id": project_id, "content": source}
        self._start(
            "Canonical JSONL Parquet 적재",
            lambda: self.client.request(
                "POST", "/v1/analytics/imports", payload=payload, mutation=True
            ),
            self._analytics_imported,
            self.analytics_import_button,
        )

    def _analytics_imported(self, response: CliApiResponse) -> None:
        result = response.body.get("import", {})
        if not isinstance(result, dict):
            self._show_error("ANALYTICS_IMPORT_RESPONSE_INVALID", "적재 결과가 없습니다.")
            return
        self._reset_analytics_query()
        self.analytics_summary.setText(
            f"Parquet 적재 완료: {result.get('row_count', 0)}행, "
            f"{result.get('segment_count', 0)} segment, "
            f"{result.get('parquet_byte_count', 0)} bytes"
        )
        self.status_label.setText("● Canonical JSONL Parquet 적재 완료")
        self._query_analytics()

    def _query_analytics(self, *_: object) -> None:
        project_id = self.analytics_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 선택하세요.")
            return
        try:
            run_ids = _comma_values(self.analytics_run_ids.text())
            device_ids = _comma_values(self.analytics_device_ids.text())
            schema_versions = [
                int(value) for value in _comma_values(self.analytics_schema_versions.text())
            ]
            start_ns = _optional_non_negative_int(self.analytics_start_ns.text(), "시작 ns")
            end_ns = _optional_non_negative_int(self.analytics_end_ns.text(), "종료 ns")
        except ValueError as error:
            self._show_error("ANALYTICS_FILTER_INVALID", str(error))
            return
        protocol = self.analytics_protocol.currentData()
        payload: dict[str, object] = {
            "project_id": project_id,
            "run_ids": list(run_ids),
            "protocols": [] if protocol is None else [protocol],
            "device_ids": list(device_ids),
            "schema_versions": schema_versions,
            "received_at_start_ns": start_ns,
            "received_at_end_ns": end_ns,
            "limit": self.analytics_page_size.value(),
        }
        self.analytics_last_query = payload
        self._request_analytics_page(payload)

    def _query_analytics_next(self) -> None:
        if self.analytics_last_query is None or self.analytics_cursor is None:
            return
        payload = dict(self.analytics_last_query)
        payload["after_received_at_ns"] = self.analytics_cursor.get("received_at_ns")
        payload["after_event_id"] = self.analytics_cursor.get("event_id")
        self._request_analytics_page(payload)

    def _request_analytics_page(self, payload: Mapping[str, object]) -> None:
        self._start(
            "Read-only DuckDB 조회",
            lambda: self.client.request(
                "POST", "/v1/analytics/query", payload=payload, mutation=True
            ),
            self._analytics_page_loaded,
            self.analytics_query_button,
        )

    def _analytics_page_loaded(self, response: CliApiResponse) -> None:
        page = response.body.get("page", {})
        if not isinstance(page, dict):
            self._show_error("ANALYTICS_QUERY_RESPONSE_INVALID", "조회 결과가 없습니다.")
            return
        self.analytics_items = [
            item for item in page.get("items", []) if isinstance(item, dict)
        ]
        evidence = page.get("evidence", {})
        self.analytics_evidence = dict(evidence) if isinstance(evidence, dict) else {}
        cursor = self.analytics_evidence.get("next_cursor")
        self.analytics_cursor = dict(cursor) if isinstance(cursor, dict) else None
        self._render_analytics_page()

    def _render_analytics_page(self) -> None:
        self.analytics_table.setRowCount(len(self.analytics_items))
        for row_index, item in enumerate(self.analytics_items):
            payload = item.get("payload", {})
            payload_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            values = (
                _timestamp_ns(item.get("received_at_ns")),
                item.get("protocol", "-"),
                item.get("event_id", "-"),
                item.get("device_id", "-"),
                item.get("schema_version", "-"),
                payload_text,
            )
            for column, value in enumerate(values):
                self.analytics_table.setItem(
                    row_index, column, QTableWidgetItem(str(value))
                )
        self.analytics_next_button.setEnabled(self.analytics_cursor is not None)
        self.analytics_export_button.setEnabled(bool(self.analytics_items))
        self.analytics_summary.setText(
            f"READ_ONLY | 반환 {len(self.analytics_items)}행 | "
            f"scan {self.analytics_evidence.get('scanned_segment_count', 0)} segments / "
            f"{self.analytics_evidence.get('scanned_row_count', 0)} rows / "
            f"{self.analytics_evidence.get('scanned_byte_count', 0)} bytes | "
            f"다음 페이지 {'있음' if self.analytics_cursor else '없음'}"
        )
        if self.analytics_items:
            self.analytics_table.selectRow(0)
        else:
            self.analytics_detail.setPlainText(
                json.dumps(
                    {"empty": "조회 조건과 일치하는 observation이 없습니다.",
                     "evidence": self.analytics_evidence},
                    ensure_ascii=False,
                    indent=2,
                )
            )
        self.status_label.setText("● Read-only DuckDB 조회 완료")

    def _analytics_row_selected(self) -> None:
        row = self.analytics_table.currentRow()
        if not 0 <= row < len(self.analytics_items):
            return
        self.analytics_detail.setPlainText(
            json.dumps(
                {
                    "observation": self.analytics_items[row],
                    "query_evidence": self.analytics_evidence,
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    def _export_analytics_page(self) -> None:
        if not self.analytics_items:
            return
        selected, selected_filter = QFileDialog.getSaveFileName(
            self,
            "현재 분석 페이지 저장",
            "netverify-analytics-page.json",
            "JSON (*.json);;CSV (*.csv)",
        )
        if not selected:
            return
        destination = Path(selected)
        try:
            if "CSV" in selected_filter or destination.suffix.casefold() == ".csv":
                buffer = io.StringIO(newline="")
                fields = (
                    "segment_id", "event_id", "project_id", "run_id", "device_id",
                    "protocol", "schema_version", "received_at_ns", "payload_json",
                )
                writer = csv.DictWriter(buffer, fieldnames=fields)
                writer.writeheader()
                for item in self.analytics_items:
                    writer.writerow(
                        {
                            **{field: item.get(field) for field in fields[:-1]},
                            "payload_json": json.dumps(
                                item.get("payload", {}),
                                ensure_ascii=False,
                                separators=(",", ":"),
                                sort_keys=True,
                            ),
                        }
                    )
                content = buffer.getvalue().encode("utf-8-sig")
            else:
                content = json.dumps(
                    {
                        "schema_version": "netverify-analytics-page-export/v1",
                        "items": self.analytics_items,
                        "evidence": self.analytics_evidence,
                    },
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                ).encode("utf-8")
            _atomic_write_selected_file(destination, content)
        except (OSError, TypeError, ValueError) as error:
            self._show_error("ANALYTICS_EXPORT_FAILED", str(error))
            return
        self.status_label.setText(
            f"● 분석 페이지 저장 완료 · {destination.resolve()} · {len(content)} bytes"
        )

    def _open_analytics_retention(self) -> None:
        if self.analytics_retention_dialog is not None:
            self.analytics_retention_dialog.show()
            self.analytics_retention_dialog.raise_()
            self.analytics_retention_dialog.activateWindow()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("분석 저장소 Retention 관리")
        dialog.setModal(True)
        dialog.resize(min(920, max(360, self.width() - 48)), min(680, max(520, self.height() - 48)))
        self.analytics_retention_dialog = dialog
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        title = _page_title("Retention sweep")
        layout.addWidget(title)
        scope = QLabel(
            "선택 프로젝트가 아니라 이 PC의 전체 분석 Parquet 저장소에 적용됩니다. "
            "사전 계산만으로는 파일을 변경하지 않습니다."
        )
        scope.setWordWrap(True)
        layout.addWidget(scope)

        policy_group = QGroupBox("보존 정책")
        policy_form = QFormLayout(policy_group)
        self.retention_days = QSpinBox()
        self.retention_days.setRange(1, 3650)
        self.retention_days.setValue(30)
        self.retention_days.setSuffix(" 일")
        policy_form.addRow("최대 보존 기간", self.retention_days)
        self.retention_quota_mib = QSpinBox()
        self.retention_quota_mib.setRange(1, 2_000_000)
        self.retention_quota_mib.setValue(1024)
        self.retention_quota_mib.setSuffix(" MiB")
        policy_form.addRow("저장 용량 상한", self.retention_quota_mib)
        layout.addWidget(policy_group)

        actions = QHBoxLayout()
        self.retention_preflight_button = QPushButton("삭제 대상 사전 계산")
        self.retention_preflight_button.clicked.connect(self._preflight_analytics_retention)
        actions.addWidget(self.retention_preflight_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.retention_summary = QLabel(
            "정책을 입력한 뒤 사전 계산을 실행하세요. 실행 전까지 데이터는 변경되지 않습니다."
        )
        self.retention_summary.setWordWrap(True)
        layout.addWidget(self.retention_summary)

        self.retention_table = QTableWidget(0, 5)
        self.retention_table.setHorizontalHeaderLabels(
            ["구분", "사유", "크기", "Segment ID", "상대 경로"]
        )
        self.retention_table.setAlternatingRowColors(True)
        self.retention_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.retention_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.retention_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(self.retention_table, 1)

        approval_warning = QLabel(
            "실행하면 표시된 후보가 영구 삭제됩니다. tombstone과 해시 체인 감사 기록은 "
            "남지만 삭제된 Parquet 파일은 복원되지 않습니다."
        )
        approval_warning.setWordWrap(True)
        layout.addWidget(approval_warning)
        self.retention_approval = QCheckBox("표시된 삭제 후보의 영구 삭제에 동의합니다.")
        self.retention_approval.setEnabled(False)
        self.retention_approval.toggled.connect(self._update_retention_execute_enabled)
        layout.addWidget(self.retention_approval)
        footer = QHBoxLayout()
        self.retention_execute_button = QPushButton("승인한 대상 영구 삭제")
        self.retention_execute_button.setEnabled(False)
        self.retention_execute_button.clicked.connect(self._execute_analytics_retention)
        footer.addWidget(self.retention_execute_button)
        footer.addStretch(1)
        close = QPushButton("닫기")
        close.clicked.connect(dialog.close)
        footer.addWidget(close)
        layout.addLayout(footer)

        self.retention_days.valueChanged.connect(self._clear_analytics_retention_preflight)
        self.retention_quota_mib.valueChanged.connect(
            self._clear_analytics_retention_preflight
        )
        dialog.finished.connect(self._analytics_retention_dialog_closed)
        dialog.open()

    def _analytics_retention_dialog_closed(self, *_: object) -> None:
        if self.analytics_retention_dialog is not None:
            self.analytics_retention_dialog.deleteLater()
        self.analytics_retention_dialog = None
        self.analytics_retention_preflight = None

    def _clear_analytics_retention_preflight(self, *_: object) -> None:
        self.analytics_retention_preflight = None
        if not hasattr(self, "retention_summary"):
            return
        self.retention_table.setRowCount(0)
        self.retention_approval.setChecked(False)
        self.retention_approval.setEnabled(False)
        self.retention_execute_button.setEnabled(False)
        self.retention_summary.setText(
            "정책이 변경되었습니다. 삭제 대상을 다시 사전 계산하세요."
        )

    def _preflight_analytics_retention(self) -> None:
        days = self.retention_days.value()
        quota_mib = self.retention_quota_mib.value()
        payload = {"days": days, "byte_quota": quota_mib * 1024 * 1024}
        self._start(
            "Retention 삭제 대상 사전 계산",
            lambda: self.client.request(
                "POST",
                "/v1/analytics/retention/preflight",
                payload=payload,
                mutation=True,
            ),
            self._analytics_retention_preflight_loaded,
            self.retention_preflight_button,
        )

    def _analytics_retention_preflight_loaded(self, response: CliApiResponse) -> None:
        preflight = response.body.get("preflight", {})
        if not isinstance(preflight, dict):
            self._show_error("RETENTION_PREFLIGHT_INVALID", "사전 계산 응답이 올바르지 않습니다.")
            return
        policy = preflight.get("policy", {})
        if not isinstance(policy, dict) or (
            policy.get("days") != self.retention_days.value()
            or policy.get("byte_quota") != self.retention_quota_mib.value() * 1024 * 1024
        ):
            self.retention_summary.setText(
                "계산 중 정책이 변경되었습니다. 현재 값으로 다시 사전 계산하세요."
            )
            return
        self.analytics_retention_preflight = preflight
        candidates = [
            item for item in preflight.get("candidates", []) if isinstance(item, dict)
        ]
        self.retention_table.setRowCount(len(candidates))
        for row, candidate in enumerate(candidates):
            values = (
                "복구 대기" if candidate.get("source") == "PENDING_RECOVERY" else "정책 후보",
                candidate.get("reason", "-"),
                f"{int(candidate.get('byte_count', 0)) / (1024 * 1024):.2f} MiB",
                candidate.get("segment_id", "-"),
                candidate.get("relative_path", "-"),
            )
            for column, value in enumerate(values):
                self.retention_table.setItem(row, column, QTableWidgetItem(str(value)))
        retained = int(preflight.get("retained_bytes", 0))
        projected = int(preflight.get("projected_retained_bytes", 0))
        protected = len(preflight.get("protected_segment_ids", []))
        expires_at_ns = int(preflight.get("expires_at_ns", 0))
        expires = datetime.fromtimestamp(expires_at_ns / 1_000_000_000).astimezone()
        self.retention_summary.setText(
            f"삭제 후보 {len(candidates)}개 | 보호 {protected}개 | "
            f"현재 {retained / (1024 * 1024):.2f} MiB → "
            f"예상 {projected / (1024 * 1024):.2f} MiB | "
            f"승인 만료 {expires.isoformat(timespec='seconds')}"
        )
        has_candidates = bool(candidates)
        self.retention_approval.setEnabled(has_candidates)
        self.retention_approval.setChecked(False)
        self._update_retention_execute_enabled()
        self.status_label.setText(
            f"● Retention 사전 계산 완료 · 삭제 후보 {len(candidates)}개 · 파일 변경 없음"
        )

    def _update_retention_execute_enabled(self, *_: object) -> None:
        if not hasattr(self, "retention_execute_button"):
            return
        candidates = (
            self.analytics_retention_preflight.get("candidates", [])
            if self.analytics_retention_preflight
            else []
        )
        self.retention_execute_button.setEnabled(
            bool(candidates) and self.retention_approval.isChecked()
        )

    def _execute_analytics_retention(self) -> None:
        preflight = self.analytics_retention_preflight
        if preflight is None or not self.retention_approval.isChecked():
            return
        policy = preflight.get("policy", {})
        payload = {
            "days": policy.get("days"),
            "byte_quota": policy.get("byte_quota"),
            "previewed_at_ns": preflight.get("previewed_at_ns"),
            "expires_at_ns": preflight.get("expires_at_ns"),
            "preview_sha256": preflight.get("preview_sha256"),
            "approval_binding_hash": preflight.get("approval_binding_hash"),
            "approval_confirmed": True,
        }
        self._start(
            "승인된 Retention sweep 실행",
            lambda: self.client.request(
                "POST",
                "/v1/analytics/retention/execute",
                payload=payload,
                mutation=True,
            ),
            self._analytics_retention_executed,
            self.retention_execute_button,
        )

    def _analytics_retention_executed(self, response: CliApiResponse) -> None:
        execution = response.body.get("execution", {})
        report = execution.get("report", {}) if isinstance(execution, dict) else {}
        approved = self.analytics_retention_preflight or {}
        candidate_count = len(approved.get("candidates", []))
        self.analytics_retention_preflight = None
        self.retention_approval.setChecked(False)
        self.retention_approval.setEnabled(False)
        self.retention_execute_button.setEnabled(False)
        self.retention_table.setRowCount(0)
        self.retention_summary.setText(
            f"Retention 완료 | 승인 후보 {candidate_count}개 | "
            f"잔여 {int(report.get('retained_bytes', 0)) / (1024 * 1024):.2f} MiB | "
            f"감사 레코드 {execution.get('audit_record_count', 0)}개"
        )
        self.status_label.setText(
            f"● Retention sweep 완료 · 승인 후보 {candidate_count}개 · 감사 체인 검증 통과"
        )
        self._reset_analytics_query()

    def _open_analytics_backup(self) -> None:
        if self.analytics_backup_dialog is not None:
            self.analytics_backup_dialog.show()
            self.analytics_backup_dialog.raise_()
            self.analytics_backup_dialog.activateWindow()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("분석 저장소 Closed backup")
        dialog.setModal(True)
        dialog.resize(min(840, max(360, self.width() - 48)), min(620, max(500, self.height() - 48)))
        self.analytics_backup_dialog = dialog
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        layout.addWidget(_page_title("Closed backup"))
        scope = QLabel(
            "분석 Parquet 작업공간의 닫힌 스냅샷 ZIP을 만들고 검증한 뒤 UNC 또는 원격 매핑 "
            "드라이브에 복사합니다. 로컬 폴더는 이 기능의 대상이 아닙니다."
        )
        scope.setWordWrap(True)
        layout.addWidget(scope)

        target_group = QGroupBox("네트워크 공유 대상")
        target_layout = QHBoxLayout(target_group)
        self.backup_target = QLineEdit()
        self.backup_target.setPlaceholderText(r"예: \\backup-server\netverify 또는 원격 매핑 드라이브")
        target_layout.addWidget(self.backup_target, 1)
        browse = QPushButton("찾아보기")
        browse.clicked.connect(self._browse_analytics_backup_target)
        target_layout.addWidget(browse)
        layout.addWidget(target_group)

        warning = QLabel(
            "백업 중에는 분석 가져오기, 동기화, 조회와 retention 실행을 잠시 직렬화합니다. "
            "진행 중에는 프로그램을 종료할 수 없습니다."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self.backup_quiesce = QCheckBox("백업 중 분석 작업공간 일시 정지에 동의합니다.")
        layout.addWidget(self.backup_quiesce)

        actions = QHBoxLayout()
        self.backup_start_button = QPushButton("검증 후 네트워크 공유에 백업")
        self.backup_start_button.setEnabled(False)
        self.backup_start_button.clicked.connect(self._start_analytics_backup)
        actions.addWidget(self.backup_start_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.backup_status = QLabel("대상 경로와 일시 정지 동의를 확인하세요.")
        self.backup_status.setWordWrap(True)
        layout.addWidget(self.backup_status)
        self.backup_detail = QPlainTextEdit()
        self.backup_detail.setReadOnly(True)
        self.backup_detail.setPlainText(
            "완료 후 snapshot ID, ZIP SHA-256, 크기, 파일 수와 감사 체인 정보를 표시합니다."
        )
        _monospace(self.backup_detail)
        layout.addWidget(self.backup_detail, 1)

        footer = QHBoxLayout()
        footer.addStretch(1)
        close = QPushButton("닫기")
        close.clicked.connect(dialog.close)
        footer.addWidget(close)
        layout.addLayout(footer)
        self.backup_target.textChanged.connect(self._update_backup_start_enabled)
        self.backup_quiesce.toggled.connect(self._update_backup_start_enabled)
        dialog.finished.connect(self._analytics_backup_dialog_closed)
        if self.analytics_backup_job is not None:
            self.backup_target.setText(
                str(self.analytics_backup_job.get("target_directory", ""))
            )
            self._render_analytics_backup_job()
        dialog.open()

    def _analytics_backup_dialog_closed(self, *_: object) -> None:
        if self.analytics_backup_dialog is not None:
            self.analytics_backup_dialog.deleteLater()
        self.analytics_backup_dialog = None

    def _browse_analytics_backup_target(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self,
            "UNC 또는 원격 매핑 드라이브 선택",
            self.backup_target.text(),
        )
        if selected:
            self.backup_target.setText(selected)

    def _update_backup_start_enabled(self, *_: object) -> None:
        if not hasattr(self, "backup_start_button"):
            return
        self.backup_start_button.setEnabled(
            bool(self.backup_target.text())
            and self.backup_quiesce.isChecked()
            and not self.analytics_backup_active
        )

    def _start_analytics_backup(self) -> None:
        target = self.backup_target.text()
        if not target or not self.backup_quiesce.isChecked():
            return
        payload = {
            "target_directory": target,
            "quiesce_confirmed": True,
        }
        self._start(
            "Closed backup 작업 생성",
            lambda: self.client.request(
                "POST", "/v1/analytics/backups", payload=payload, mutation=True
            ),
            self._analytics_backup_started,
            self.backup_start_button,
        )

    def _analytics_backup_started(self, response: CliApiResponse) -> None:
        job = response.body.get("job", {})
        if not isinstance(job, dict) or not job.get("job_id"):
            self._show_error("BACKUP_JOB_INVALID", "Closed backup 작업 응답이 올바르지 않습니다.")
            return
        self.analytics_backup_job = job
        self.analytics_backup_active = True
        self._render_analytics_backup_job()
        self.analytics_backup_timer.start()
        self._poll_analytics_backup()

    def _poll_analytics_backup(self) -> None:
        if not self.analytics_backup_active or self.analytics_backup_job is None:
            self.analytics_backup_timer.stop()
            return
        job_id = self.analytics_backup_job.get("job_id")
        if not job_id:
            return
        self._start(
            "Closed backup 상태 확인",
            lambda: self.client.request("GET", f"/v1/analytics/backups/{job_id}"),
            self._analytics_backup_status_loaded,
            announce=False,
        )

    def _analytics_backup_status_loaded(self, response: CliApiResponse) -> None:
        job = response.body.get("job", {})
        if not isinstance(job, dict):
            return
        if (
            self.analytics_backup_job is not None
            and job.get("job_id") != self.analytics_backup_job.get("job_id")
        ):
            return
        self.analytics_backup_job = job
        state = str(job.get("state", ""))
        if state in {"SUCCEEDED", "FAILED"}:
            self.analytics_backup_active = False
            self.analytics_backup_timer.stop()
        self._render_analytics_backup_job()

    def _render_analytics_backup_job(self) -> None:
        if self.analytics_backup_dialog is None or self.analytics_backup_job is None:
            return
        job = self.analytics_backup_job
        state = str(job.get("state", "UNKNOWN"))
        labels = {
            "QUEUED": "대기 중",
            "RUNNING": "작업공간 정지 및 백업 검증 중",
            "SUCCEEDED": "완료",
            "FAILED": "실패",
        }
        self.backup_status.setText(
            f"상태: {labels.get(state, state)} | Job ID: {job.get('job_id', '-')}"
        )
        if state == "SUCCEEDED" and isinstance(job.get("result"), dict):
            result = dict(job["result"])
            self.backup_detail.setPlainText(
                json.dumps(
                    {
                        "snapshot_id": result.get("snapshot_id"),
                        "destination_path": result.get("destination_path"),
                        "archive_sha256": result.get("archive_sha256"),
                        "archive_size_bytes": result.get("archive_size_bytes"),
                        "file_count": result.get("file_count"),
                        "copied": result.get("copied"),
                        "recovered": result.get("recovered"),
                        "audit_record_count": result.get("audit_record_count"),
                        "audit_chain_head_sha256": result.get(
                            "audit_chain_head_sha256"
                        ),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            self.status_label.setText(
                f"● Closed backup 완료 · {result.get('file_count', 0)} files · "
                f"{result.get('archive_size_bytes', 0)} bytes"
            )
        elif state == "FAILED" and isinstance(job.get("error"), dict):
            error = dict(job["error"])
            self.backup_detail.setPlainText(
                f"{error.get('message', 'Closed backup이 실패했습니다.')}\n\n"
                f"오류 코드: {error.get('code', 'BACKUP_FAILED')}"
            )
            self.status_label.setText(
                f"! {error.get('code', 'BACKUP_FAILED')}: Closed backup 실패"
            )
        else:
            self.backup_detail.setPlainText(
                "SQLite checkpoint, segment hash, ZIP manifest와 네트워크 복사 결과를 검증 중입니다."
            )
        self._update_backup_start_enabled()

    def _open_portability_dialog(self) -> None:
        if self.portability_dialog is not None:
            self.portability_dialog.show()
            self.portability_dialog.raise_()
            self.portability_dialog.activateWindow()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Workspace 내보내기 및 가져오기")
        dialog.setModal(True)
        dialog.resize(min(900, max(390, self.width() - 48)), min(680, max(540, self.height() - 48)))
        self.portability_dialog = dialog
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        layout.addWidget(_page_title("Workspace 이동"))
        scope = QLabel(
            "전체 Workbench 데이터 루트를 결정적 패키지로 내보내거나 검증된 패키지를 비어 있는 "
            "새 폴더로 가져옵니다. DPAPI 키는 Windows 사용자에 결합되므로 다른 사용자나 PC에서는 "
            "기존 암호를 자동 복호화할 수 없습니다."
        )
        scope.setWordWrap(True)
        layout.addWidget(scope)
        self.portability_tabs = QTabWidget()
        self.portability_tabs.addTab(self._portability_export_tab(), "내보내기")
        self.portability_tabs.addTab(self._portability_import_tab(), "가져오기")
        layout.addWidget(self.portability_tabs, 1)
        footer = QHBoxLayout()
        footer.addStretch(1)
        close = QPushButton("닫기")
        close.clicked.connect(dialog.close)
        footer.addWidget(close)
        layout.addLayout(footer)
        dialog.finished.connect(self._portability_dialog_closed)
        if self.portability_job is not None:
            self.portability_package.setText(str(self.portability_job.get("package_path", "")))
            self.portability_destination.setText(
                str(self.portability_job.get("destination_root", ""))
            )
            self._render_portability_job()
        dialog.open()

    def _portability_export_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        layout.addWidget(QLabel("현재 데이터 루트"))
        source = QLineEdit(str(self.runtime.config.data_root))
        source.setReadOnly(True)
        layout.addWidget(source)
        path_row = QHBoxLayout()
        self.portability_export_path = QLineEdit()
        self.portability_export_path.setPlaceholderText("현재 데이터 루트 밖의 .nvspkg 파일")
        path_row.addWidget(self.portability_export_path, 1)
        browse = QPushButton("저장 위치")
        browse.clicked.connect(self._browse_portability_export)
        path_row.addWidget(browse)
        layout.addLayout(path_row)
        warning = QLabel(
            "일관된 패키지를 만들기 위해 모든 프로토콜 서비스와 로컬 API를 종료합니다. "
            "내보내기 성공 또는 실패 후 프로그램을 다시 시작해야 합니다."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self.portability_export_approval = QCheckBox(
            "서비스 종료 후 내보내기에 동의합니다."
        )
        layout.addWidget(self.portability_export_approval)
        self.portability_export_button = QPushButton("서비스 종료 후 패키지 내보내기")
        self.portability_export_button.setEnabled(False)
        self.portability_export_button.clicked.connect(self._export_closed_workspace)
        layout.addWidget(self.portability_export_button)
        self.portability_export_status = QLabel("패키지 저장 경로와 종료 동의를 확인하세요.")
        self.portability_export_status.setWordWrap(True)
        layout.addWidget(self.portability_export_status)
        self.portability_export_detail = QPlainTextEdit()
        self.portability_export_detail.setReadOnly(True)
        self.portability_export_detail.setPlainText(
            "완료 후 package SHA-256, 크기, manifest hash, 파일 수와 repository schema를 표시합니다."
        )
        _monospace(self.portability_export_detail)
        layout.addWidget(self.portability_export_detail, 1)
        self.portability_export_path.textChanged.connect(
            self._update_portability_export_enabled
        )
        self.portability_export_approval.toggled.connect(
            self._update_portability_export_enabled
        )
        return tab

    def _portability_import_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        package_row = QHBoxLayout()
        self.portability_package = QLineEdit()
        self.portability_package.setPlaceholderText("검사할 .nvspkg 파일")
        package_row.addWidget(self.portability_package, 1)
        package_browse = QPushButton("패키지")
        package_browse.clicked.connect(self._browse_portability_package)
        package_row.addWidget(package_browse)
        layout.addLayout(package_row)
        destination_row = QHBoxLayout()
        self.portability_destination = QLineEdit()
        self.portability_destination.setPlaceholderText(
            "비어 있거나 아직 존재하지 않는 새 절대 폴더"
        )
        destination_row.addWidget(self.portability_destination, 1)
        destination_browse = QPushButton("대상 폴더")
        destination_browse.clicked.connect(self._browse_portability_destination)
        destination_row.addWidget(destination_browse)
        layout.addLayout(destination_row)
        actions = QHBoxLayout()
        self.portability_preflight_button = QPushButton("패키지 및 충돌 검사")
        self.portability_preflight_button.clicked.connect(self._start_portability_preflight)
        actions.addWidget(self.portability_preflight_button)
        self.portability_import_button = QPushButton("검사한 패키지 가져오기")
        self.portability_import_button.setEnabled(False)
        self.portability_import_button.clicked.connect(self._start_portability_import)
        actions.addWidget(self.portability_import_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.portability_import_status = QLabel(
            "dry-run은 패키지·SQLite·ID 충돌을 검사하며 대상 폴더를 변경하지 않습니다."
        )
        self.portability_import_status.setWordWrap(True)
        layout.addWidget(self.portability_import_status)
        self.portability_import_detail = QPlainTextEdit()
        self.portability_import_detail.setReadOnly(True)
        self.portability_import_detail.setPlainText(
            "검사 후 package hash, schema, 파일 수, identity 수와 승인 만료를 표시합니다."
        )
        _monospace(self.portability_import_detail)
        layout.addWidget(self.portability_import_detail, 1)
        self.portability_import_approval = QCheckBox(
            "검사된 패키지 가져오기에 동의합니다."
        )
        self.portability_import_approval.setEnabled(False)
        self.portability_import_approval.toggled.connect(
            self._update_portability_import_enabled
        )
        layout.addWidget(self.portability_import_approval)
        self.portability_package.textChanged.connect(self._clear_portability_preflight)
        self.portability_destination.textChanged.connect(self._clear_portability_preflight)
        return tab

    def _portability_dialog_closed(self, *_: object) -> None:
        if self.portability_dialog is not None:
            self.portability_dialog.deleteLater()
        self.portability_dialog = None

    def _browse_portability_export(self) -> None:
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Workspace 패키지 저장",
            "netverify-workspace.nvspkg",
            "NetVerify Workspace (*.nvspkg);;ZIP (*.zip)",
        )
        if selected:
            self.portability_export_path.setText(selected)

    def _browse_portability_package(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Workspace 패키지 선택",
            "",
            "NetVerify Workspace (*.nvspkg *.zip)",
        )
        if selected:
            self.portability_package.setText(selected)

    def _browse_portability_destination(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, "비어 있는 대상 폴더 선택")
        if selected:
            self.portability_destination.setText(selected)

    def _update_portability_export_enabled(self, *_: object) -> None:
        if not hasattr(self, "portability_export_button"):
            return
        self.portability_export_button.setEnabled(
            bool(self.portability_export_path.text())
            and self.portability_export_approval.isChecked()
            and not self.portability_active
            and not self.analytics_backup_active
            and not self.portability_runtime_closed
        )

    def _export_closed_workspace(self) -> None:
        if (
            not self.portability_export_path.text()
            or not self.portability_export_approval.isChecked()
        ):
            return
        if self.analytics_backup_active or self.portability_active or self._tasks:
            self._show_error(
                "WORKSPACE_BUSY", "진행 중인 저장 작업이 끝난 뒤 내보내세요."
            )
            return
        nonterminal_run = next(
            (
                run
                for run in self.scenario_runs
                if str(run.get("state", ""))
                not in {
                    "PASSED", "FAILED", "INCONCLUSIVE", "ERROR", "CANCELLED",
                    "ABORTED", "ABORTED_ENGINE_CRASH",
                }
            ),
            None,
        )
        if nonterminal_run is not None:
            self._show_error(
                "SCENARIO_RUN_ACTIVE", "진행 중인 시나리오를 완료하거나 취소한 뒤 내보내세요."
            )
            return
        package_path = self.portability_export_path.text()
        self.portability_export_status.setText("서비스를 종료하고 닫힌 Workspace를 만드는 중입니다.")
        self.portability_runtime_closed = True
        self.pages.setEnabled(False)
        self.navigation.setEnabled(False)
        self.compact_navigation.setEnabled(False)

        def operation() -> tuple[bool, object]:
            try:
                self.runtime.close()
                return True, self.runtime.export_closed_workspace(package_path)
            except Exception as error:
                return False, error

        self._start(
            "닫힌 Workspace 패키지 내보내기",
            operation,
            self._portability_export_finished,
            self.portability_export_button,
        )

    def _portability_export_finished(self, outcome: tuple[bool, object]) -> None:
        self.portability_export_button.setEnabled(False)
        succeeded, value = outcome
        if not succeeded:
            error = value
            self.portability_export_status.setText(
                "내보내기에 실패했습니다. Workspace는 닫혔으므로 프로그램을 다시 시작하세요."
            )
            self.portability_export_detail.setPlainText(
                f"{error}\n\n오류 형식: {type(error).__name__}"
            )
            self.status_label.setText("! Workspace 내보내기 실패 · 프로그램 재시작 필요")
            return
        result: Any = value
        manifest = result.manifest
        self.portability_export_status.setText(
            "내보내기 완료. 프로그램을 닫고 다시 시작하면 일반 작업을 계속할 수 있습니다."
        )
        self.portability_export_detail.setPlainText(
            json.dumps(
                {
                    "package_path": str(result.package_path),
                    "package_sha256": result.package_sha256,
                    "package_size_bytes": result.package_size_bytes,
                    "manifest_sha256": manifest.manifest_sha256,
                    "file_count": len(manifest.entries),
                    "repository_schema_version": manifest.repository_schema_version,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        self.status_label.setText(
            f"● Workspace 내보내기 완료 · {len(manifest.entries)} files · "
            f"{result.package_size_bytes} bytes"
        )

    def _clear_portability_preflight(self, *_: object) -> None:
        self.portability_preflight = None
        if not hasattr(self, "portability_import_approval"):
            return
        self.portability_import_approval.setChecked(False)
        self.portability_import_approval.setEnabled(False)
        self.portability_import_button.setEnabled(False)
        if not self.portability_active:
            self.portability_import_status.setText(
                "입력이 변경되었습니다. 패키지 및 충돌 검사를 다시 실행하세요."
            )

    def _start_portability_preflight(self) -> None:
        if not self.portability_package.text() or not self.portability_destination.text():
            self._show_error("PORTABILITY_INPUT_REQUIRED", "패키지와 대상 폴더를 입력하세요.")
            return
        payload = {
            "package_path": self.portability_package.text(),
            "destination_root": self.portability_destination.text(),
        }
        self._start(
            "Workspace 패키지 dry-run",
            lambda: self.client.request(
                "POST",
                "/v1/portability/import-preflights",
                payload=payload,
                mutation=True,
            ),
            self._portability_job_started,
            self.portability_preflight_button,
        )

    def _start_portability_import(self) -> None:
        preflight = self.portability_preflight
        if preflight is None or not self.portability_import_approval.isChecked():
            return
        payload = {
            "package_path": preflight.get("package_path"),
            "destination_root": preflight.get("destination_root"),
            "expires_at_ns": preflight.get("expires_at_ns"),
            "approval_binding_hash": preflight.get("approval_binding_hash"),
            "approval_confirmed": True,
        }
        self._start(
            "검사된 Workspace 가져오기",
            lambda: self.client.request(
                "POST", "/v1/portability/imports", payload=payload, mutation=True
            ),
            self._portability_job_started,
            self.portability_import_button,
        )

    def _portability_job_started(self, response: CliApiResponse) -> None:
        job = response.body.get("job", {})
        if not isinstance(job, dict) or not job.get("job_id"):
            self._show_error("PORTABILITY_JOB_INVALID", "Workspace 이동 작업 응답이 올바르지 않습니다.")
            return
        self.portability_job = job
        self.portability_active = True
        self._render_portability_job()
        self.portability_timer.start()
        self._poll_portability_job()

    def _poll_portability_job(self) -> None:
        if not self.portability_active or self.portability_job is None:
            self.portability_timer.stop()
            return
        job_id = self.portability_job.get("job_id")
        if not job_id:
            return
        self._start(
            "Workspace 이동 상태 확인",
            lambda: self.client.request("GET", f"/v1/portability/jobs/{job_id}"),
            self._portability_job_status_loaded,
            announce=False,
        )

    def _portability_job_status_loaded(self, response: CliApiResponse) -> None:
        job = response.body.get("job", {})
        if not isinstance(job, dict):
            return
        if self.portability_job is not None and job.get("job_id") != self.portability_job.get("job_id"):
            return
        self.portability_job = job
        if str(job.get("state")) in {"SUCCEEDED", "FAILED"}:
            self.portability_active = False
            self.portability_timer.stop()
        self._render_portability_job()

    def _render_portability_job(self) -> None:
        if self.portability_dialog is None or self.portability_job is None:
            return
        job = self.portability_job
        operation = str(job.get("operation", ""))
        state = str(job.get("state", "UNKNOWN"))
        status = f"{operation} | {state} | Job ID: {job.get('job_id', '-')}"
        if operation == "IMPORT_PREFLIGHT":
            self.portability_import_status.setText(status)
        else:
            self.portability_import_status.setText(status)
        if state == "SUCCEEDED" and isinstance(job.get("result"), dict):
            result = dict(job["result"])
            if operation == "IMPORT_PREFLIGHT":
                if (
                    result.get("package_path") != self.portability_package.text()
                    or result.get("destination_root") != self.portability_destination.text()
                ):
                    self.portability_import_status.setText(
                        "검사 중 입력이 변경되었습니다. 현재 값으로 다시 검사하세요."
                    )
                    return
                self.portability_preflight = result
                self.portability_import_approval.setEnabled(True)
                self.portability_import_approval.setChecked(False)
                expires = datetime.fromtimestamp(
                    int(result.get("expires_at_ns", 0)) / 1_000_000_000
                ).astimezone()
                detail = {
                    "package_sha256": result.get("package_sha256"),
                    "package_size_bytes": result.get("package_size_bytes"),
                    "repository_schema_version": result.get("repository_schema_version"),
                    "file_count": result.get("file_count"),
                    "identity_count": result.get("identity_count"),
                    "destination_root": result.get("destination_root"),
                    "approval_expires": expires.isoformat(timespec="seconds"),
                }
                self.portability_import_status.setText(
                    "dry-run 통과. 대상 폴더는 변경되지 않았습니다. 가져오기 전에 내용을 확인하세요."
                )
            else:
                self.portability_preflight = None
                self.portability_import_approval.setChecked(False)
                self.portability_import_approval.setEnabled(False)
                detail = {
                    "destination_root": result.get("destination_root"),
                    "package_sha256": result.get("package_sha256"),
                    "file_count": result.get("file_count"),
                    "identity_count": result.get("identity_count"),
                }
                self.portability_import_status.setText(
                    "가져오기 완료. 새 데이터 루트를 사용하려면 NVS_DATA_DIR을 대상 폴더로 설정하세요."
                )
                self.status_label.setText(
                    f"● Workspace 가져오기 완료 · {result.get('file_count', 0)} files"
                )
            self.portability_import_detail.setPlainText(
                json.dumps(detail, ensure_ascii=False, indent=2)
            )
        elif state == "FAILED" and isinstance(job.get("error"), dict):
            error = dict(job["error"])
            self.portability_import_status.setText("Workspace 이동 작업이 실패했습니다.")
            self.portability_import_detail.setPlainText(
                f"{error.get('message', '작업이 실패했습니다.')}\n\n"
                f"오류 코드: {error.get('code', 'PORTABILITY_FAILED')}"
            )
        else:
            self.portability_import_detail.setPlainText(
                "패키지 hash, manifest, SQLite integrity, schema와 identity 충돌을 확인 중입니다."
            )
        self._update_portability_import_enabled()

    def _update_portability_import_enabled(self, *_: object) -> None:
        if not hasattr(self, "portability_import_button"):
            return
        self.portability_import_button.setEnabled(
            self.portability_preflight is not None
            and self.portability_import_approval.isChecked()
            and not self.portability_active
        )

    def _scenario_project_changed(self, *_: object) -> None:
        self._clear_scenario_preflight()
        self._load_scenario_metadata()

    def _load_scenario_metadata(self) -> None:
        if not hasattr(self, "scenario_project"):
            return
        project_id = self.scenario_project.currentData()
        if not project_id:
            self.scenario_versions.clear()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            actions = self.client.request("GET", "/v1/scenario-actions")
            versions = self.client.request(
                "GET", f"/v1/scenario-versions?project_id={encoded}"
            )
            _require_ok(actions)
            _require_ok(versions)
            return actions, versions

        self._start("시나리오 메타데이터 불러오기", operation, self._scenario_metadata_loaded)

    def _scenario_metadata_loaded(
        self, responses: tuple[CliApiResponse, CliApiResponse]
    ) -> None:
        actions, versions = responses
        self.scenario_actions = [
            item for item in actions.body.get("items", []) if isinstance(item, dict)
        ]
        self.scenario_action_table.setRowCount(len(self.scenario_actions))
        for row, action in enumerate(self.scenario_actions):
            values = (
                action.get("action", "-"),
                ", ".join(action.get("safety_classes", [])),
                "예" if action.get("idempotent") else "아니요",
            )
            for column, value in enumerate(values):
                self.scenario_action_table.setItem(row, column, QTableWidgetItem(str(value)))
        if self.scenario_actions:
            self.scenario_action_table.selectRow(0)
        current = self.scenario_versions.currentData()
        self.scenario_versions.clear()
        for version in reversed(list(versions.body.get("items", []))):
            if not isinstance(version, dict):
                continue
            label = f"{version.get('scenario_id', '-')} · {str(version.get('sha256', ''))[:12]}"
            self.scenario_versions.addItem(label, version.get("id"))
        if current:
            index = self.scenario_versions.findData(current)
            if index >= 0:
                self.scenario_versions.setCurrentIndex(index)

    def _scenario_action_selected(self) -> None:
        row = self.scenario_action_table.currentRow()
        if not 0 <= row < len(self.scenario_actions):
            return
        action = self.scenario_actions[row]
        target = action.get("target") or "사용하지 않음"
        required = ", ".join(action.get("required_inputs", [])) or "없음"
        optional = ", ".join(action.get("optional_inputs", [])) or "없음"
        safety = ", ".join(action.get("safety_classes", [])) or "없음"
        self.scenario_action_help.setPlainText(
            f"Action: {action.get('action', '-')}\n"
            f"Target: {target}\n"
            f"필수 입력: {required}\n"
            f"선택 입력: {optional}\n"
            f"안전 등급: {safety}\n"
            f"재시도 안전: {'예' if action.get('idempotent') else '아니요'}\n\n"
            "비밀번호와 OTP는 YAML에 직접 쓰지 말고 ${params.name} 형태로 전달하세요."
        )

    def _scenario_parameters_value(self) -> dict[str, object] | None:
        try:
            value = json.loads(self.scenario_parameters.toPlainText() or "{}")
        except json.JSONDecodeError as error:
            self._show_error(
                "SCENARIO_PARAMETERS_INVALID",
                f"Parameters JSON 오류: {error.msg} (line {error.lineno}, column {error.colno})",
            )
            return None
        if not isinstance(value, dict):
            self._show_error("SCENARIO_PARAMETERS_INVALID", "Parameters는 JSON 객체여야 합니다.")
            return None
        return value

    def _validate_scenario(self) -> None:
        source = self.scenario_source.toPlainText()
        if not source.strip():
            self._show_error("SCENARIO_SOURCE_REQUIRED", "시나리오 YAML을 입력하세요.")
            return
        self._start(
            "시나리오 검증",
            lambda: self.client.request(
                "POST",
                "/v1/scenarios:validate",
                payload={"source": source, "source_name": "workbench.yaml"},
                mutation=True,
            ),
            self._scenario_validated,
            self.scenario_validate_button,
        )

    def _scenario_validated(self, response: CliApiResponse) -> None:
        validation = response.body.get("validation", {})
        if not isinstance(validation, dict):
            self._show_error("SCENARIO_RESPONSE_INVALID", "검증 응답 형식이 올바르지 않습니다.")
            return
        self._populate_scenario_tree(validation.get("tree", {}))
        safety = validation.get("derived_safety_classes", [])
        approval = "필요" if validation.get("approval_required") else "불필요"
        self.scenario_validation.setPlainText(
            f"VALID · {validation.get('total_steps', 0)} steps · "
            f"timeout {validation.get('run_timeout_ms', 0)} ms · hash {validation.get('source_sha256', '-') }"
        )
        self.scenario_safety.setPlainText(
            "검증 통과\n"
            f"Scenario: {validation.get('name', '-')} ({validation.get('scenario_id', '-')})\n"
            f"안전 등급: {', '.join(safety) or '없음'}\n"
            f"승인: {approval}\n\n"
            "YAML, Parameters, Inventory, Policy, Fixture 해시가 하나의 승인 컨텍스트로 결합됩니다."
        )
        self.status_label.setText("● 시나리오 검증 통과")

    def _preflight_scenario(self) -> None:
        project_id = self.scenario_project.currentData()
        parameters = self._scenario_parameters_value()
        actor = self.scenario_actor.text().strip()
        if not project_id or parameters is None or not actor:
            if not project_id or not actor:
                self._show_error("INPUT_REQUIRED", "프로젝트와 실행자를 입력하세요.")
            return
        payload = {
            "project_id": project_id,
            "scenario": self.scenario_source.toPlainText(),
            "parameters": parameters,
            "actor": actor,
            "seed": self.scenario_seed.value(),
        }
        self._start(
            "시나리오 사전 확인",
            lambda: self.client.request(
                "POST", "/v1/scenarios:preflight", payload=payload, mutation=True
            ),
            self._scenario_preflight_ready,
            self.scenario_preflight_button,
        )

    def _scenario_preflight_ready(self, response: CliApiResponse) -> None:
        value = response.body.get("preflight", {})
        if not isinstance(value, dict):
            self._show_error("SCENARIO_RESPONSE_INVALID", "사전 확인 응답이 올바르지 않습니다.")
            return
        self.scenario_preflight = dict(value)
        self.scenario_approval = None
        self._populate_scenario_tree(value.get("tree", {}))
        safety = ", ".join(value.get("derived_safety_classes", [])) or "없음"
        self.scenario_validation.setPlainText(
            f"PREFLIGHT READY · version {value.get('scenario_version_id', '-')} · "
            f"hash {value.get('scenario_hash', '-')}"
        )
        self.scenario_safety.setPlainText(
            f"안전 등급: {safety}\n"
            f"승인 필요: {'예' if value.get('approval_required') else '아니요'}\n"
            f"Scenario hash: {value.get('scenario_hash', '-')}\n"
            f"Parameter hash: {value.get('parameter_hash', '-')}\n"
            f"Inventory hash: {value.get('inventory_hash', '-')}\n"
            f"Policy hash: {value.get('policy_hash', '-')}\n"
            f"Fixture hash: {value.get('fixture_hash', '-')}\n"
            f"승인 만료(ns): {value.get('expires_at_ns', '-')}"
        )
        self._update_scenario_actions()
        self._load_scenario_metadata()
        self.status_label.setText("● 시나리오 사전 확인 완료 · 불변 버전 저장됨")

    def _approve_scenario(self) -> None:
        if self.scenario_preflight is None or not self.scenario_lab_opt_in.isChecked():
            self._show_error("SCENARIO_APPROVAL_REQUIRED", "Lab 대상 확인 후 승인하세요.")
            return
        preflight_id = quote(str(self.scenario_preflight.get("preflight_id", "")), safe="")
        self._start(
            "시나리오 안전 승인",
            lambda: self.client.request(
                "POST",
                f"/v1/scenario-preflights/{preflight_id}:approve",
                payload={"approver": self.scenario_actor.text().strip()},
                mutation=True,
            ),
            self._scenario_approved,
            self.scenario_approve_button,
        )

    def _scenario_approved(self, response: CliApiResponse) -> None:
        approval = response.body.get("approval", {})
        self.scenario_approval = dict(approval) if isinstance(approval, dict) else None
        self._update_scenario_actions()
        if self.scenario_approval:
            self.scenario_safety.appendPlainText(
                "\n승인 완료"
                f"\nApprover: {self.scenario_approval.get('approver', '-')}"
                f"\nBinding: {self.scenario_approval.get('binding_hash', '-')}"
            )
        self.status_label.setText("● 해시 결합 안전 승인 완료")

    def _run_scenario(self) -> None:
        if self.scenario_preflight is None:
            self._show_error("SCENARIO_PREFLIGHT_REQUIRED", "먼저 사전 확인을 실행하세요.")
            return
        if self.scenario_preflight.get("approval_required") and self.scenario_approval is None:
            self._show_error("SCENARIO_APPROVAL_REQUIRED", "위험 단계 실행에는 안전 승인이 필요합니다.")
            return
        preflight_id = quote(str(self.scenario_preflight.get("preflight_id", "")), safe="")
        self.scenario_output.setPlainText("실행을 시작합니다. 실시간 단계 상태는 실행 모니터에서 확인할 수 있습니다.")
        self.scenario_inspector.setCurrentIndex(2)
        self._start(
            "시나리오 실행",
            lambda: self.client.request(
                "POST",
                f"/v1/scenario-preflights/{preflight_id}:start",
                payload={
                    "actor": self.scenario_actor.text().strip(),
                    "seed": self.scenario_seed.value(),
                },
                mutation=True,
            ),
            self._scenario_started,
            self.scenario_run_button,
        )

    def _scenario_started(self, response: CliApiResponse) -> None:
        execution = response.body.get("execution", {})
        self.scenario_output.setPlainText(json.dumps(execution, ensure_ascii=False, indent=2))
        run = execution.get("run", {}) if isinstance(execution, dict) else {}
        run_id = str(run.get("id", ""))
        if not run_id:
            self._show_error("SCENARIO_RESPONSE_INVALID", "실행 응답에 Run ID가 없습니다.")
            return
        self._monitored_run_id = run_id
        self.status_label.setText(f"◌ 시나리오 실행 {run.get('state', 'RUNNING')}")
        project_id = self.scenario_project.currentData()
        index = self.run_project.findData(project_id)
        if index >= 0:
            self.run_project.blockSignals(True)
            self.run_project.setCurrentIndex(index)
            self.run_project.blockSignals(False)
        if self.run_auto_refresh.isChecked():
            self.run_refresh_timer.start()
        self._select_page(13)

    def _clear_scenario_preflight(self, *_: object) -> None:
        self.scenario_preflight = None
        self.scenario_approval = None
        if hasattr(self, "scenario_approve_button"):
            self.scenario_approve_button.setEnabled(False)
            self.scenario_run_button.setEnabled(False)
            self.scenario_validation.setPlainText(
                "내용이 변경되었습니다. 다시 검증하고 사전 확인을 실행하세요."
            )

    def _update_scenario_actions(self, *_: object) -> None:
        prepared = self.scenario_preflight is not None
        required = bool(self.scenario_preflight and self.scenario_preflight.get("approval_required"))
        approved = self.scenario_approval is not None
        self.scenario_approve_button.setEnabled(
            prepared and required and self.scenario_lab_opt_in.isChecked() and not approved
        )
        self.scenario_run_button.setEnabled(prepared and (not required or approved))

    def _populate_scenario_tree(self, tree: object) -> None:
        self.scenario_tree.clear()
        if not isinstance(tree, dict):
            return

        def append(parent: QTreeWidgetItem, value: dict[str, Any]) -> None:
            item = QTreeWidgetItem(
                parent,
                [str(value.get("id", "-")), str(value.get("action", "-"))],
            )
            safety = ", ".join(value.get("safety_classes", []))
            item.setToolTip(0, f"Target: {value.get('target') or '-'} · Safety: {safety or '-'}")
            for child in value.get("children", []):
                if isinstance(child, dict):
                    append(item, child)

        for group in ("setup", "steps", "assertions", "cleanup"):
            root = QTreeWidgetItem(self.scenario_tree, [group.upper(), ""])
            for step in tree.get(group, []):
                if isinstance(step, dict):
                    append(root, step)
            root.setExpanded(True)
        self.scenario_tree.expandAll()

    def _toggle_run_auto_refresh(self, enabled: bool) -> None:
        if enabled and self._monitored_run_id:
            self.run_refresh_timer.start()
            self._refresh_monitored_run()
        else:
            self.run_refresh_timer.stop()

    def _refresh_monitored_run(self) -> None:
        if (
            not self.run_auto_refresh.isChecked()
            or not self._monitored_run_id
            or self.pages.currentIndex() != 13
            or self._tasks
        ):
            return
        self._request_scenario_runs(announce=False)

    def _load_scenario_runs(self, *_: object) -> None:
        self._request_scenario_runs(announce=True)

    def _request_scenario_runs(self, *, announce: bool) -> None:
        if not hasattr(self, "run_project"):
            return
        project_id = self.run_project.currentData()
        if not project_id:
            self.scenario_runs = []
            self.run_table.setRowCount(0)
            self.run_step_tree.clear()
            return
        encoded = quote(str(project_id), safe="")
        self._start(
            "실행 목록 불러오기",
            lambda: self.client.request("GET", f"/v1/projects/{encoded}/runs?limit=200"),
            self._scenario_runs_loaded,
            announce=announce,
        )

    def _scenario_runs_loaded(self, response: CliApiResponse) -> None:
        selected_id: str | None = None
        selected_row = self.run_table.currentRow()
        if 0 <= selected_row < len(self.scenario_runs):
            selected_id = str(self.scenario_runs[selected_row].get("id", ""))
        self.scenario_runs = [
            item for item in response.body.get("items", []) if isinstance(item, dict)
        ][::-1]
        self.run_table.blockSignals(True)
        self.run_table.setRowCount(len(self.scenario_runs))
        for row, run in enumerate(self.scenario_runs):
            started = int(run.get("started_at_ns") or 0)
            timestamp = (
                datetime.fromtimestamp(started / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if started
                else "-"
            )
            values = (
                run.get("state", "-"),
                run.get("id", "-"),
                run.get("scenario_version_id", "-"),
                run.get("terminal_reason_code", "-"),
                run.get("seed", "-"),
                timestamp,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value or "-"))
                item.setData(Qt.ItemDataRole.UserRole, run.get("id"))
                self.run_table.setItem(row, column, item)
        self.run_last_refresh.setText(
            f"갱신 {datetime.now().astimezone().strftime('%H:%M:%S')}"
        )
        if self.scenario_runs:
            preferred = self._monitored_run_id or selected_id
            row = next(
                (
                    index
                    for index, item in enumerate(self.scenario_runs)
                    if str(item.get("id", "")) == preferred
                ),
                0,
            )
            self.run_table.selectRow(row)
            selected_run = self.scenario_runs[row]
            terminal = {
                "PASSED", "FAILED", "INCONCLUSIVE", "ERROR", "CANCELLED", "ABORTED",
                "ABORTED_ENGINE_CRASH",
            }
            if (
                str(selected_run.get("id", "")) == self._monitored_run_id
                and str(selected_run.get("state", "")) in terminal
            ):
                self.run_refresh_timer.stop()
                self.status_label.setText(
                    f"● 시나리오 실행 {selected_run.get('state', '완료')}"
                )
            self.run_table.blockSignals(False)
            self._scenario_run_selected()
        else:
            self.run_table.blockSignals(False)
            self.run_step_tree.clear()
            self.run_inspector.setPlainText("이 프로젝트에는 아직 시나리오 실행 기록이 없습니다.")

    def _scenario_run_selected(self) -> None:
        row = self.run_table.currentRow()
        if not 0 <= row < len(self.scenario_runs):
            self.run_cancel_button.setEnabled(False)
            self.run_verify_button.setEnabled(False)
            self.run_export_button.setEnabled(False)
            return
        run = self.scenario_runs[row]
        terminal = {
            "PASSED", "FAILED", "INCONCLUSIVE", "ERROR", "CANCELLED", "ABORTED",
            "ABORTED_ENGINE_CRASH", "CANCELLING",
        }
        self.run_cancel_button.setEnabled(str(run.get("state")) not in terminal)
        evidence_ready = str(run.get("state")) in terminal - {"CANCELLING"}
        self.run_verify_button.setEnabled(evidence_ready)
        self.run_export_button.setEnabled(evidence_ready)
        self.run_inspector.setPlainText(json.dumps(run, ensure_ascii=False, indent=2))
        run_id = quote(str(run.get("id", "")), safe="")
        self._start(
            "단계 상태 불러오기",
            lambda: self.client.request("GET", f"/v1/runs/{run_id}/steps?limit=200"),
            self._scenario_steps_loaded,
            announce=False,
        )

    def _scenario_steps_loaded(self, response: CliApiResponse) -> None:
        self.scenario_steps = [
            item for item in response.body.get("items", []) if isinstance(item, dict)
        ]
        self.run_step_tree.clear()
        items: dict[str, QTreeWidgetItem] = {}
        for step in self.scenario_steps:
            values = [
                str(step.get("step_key", "-")),
                str(step.get("action", "-")),
                str(step.get("state", "-")),
                str(step.get("reason_code") or "-"),
                str(step.get("attempts", 0)),
            ]
            parent = items.get(str(step.get("parent_id")))
            item = QTreeWidgetItem(parent or self.run_step_tree, values)
            item.setData(0, Qt.ItemDataRole.UserRole, step.get("id"))
            items[str(step.get("id"))] = item
        self.run_step_tree.expandAll()

    def _scenario_step_selected(self) -> None:
        selected = self.run_step_tree.selectedItems()
        if not selected:
            return
        step_id = selected[0].data(0, Qt.ItemDataRole.UserRole)
        step = next((item for item in self.scenario_steps if item.get("id") == step_id), None)
        if step is not None:
            self.run_inspector.setPlainText(json.dumps(step, ensure_ascii=False, indent=2))

    def _verify_scenario_evidence(self) -> None:
        row = self.run_table.currentRow()
        if not 0 <= row < len(self.scenario_runs):
            return
        run_id = quote(str(self.scenario_runs[row].get("id", "")), safe="")
        self._start(
            "Run 증적 검증",
            lambda: self.client.request(
                "GET", f"/v1/runs/{run_id}/evidence-verification"
            ),
            self._scenario_evidence_verified,
            self.run_verify_button,
        )

    def _scenario_evidence_verified(self, response: CliApiResponse) -> None:
        verification = response.body.get("verification", {})
        self.run_inspector.setPlainText(
            json.dumps(response.body, ensure_ascii=False, indent=2)
        )
        valid = isinstance(verification, dict) and verification.get("valid") is True
        self.status_label.setText(
            "● Run 증적 검증 통과" if valid else "! Run 증적 검증 실패"
        )

    def _export_scenario_bundle(self) -> None:
        row = self.run_table.currentRow()
        if not 0 <= row < len(self.scenario_runs):
            return
        run_id = str(self.scenario_runs[row].get("id", ""))
        self._start(
            "증적 번들 생성",
            lambda: self.client.request(
                "POST",
                "/v1/exports",
                payload={"format": "bundle", "run_id": run_id},
                mutation=True,
            ),
            self._scenario_export_ready,
            self.run_export_button,
        )

    def _scenario_export_ready(self, response: CliApiResponse) -> None:
        job = response.body.get("job", {})
        if not isinstance(job, dict) or not job.get("download_path"):
            self._show_error("EVIDENCE_EXPORT_INVALID", "번들 작업 응답이 올바르지 않습니다.")
            return
        self.run_export_job = dict(job)
        self.run_inspector.setPlainText(
            json.dumps({"export": job}, ensure_ascii=False, indent=2)
        )
        selected, _filter = QFileDialog.getSaveFileName(
            self,
            "검증 증적 번들 저장",
            str(job.get("filename", "netverify-evidence.zip")),
            "ZIP archive (*.zip)",
        )
        if not selected:
            self.status_label.setText("증적 번들 저장을 취소했습니다.")
            return
        self._save_scenario_export(job, Path(selected))

    def _save_scenario_export(
        self,
        job: Mapping[str, object],
        destination: Path,
    ) -> None:
        self._start(
            "증적 번들 저장",
            lambda: self._download_and_save_export(job, destination),
            self._scenario_export_saved,
            self.run_export_button,
        )

    def _download_and_save_export(
        self,
        job: Mapping[str, object],
        destination: Path,
    ) -> dict[str, object]:
        response = self.client.download(str(job["download_path"]))
        if not isinstance(response, CliBinaryResponse):
            raise TypeError("binary export response is invalid")
        expected_size = int(job["size_bytes"])
        expected_sha256 = str(job["sha256"])
        actual_sha256 = hashlib.sha256(response.content).hexdigest()
        if len(response.content) != expected_size or actual_sha256 != expected_sha256:
            raise ValueError("downloaded evidence bundle does not match export metadata")
        if not destination.parent.is_dir():
            raise ValueError("selected export directory does not exist")
        temporary = destination.with_name(
            f".{destination.name}.{uuid.uuid4().hex}.tmp"
        )
        try:
            with temporary.open("xb") as stream:
                stream.write(response.content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        return {
            "path": str(destination.resolve()),
            "size_bytes": len(response.content),
            "sha256": actual_sha256,
            "verified": True,
        }

    def _scenario_export_saved(self, receipt: Mapping[str, object]) -> None:
        self.run_inspector.setPlainText(
            json.dumps(
                {"export": self.run_export_job, "saved": dict(receipt)},
                ensure_ascii=False,
                indent=2,
            )
        )
        self.status_label.setText(f"● 증적 번들 저장 완료 · {receipt.get('path', '-')}")

    def _cancel_scenario_run(self) -> None:
        row = self.run_table.currentRow()
        if not 0 <= row < len(self.scenario_runs):
            return
        run = self.scenario_runs[row]
        run_id = quote(str(run.get("id", "")), safe="")
        version = int(run.get("state_version", 0))
        self._start(
            "실행 취소",
            lambda: self.client.request(
                "POST",
                f"/v1/runs/{run_id}:cancel",
                payload={
                    "expected_state_version": version,
                    "reason_code": "GUI_CANCEL_REQUESTED",
                },
                if_match=version,
                mutation=True,
            ),
            self._scenario_cancel_requested,
            self.run_cancel_button,
        )

    def _scenario_cancel_requested(self, response: CliApiResponse) -> None:
        run = response.body.get("run", {})
        if isinstance(run, dict) and run.get("id"):
            self._monitored_run_id = str(run["id"])
            self.status_label.setText(f"◌ 시나리오 실행 {run.get('state', 'CANCELLING')}")
        if self.run_auto_refresh.isChecked():
            self.run_refresh_timer.start()
        self._request_scenario_runs(announce=False)

    @Slot(int)
    def _select_page(self, index: int) -> None:
        if not 0 <= index < self.pages.count():
            return
        self.pages.setCurrentIndex(index)
        self.context_title.setText(
            [
                "개요",
                "장비",
                "CLI",
                "SNMP",
                "Syslog",
                "파일 전송",
                "Flow/IPFIX",
                "NTP",
                "RADIUS",
                "TACACS+",
                "NMS",
                "NETCONF",
                "시나리오",
                "실행 모니터",
                "결과",
                "저장 분석",
                "환경 점검",
                "성능 판정",
                "자격 증명",
            ][index]
        )
        if self.navigation.currentRow() != index:
            self.navigation.setCurrentRow(index)
        if self.compact_navigation.currentIndex() != index:
            self.compact_navigation.setCurrentIndex(index)
        if index == 4:
            self._load_syslog_data()
        if index == 5:
            self._load_file_transfer_data()
        if index == 6:
            self._load_flow_data()
            self.flow_live_timer.start()
        else:
            self.flow_live_timer.stop()
        if index == 7:
            self._load_ntp_data()
            self.ntp_live_timer.start()
        else:
            self.ntp_live_timer.stop()
        if index == 8:
            self._load_radius_data()
        if index == 9:
            self._load_tacacs_data()
        if index == 10:
            self._load_nms_data()
        if index == 12:
            self._load_scenario_metadata()
        if index == 13:
            self._load_scenario_runs()
        if index == 14:
            self._load_receipts(announce=True)
        if index == 15 and not self.analytics_items:
            self._reset_analytics_query()
        if index == 17 and not self.performance_profiles:
            self._load_performance_profiles()
        if index == 18:
            self._load_vault_data()

    @Slot()
    def refresh(self) -> None:
        self.project_devices.clear()
        self._load_projects()

    def _load_projects(self) -> None:
        self._start(
            "프로젝트 불러오기",
            lambda: self.client.request("GET", "/v1/projects"),
            self._projects_loaded,
        )

    def _projects_loaded(self, response: CliApiResponse) -> None:
        self.projects = list(response.body.get("items", []))
        self.project_count.setText(f"{len(self.projects)}개")
        current_ids = (
            self.device_project.currentData(),
            self.inventory_import_project.currentData(),
            self.cli_device_project.currentData(),
            self.snmp_device_project.currentData(),
            self.cli_project.currentData(),
            self.snmp_project.currentData(),
            self.syslog_project.currentData(),
            self.file_project.currentData(),
            self.flow_project.currentData(),
            self.ntp_project.currentData(),
            self.radius_project.currentData(),
            self.tacacs_project.currentData(),
            self.nms_project.currentData(),
            self.netconf_project.currentData(),
            self.scenario_project.currentData(),
            self.run_project.currentData(),
            self.results_project.currentData(),
            self.analytics_project.currentData(),
        )
        for combo, current in zip(
            (
                self.device_project,
                self.inventory_import_project,
                self.cli_device_project,
                self.snmp_device_project,
                self.cli_project,
                self.snmp_project,
                self.syslog_project,
                self.file_project,
                self.flow_project,
                self.ntp_project,
                self.radius_project,
                self.tacacs_project,
                self.nms_project,
                self.netconf_project,
                self.scenario_project,
                self.run_project,
                self.results_project,
                self.analytics_project,
            ),
            current_ids,
            strict=True,
        ):
            combo.blockSignals(True)
            combo.clear()
            for project in self.projects:
                combo.addItem(str(project.get("name", "이름 없음")), project.get("id"))
            if current:
                index = combo.findData(current)
                if index >= 0:
                    combo.setCurrentIndex(index)
            combo.blockSignals(False)
        pending = self._pending_quick_target
        if pending is not None:
            project_combo = {
                "netconf": self.netconf_project,
                "cli": self.cli_project,
                "sftp": self.file_project,
                "snmp": self.snmp_project,
            }.get(pending.get("category"))
            if project_combo is not None:
                index = project_combo.findData(pending.get("project_id"))
                if index >= 0:
                    project_combo.blockSignals(True)
                    project_combo.setCurrentIndex(index)
                    project_combo.blockSignals(False)
        self.status_label.setText("● 로컬 엔진 준비됨")
        self._project_changed()

    def _create_project(self) -> None:
        payload = {
            "name": self.project_name.text().strip(),
            "owner": self.project_owner.text().strip(),
            "timezone": self.project_timezone.text().strip(),
        }
        if not all(payload.values()):
            self._show_error("INPUT_REQUIRED", "프로젝트 이름, 소유자, 시간대를 입력하세요.")
            return
        self._start(
            "프로젝트 생성",
            lambda: self.client.request("POST", "/v1/projects", payload=payload, mutation=True),
            self._project_created,
            self.create_project_button,
        )

    def _project_created(self, _: CliApiResponse) -> None:
        self.project_name.clear()
        self._load_projects()
        self.status_label.setText("● 프로젝트가 생성되었습니다")

    def _choose_inventory_import_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "장비 Inventory 파일 선택",
            "",
            "Inventory (*.json *.csv);;JSON (*.json);;CSV (*.csv)",
        )
        if not file_path:
            return
        try:
            with open(file_path, encoding="utf-8-sig", newline="") as stream:
                content = stream.read(2 * 1024 * 1024 + 1)
        except (OSError, UnicodeError) as error:
            self._show_error("INVENTORY_FILE_INVALID", str(error))
            return
        if len(content) > 2 * 1024 * 1024:
            self._show_error(
                "INVENTORY_FILE_TOO_LARGE",
                "Inventory 파일은 UTF-8 텍스트 2 MiB 이하여야 합니다.",
            )
            return
        self.inventory_import_path.setText(file_path)
        self.inventory_import_format.setCurrentIndex(
            1 if file_path.lower().endswith(".csv") else 0
        )
        self.inventory_import_content.setPlainText(content)
        self.status_label.setText("● Inventory 파일을 불러왔습니다. 변경 미리보기를 실행하세요")

    def _clear_inventory_import_preview(self, *_: object) -> None:
        self.inventory_import_preview = None
        self.inventory_import_operations = []
        if not hasattr(self, "inventory_import_commit_button"):
            return
        self.inventory_import_commit_button.setEnabled(False)
        self.inventory_import_table.setRowCount(0)
        self.inventory_import_detail.clear()
        self.inventory_import_summary.setText(
            "Dry-run이 CREATE / UPDATE / UNCHANGED를 계산한 뒤에만 적용할 수 있습니다."
        )

    def _preview_inventory_import(self) -> None:
        project_id = self.inventory_import_project.currentData()
        content = self.inventory_import_content.toPlainText()
        if not project_id or not content.strip():
            self._show_error(
                "INPUT_REQUIRED",
                "프로젝트를 선택하고 JSON 또는 CSV Inventory 내용을 입력하세요.",
            )
            return
        payload = {
            "source_format": self.inventory_import_format.currentData(),
            "content": content,
        }
        path = f"/v1/projects/{quote(str(project_id), safe='')}/inventory-imports:dry-run"
        self._start(
            "Inventory 변경 미리보기",
            lambda: self.client.request("POST", path, payload=payload, mutation=True),
            self._inventory_import_previewed,
            self.inventory_import_preview_button,
        )

    def _inventory_import_previewed(self, response: CliApiResponse) -> None:
        record = response.body.get("inventory_import", {})
        preview = response.body.get("preview", {})
        if not isinstance(record, dict) or not isinstance(preview, dict):
            self._show_error("INVENTORY_PREVIEW_INVALID", "미리보기 응답 형식이 잘못되었습니다.")
            return
        operations = preview.get("operations", [])
        if not isinstance(operations, list):
            self._show_error("INVENTORY_PREVIEW_INVALID", "미리보기 작업 목록이 없습니다.")
            return
        self.inventory_import_preview = dict(record)
        self.inventory_import_operations = [
            dict(item) for item in operations if isinstance(item, dict)
        ]
        self.inventory_import_table.setRowCount(len(self.inventory_import_operations))
        for row, operation in enumerate(self.inventory_import_operations):
            after = operation.get("after", {})
            device = after.get("device", {}) if isinstance(after, dict) else {}
            endpoints = after.get("endpoints", []) if isinstance(after, dict) else []
            vendor = str(device.get("vendor") or "-") if isinstance(device, dict) else "-"
            product = str(device.get("product") or "-") if isinstance(device, dict) else "-"
            values = (
                operation.get("action", "-"),
                operation.get("name", "-"),
                device.get("mgmt_host", "-") if isinstance(device, dict) else "-",
                f"{vendor} / {product}",
                len(endpoints) if isinstance(endpoints, list) else 0,
            )
            for column, value in enumerate(values):
                self.inventory_import_table.setItem(row, column, QTableWidgetItem(str(value)))
        creates = int(preview.get("creates", 0))
        updates = int(preview.get("updates", 0))
        unchanged = int(preview.get("unchanged", 0))
        preview_hash = str(record.get("preview_hash", ""))
        self.inventory_import_summary.setText(
            f"Dry-run 완료 · CREATE {creates} · UPDATE {updates} · UNCHANGED {unchanged} · "
            f"hash {preview_hash[:12]}… · 적용 전 project version 재검증"
        )
        self.inventory_import_commit_button.setEnabled(True)
        if self.inventory_import_operations:
            self.inventory_import_table.selectRow(0)
        self.status_label.setText("● Inventory 변경 미리보기가 준비되었습니다")

    def _inventory_import_operation_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.inventory_import_operations):
            return
        self.inventory_import_detail.setPlainText(
            json.dumps(self.inventory_import_operations[row], ensure_ascii=False, indent=2)
        )

    def _commit_inventory_import(self) -> None:
        project_id = self.inventory_import_project.currentData()
        preview = self.inventory_import_preview
        if not project_id or preview is None:
            self._show_error(
                "INVENTORY_PREVIEW_REQUIRED",
                "현재 입력으로 변경 미리보기를 다시 실행하세요.",
            )
            return
        version = int(preview.get("base_project_version", -1))
        payload = {
            "import_id": preview.get("id"),
            "preview_hash": preview.get("preview_hash"),
            "expected_project_version": version,
        }
        path = f"/v1/projects/{quote(str(project_id), safe='')}/inventory-imports:commit"
        self._start(
            "Inventory 원자적 적용",
            lambda: self.client.request(
                "POST",
                path,
                payload=payload,
                if_match=version,
                mutation=True,
            ),
            self._inventory_import_committed,
            self.inventory_import_commit_button,
        )

    def _inventory_import_committed(self, response: CliApiResponse) -> None:
        project = response.body.get("project", {})
        self.project_devices.pop(str(project.get("id") or ""), None)
        applied = sum(
            1
            for operation in self.inventory_import_operations
            if operation.get("action") in {"CREATE", "UPDATE"}
        )
        self._clear_inventory_import_preview()
        self.inventory_import_summary.setText(
            f"적용 완료 · CREATE / UPDATE {applied}개 · "
            f"project version {project.get('state_version', '-')} · 새 미리보기 전 재적용 불가"
        )
        self._load_projects()
        self.status_label.setText(
            f"● Inventory {applied}개 변경을 원자적으로 적용했습니다 · "
            f"project version {project.get('state_version', '-')}"
        )

    def _load_project_devices(self, project_id: object) -> None:
        if not project_id:
            return
        normalized = str(project_id)
        if normalized in self._project_device_loads:
            return
        self._project_device_loads.add(normalized)
        encoded = quote(normalized, safe="")
        self._start(
            "공용 장비 불러오기",
            lambda: self.client.request(
                "GET", f"/v1/projects/{encoded}/devices?limit=200"
            ),
            lambda response: self._project_devices_loaded(normalized, response),
            announce=False,
            failure=lambda code, message: self._project_devices_failed(
                normalized, code, message
            ),
        )

    def _project_devices_loaded(
        self, project_id: str, response: CliApiResponse
    ) -> None:
        self._project_device_loads.discard(project_id)
        self.project_devices[project_id] = [
            item for item in response.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_shared_target_choices(project_id)
        if str(self.device_project.currentData() or "") == project_id:
            self._render_device_management_choices(project_id)
        if (
            self.quick_target_dialog is not None
            and str(self.quick_target_project.currentData() or "") == project_id
        ):
            self._populate_quick_target_devices()

    def _project_devices_failed(
        self, project_id: str, code: str, message: str
    ) -> None:
        self._project_device_loads.discard(project_id)
        self.status_label.setText(f"! {code}: 공용 장비 목록을 불러오지 못했습니다. {message}")

    def _device_management_project_changed(self, *_: object) -> None:
        project_id = str(self.device_project.currentData() or "")
        self._render_device_management_choices(project_id)
        if project_id:
            self._load_project_devices(project_id)

    def _render_device_management_choices(self, project_id: str) -> None:
        current = self.delete_device_combo.currentData()
        self.delete_device_combo.clear()
        devices = self.project_devices.get(project_id, [])
        for device in devices:
            label = f"{device.get('name', '-')} · {device.get('mgmt_host', '-')}"
            self.delete_device_combo.addItem(label, device.get("id"))
        if not devices:
            self.delete_device_combo.addItem("등록된 장비 없음", None)
        index = self.delete_device_combo.findData(current)
        if index >= 0:
            self.delete_device_combo.setCurrentIndex(index)
        self.delete_device_combo.setEnabled(bool(devices))
        self.delete_device_button.setEnabled(bool(devices))

    def _delete_selected_device(self) -> None:
        device_id = self.delete_device_combo.currentData()
        project_id = str(self.device_project.currentData() or "")
        if not device_id or not project_id:
            self._show_error("DEVICE_REQUIRED", "삭제할 장비를 선택하세요.")
            return
        name = self.delete_device_combo.currentText()
        answer = QMessageBox.question(
            self,
            "장비 삭제 확인",
            f"'{name}' 장비와 연결 설정을 삭제하시겠습니까?\n"
            "저장된 인증정보와 기존 실행 증적은 삭제되지 않습니다.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        encoded = quote(str(device_id), safe="")
        self._start(
            "장비 삭제",
            lambda: self.client.request(
                "DELETE", f"/v1/devices/{encoded}", payload={}, mutation=True
            ),
            lambda response: self._device_deleted(project_id, response),
            self.delete_device_button,
        )

    def _device_deleted(self, project_id: str, response: CliApiResponse) -> None:
        device = response.body.get("device", {})
        name = device.get("name", "장비") if isinstance(device, dict) else "장비"
        self.project_devices.pop(project_id, None)
        self._render_device_management_choices(project_id)
        self._load_project_devices(project_id)
        self._load_projects()
        self.status_label.setText(f"● {name} 장비와 Endpoint를 삭제했습니다")

    def _render_shared_target_choices(self, project_id: str) -> None:
        if str(self.netconf_project.currentData() or "") == project_id:
            self._render_netconf_target_choices()
        if str(self.cli_project.currentData() or "") == project_id:
            self._render_cli_target_choices()
        if str(self.snmp_project.currentData() or "") == project_id:
            self._render_snmp_target_choices()

    @staticmethod
    def _selected_combo_device_id(combo: QComboBox) -> str | None:
        value = combo.itemData(combo.currentIndex(), _DEVICE_ID_ROLE)
        return str(value) if value else None

    def _initial_quick_target_device_id(self, protocol: str) -> str | None:
        combo = {
            "netconf": self.target_combo,
            "ssh": self.cli_target_combo,
            "sftp": self.file_sftp_target,
            "telnet": self.cli_target_combo,
            "snmp-v1": self.snmp_target_combo,
            "snmp-v2c": self.snmp_target_combo,
            "snmp-v3": self.snmp_target_combo,
        }.get(protocol)
        return self._selected_combo_device_id(combo) if combo is not None else None

    def _open_quick_target(self, initial_protocol: str) -> None:
        if self.quick_target_dialog is not None:
            self.quick_target_dialog.show()
            self.quick_target_dialog.raise_()
            self.quick_target_dialog.activateWindow()
            return

        self._quick_target_initial_device_id = self._initial_quick_target_device_id(
            initial_protocol
        )
        self._quick_target_origin = initial_protocol
        dialog = QDialog(self)
        dialog.setWindowTitle("빠른 대상 추가")
        dialog.setModal(True)
        dialog.setMinimumWidth(self.tokens.number("breakpoint", "minimum_window"))
        self.quick_target_dialog = dialog
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(
            self.tokens.number("space", "4"),
            self.tokens.number("space", "4"),
            self.tokens.number("space", "4"),
            self.tokens.number("space", "4"),
        )
        layout.setSpacing(self.tokens.number("space", "3"))
        layout.addWidget(_page_title("빠른 대상 추가"))

        summary = QLabel(
            "새 장비를 등록하거나 기존 장비에 프로토콜 연결을 추가합니다. "
            "기존 장비를 선택하면 이름과 주소를 다시 입력하지 않습니다."
        )
        summary.setWordWrap(True)
        layout.addWidget(summary)

        form = QFormLayout()
        self.quick_target_project = QComboBox()
        for project in self.projects:
            self.quick_target_project.addItem(
                str(project.get("name", "이름 없음")), project.get("id")
            )
        if not self.projects:
            self.quick_target_project.addItem("로컬 테스트 (자동 생성)", None)
        current_project = {
            "netconf": self.netconf_project.currentData(),
            "ssh": self.cli_project.currentData(),
            "sftp": self.file_project.currentData(),
            "telnet": self.cli_project.currentData(),
            "snmp-v1": self.snmp_project.currentData(),
            "snmp-v2c": self.snmp_project.currentData(),
            "snmp-v3": self.snmp_project.currentData(),
        }.get(initial_protocol)
        current_index = self.quick_target_project.findData(current_project)
        if current_index >= 0:
            self.quick_target_project.setCurrentIndex(current_index)

        self.quick_target_device = QComboBox()

        self.quick_target_protocol = QComboBox()
        for label, value in (
            ("NETCONF over SSH", "netconf"),
            ("SSH CLI", "ssh"),
            ("Telnet CLI", "telnet"),
            ("SNMP v1", "snmp-v1"),
            ("SNMP v2c", "snmp-v2c"),
            ("SNMP v3", "snmp-v3"),
        ):
            self.quick_target_protocol.addItem(label, value)
        protocol_index = self.quick_target_protocol.findData(
            "ssh" if initial_protocol == "sftp" else initial_protocol
        )
        self.quick_target_protocol.setCurrentIndex(max(0, protocol_index))

        self.quick_target_name = QLineEdit()
        self.quick_target_name.setPlaceholderText("선택 사항, 미입력 시 주소로 자동 생성")
        self.quick_target_host = QLineEdit()
        self.quick_target_host.setPlaceholderText("IPv4, IPv6 또는 DNS 이름")
        self.quick_target_port = QSpinBox()
        self.quick_target_port.setRange(1, 65535)
        self.quick_target_vendor = QLineEdit()
        self.quick_target_vendor.setPlaceholderText("선택 사항, 예: Nokia")
        self.quick_target_product = QLineEdit()
        self.quick_target_product.setPlaceholderText("선택 사항, 예: 7750 SR")
        self.quick_target_username = QLineEdit()
        self.quick_target_password = QLineEdit()
        self.quick_target_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.quick_target_community = QLineEdit()
        self.quick_target_community.setEchoMode(QLineEdit.EchoMode.Password)
        self.quick_target_usm_user = QLineEdit()
        self.quick_target_auth_passphrase = QLineEdit()
        self.quick_target_auth_passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.quick_target_privacy_passphrase = QLineEdit()
        self.quick_target_privacy_passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.quick_target_transport = QComboBox()
        self.quick_target_transport.addItems(["udp", "tcp"])
        self.quick_target_timeout = QSpinBox()
        self.quick_target_timeout.setRange(100, 120000)
        self.quick_target_timeout.setSingleStep(100)

        for label, widget in (
            ("프로젝트", self.quick_target_project),
            ("장비", self.quick_target_device),
            ("프로토콜", self.quick_target_protocol),
            ("장비 이름", self.quick_target_name),
            ("관리 주소", self.quick_target_host),
            ("포트", self.quick_target_port),
            ("제조사", self.quick_target_vendor),
            ("제품", self.quick_target_product),
            ("사용자 이름", self.quick_target_username),
            ("비밀번호", self.quick_target_password),
            ("SNMP 전송", self.quick_target_transport),
            ("Community", self.quick_target_community),
            ("USM 사용자", self.quick_target_usm_user),
            ("인증 암호", self.quick_target_auth_passphrase),
            ("암호화 암호", self.quick_target_privacy_passphrase),
            ("시간 제한(ms)", self.quick_target_timeout),
        ):
            form.addRow(label, widget)
        self.quick_target_form = form
        layout.addLayout(form)

        self.quick_target_security_note = QLabel()
        self.quick_target_security_note.setObjectName("StateMessage")
        self.quick_target_security_note.setWordWrap(True)
        layout.addWidget(self.quick_target_security_note)

        actions = QHBoxLayout()
        actions.addStretch(1)
        cancel = QPushButton("취소")
        cancel.clicked.connect(dialog.close)
        actions.addWidget(cancel)
        self.quick_target_save_button = QPushButton("저장하고 선택")
        self.quick_target_save_button.clicked.connect(self._save_quick_target)
        actions.addWidget(self.quick_target_save_button)
        layout.addLayout(actions)

        self.quick_target_protocol.currentIndexChanged.connect(
            self._quick_target_protocol_changed
        )
        self.quick_target_project.currentIndexChanged.connect(
            self._quick_target_project_changed
        )
        self.quick_target_device.currentIndexChanged.connect(
            self._quick_target_device_changed
        )
        self.quick_target_host.textChanged.connect(self._clear_quick_target_host_key_approval)
        self.quick_target_port.valueChanged.connect(self._clear_quick_target_host_key_approval)
        dialog.finished.connect(self._quick_target_dialog_closed)
        self._populate_quick_target_devices()
        self._quick_target_protocol_changed()
        dialog.open()

    def _quick_target_dialog_closed(self, *_: object) -> None:
        if self.quick_target_dialog is not None:
            self.quick_target_dialog.deleteLater()
        self.quick_target_dialog = None
        self._quick_target_initial_device_id = None
        self._quick_target_origin = None
        self._clear_quick_target_host_key_approval()

    def _clear_quick_target_host_key_approval(self, *_: object) -> None:
        self._quick_target_approved_host_key = None
        self._quick_target_approved_endpoint = None

    def _clear_advanced_target_host_key_approval(self, *_: object) -> None:
        self._advanced_target_approved_host_key = None
        self._advanced_target_approved_endpoint = None

    def _start_ssh_host_key_observation(
        self,
        *,
        host: str,
        port: int,
        timeout_ms: int,
        succeeded: Callable[[CliApiResponse], None],
        button: QPushButton,
    ) -> None:
        self._start(
            "SSH 서버 키 확인",
            lambda: self.client.request(
                "POST",
                "/v1/cli/host-key-observation",
                payload={"host": host, "port": port, "timeout_ms": timeout_ms},
                mutation=True,
            ),
            succeeded,
            button,
        )

    def _quick_target_project_changed(self, *_: object) -> None:
        self._quick_target_initial_device_id = None
        self._populate_quick_target_devices()
        self._load_project_devices(self.quick_target_project.currentData())

    def _populate_quick_target_devices(self) -> None:
        if not hasattr(self, "quick_target_device"):
            return
        project_id = str(self.quick_target_project.currentData() or "")
        current_device_id = (
            self._quick_target_initial_device_id
            or self.quick_target_device.currentData()
        )
        self.quick_target_device.blockSignals(True)
        self.quick_target_device.clear()
        self.quick_target_device.addItem("새 장비 등록", None)
        for device in self.project_devices.get(project_id, []):
            name = str(device.get("name") or "이름 없음")
            host = str(device.get("mgmt_host") or "주소 없음")
            self.quick_target_device.addItem(
                f"{name} ({host})", device.get("id")
            )
        if current_device_id:
            index = self.quick_target_device.findData(current_device_id)
            if index >= 0:
                self.quick_target_device.setCurrentIndex(index)
                self._quick_target_initial_device_id = None
        self.quick_target_device.blockSignals(False)
        self._quick_target_device_changed()

    def _quick_target_selected_device(self) -> dict[str, Any] | None:
        project_id = str(self.quick_target_project.currentData() or "")
        device_id = self.quick_target_device.currentData()
        return next(
            (
                device
                for device in self.project_devices.get(project_id, [])
                if device.get("id") == device_id
            ),
            None,
        )

    def _quick_target_device_changed(self, *_: object) -> None:
        device = self._quick_target_selected_device()
        if device is None:
            for field in (
                self.quick_target_name,
                self.quick_target_host,
                self.quick_target_vendor,
                self.quick_target_product,
            ):
                field.clear()
        else:
            self.quick_target_name.setText(str(device.get("name") or ""))
            self.quick_target_host.setText(str(device.get("mgmt_host") or ""))
            self.quick_target_vendor.setText(str(device.get("vendor") or ""))
            self.quick_target_product.setText(str(device.get("product") or ""))
        self._clear_quick_target_host_key_approval()
        self._quick_target_protocol_changed()

    def _quick_target_protocol_changed(self, *_: object) -> None:
        protocol = str(self.quick_target_protocol.currentData() or "")
        selected_device = self._quick_target_selected_device()
        self._clear_quick_target_host_key_approval()
        is_snmp = protocol.startswith("snmp-")
        is_snmp_v3 = protocol == "snmp-v3"
        uses_password = protocol in {"netconf", "ssh", "telnet"}
        for widget in (self.quick_target_username, self.quick_target_password):
            self.quick_target_form.setRowVisible(widget, uses_password)
        self.quick_target_form.setRowVisible(self.quick_target_transport, is_snmp)
        self.quick_target_form.setRowVisible(
            self.quick_target_community, is_snmp and not is_snmp_v3
        )
        for widget in (
            self.quick_target_usm_user,
            self.quick_target_auth_passphrase,
            self.quick_target_privacy_passphrase,
        ):
            self.quick_target_form.setRowVisible(widget, is_snmp_v3)
        self.quick_target_form.setRowVisible(self.quick_target_vendor, not is_snmp)
        self.quick_target_form.setRowVisible(self.quick_target_product, not is_snmp)

        defaults = {
            "netconf": (830, 15000),
            "ssh": (22, 15000),
            "telnet": (23, 15000),
            "snmp-v1": (161, 2000),
            "snmp-v2c": (161, 2000),
            "snmp-v3": (161, 2000),
        }
        port, timeout = defaults.get(protocol, (22, 15000))
        self.quick_target_port.setValue(port)
        self.quick_target_timeout.setValue(timeout)
        if is_snmp:
            if selected_device is None:
                self.quick_target_host.setText("127.0.0.1")
            self.quick_target_security_note.setText(
                "Community/USM 비밀은 Windows 사용자 암호화 Vault에 저장합니다. "
                "원격 장비는 읽기를 지원하고 SET 및 로컬 Agent는 Lab 안전 경계를 유지합니다."
            )
        else:
            if selected_device is None and self.quick_target_host.text() == "127.0.0.1":
                self.quick_target_host.clear()
            self.quick_target_security_note.setText(
                "SSH 기반 연결은 최초 저장 시 서버 키를 확인받고 이후 같은 키인지 검증합니다. "
                "Telnet은 IP 주소와 실행 시 Lab 승인이 필요합니다."
            )
        existing_device = selected_device is not None
        for field in (
            self.quick_target_name,
            self.quick_target_vendor,
            self.quick_target_product,
        ):
            field.setReadOnly(existing_device)
        self.quick_target_host.setReadOnly(existing_device or is_snmp)
        if existing_device:
            self.quick_target_security_note.setText(
                self.quick_target_security_note.text()
                + " 기존 장비에는 새 Endpoint만 추가합니다."
            )

    def _quick_target_host_key_observed(self, response: CliApiResponse) -> None:
        observation = response.body.get("observation", {})
        if not isinstance(observation, dict):
            self._show_error(
                "SSH_HOST_KEY_OBSERVATION_INVALID",
                "SSH 서버 키 응답이 올바르지 않습니다.",
            )
            return
        protocol = str(self.quick_target_protocol.currentData() or "")
        host = self.quick_target_host.text().strip()
        port = self.quick_target_port.value()
        if (
            protocol not in {"netconf", "ssh"}
            or observation.get("host") != host
            or observation.get("port") != port
        ):
            self._show_error(
                "SSH_TARGET_CHANGED",
                "서버 키를 확인하는 동안 대상 주소 또는 프로토콜이 변경되었습니다. "
                "다시 저장하세요.",
            )
            return
        fingerprint = str(observation.get("sha256_fingerprint", ""))
        if not fingerprint.startswith("SHA256:"):
            self._show_error(
                "SSH_HOST_KEY_OBSERVATION_INVALID",
                "SSH 서버 지문 형식이 올바르지 않습니다.",
            )
            return
        if not self._confirm_quick_target_host_key(observation):
            self.status_label.setText("○ SSH 서버 키를 신뢰하지 않아 대상 저장을 취소했습니다")
            return
        self._quick_target_approved_host_key = fingerprint
        self._quick_target_approved_endpoint = (protocol, host, port)
        self._save_quick_target()

    def _confirm_quick_target_host_key(self, observation: Mapping[str, object]) -> bool:
        return self._confirm_ssh_host_key(observation)

    def _confirm_ssh_host_key(self, observation: Mapping[str, object]) -> bool:
        message = QMessageBox(self)
        message.setIcon(QMessageBox.Icon.Warning)
        message.setWindowTitle("SSH 서버 신뢰 확인")
        message.setText("처음 연결하는 SSH 서버입니다.")
        message.setInformativeText(
            f"관리 주소: {observation.get('host')}:{observation.get('port')}\n"
            f"키 종류: {observation.get('key_type')}\n"
            f"서버 지문: {observation.get('sha256_fingerprint')}\n\n"
            "이 정보가 예상한 장비와 일치할 때만 신뢰하세요. 이후 키가 달라지면 접속이 차단됩니다."
        )
        accept = message.addButton("신뢰하고 저장", QMessageBox.ButtonRole.AcceptRole)
        cancel = message.addButton("취소", QMessageBox.ButtonRole.RejectRole)
        message.setDefaultButton(cancel)
        message.exec()
        return message.clickedButton() is accept

    def _save_quick_target(self) -> None:
        protocol = str(self.quick_target_protocol.currentData() or "")
        project_id = self.quick_target_project.currentData()
        selected_device = self._quick_target_selected_device()
        host = self.quick_target_host.text().strip()
        name = self.quick_target_name.text().strip() or f"{protocol.upper()} {host}"
        values = {
            "project_id": project_id,
            "device_id": selected_device.get("id") if selected_device else None,
            "protocol": protocol,
            "name": name,
            "host": host,
            "port": self.quick_target_port.value(),
            "vendor": self.quick_target_vendor.text().strip() or None,
            "product": self.quick_target_product.text().strip() or None,
            "username": self.quick_target_username.text().strip(),
            "password": self.quick_target_password.text(),
            "transport": self.quick_target_transport.currentText(),
            "community": self.quick_target_community.text(),
            "usm_user": self.quick_target_usm_user.text().strip(),
            "auth_passphrase": self.quick_target_auth_passphrase.text(),
            "privacy_passphrase": self.quick_target_privacy_passphrase.text(),
            "timeout_ms": self.quick_target_timeout.value(),
            "origin": self._quick_target_origin,
        }
        if not host:
            self._show_error("INPUT_REQUIRED", "관리 주소를 입력하세요.")
            return
        if protocol in {"netconf", "ssh", "telnet"} and not all(
            values[key] for key in ("username", "password")
        ):
            self._show_error("INPUT_REQUIRED", "사용자 이름과 비밀번호를 입력하세요.")
            return
        if protocol in {"netconf", "ssh"}:
            approved_endpoint = (protocol, host, self.quick_target_port.value())
            if (
                self._quick_target_approved_endpoint != approved_endpoint
                or self._quick_target_approved_host_key is None
            ):
                self._start_ssh_host_key_observation(
                    host=host,
                    port=self.quick_target_port.value(),
                    timeout_ms=self.quick_target_timeout.value(),
                    succeeded=self._quick_target_host_key_observed,
                    button=self.quick_target_save_button,
                )
                return
            values["host_key"] = self._quick_target_approved_host_key
        if protocol == "telnet":
            try:
                ipaddress.ip_address(host)
            except ValueError:
                self._show_error("TELNET_IP_REQUIRED", "Telnet 대상은 정확한 IP 주소여야 합니다.")
                return
        if protocol in {"snmp-v1", "snmp-v2c"} and not values["community"]:
            self._show_error("INPUT_REQUIRED", "SNMP Community를 입력하세요.")
            return
        if protocol == "snmp-v3" and not all(
            values[key] for key in ("usm_user", "auth_passphrase", "privacy_passphrase")
        ):
            self._show_error(
                "INPUT_REQUIRED", "SNMPv3 USM 사용자와 인증 및 암호화 암호를 입력하세요."
            )
            return

        def operation() -> dict[str, str]:
            selected_project_id = values["project_id"]
            project_created = False
            if not selected_project_id:
                project_response = self.client.request(
                    "POST",
                    "/v1/projects",
                    payload={
                        "name": "로컬 테스트",
                        "owner": "local-user",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                )
                _require_ok(project_response)
                selected_project_id = project_response.body.get("project", {}).get("id")
                if not selected_project_id:
                    raise ValueError("자동 생성한 프로젝트 ID가 응답에 없습니다.")
                project_created = True

            if protocol.startswith("snmp-"):
                version = protocol.removeprefix("snmp-")
                credential_payload: dict[str, object] = {
                    "kind": "SNMP_COMMUNITY",
                    "label": f"{name} SNMP",
                    "community": values["community"],
                }
                trust_policy: dict[str, object] = {
                    "version": version,
                    "transport": values["transport"],
                    "scope": "loopback-lab" if host == "127.0.0.1" else "remote-lab",
                }
                if version == "v3":
                    credential_payload = {
                        "kind": "SNMP_USM",
                        "label": f"{name} SNMPv3 USM",
                        "user_name": values["usm_user"],
                        "auth_passphrase": values["auth_passphrase"],
                        "privacy_passphrase": values["privacy_passphrase"],
                    }
                    trust_policy.update(
                        {
                            "security_level": "authPriv",
                            "auth_protocol": "HMAC-SHA-256-192",
                            "privacy_protocol": "AES-128-CFB",
                            "context_name": "",
                        }
                    )
                endpoint_protocol = "snmp"
                endpoint_transport = str(values["transport"])
                address_family = "auto"
                device_payload: dict[str, object] = {
                    "name": name,
                    "mgmt_host": host,
                }
            else:
                endpoint_protocol = protocol
                endpoint_transport = "ssh" if protocol == "netconf" else protocol
                address_family = "auto"
                credential_payload = {
                    "label": f"{name} {protocol.upper()}",
                    "username": values["username"],
                    "password": values["password"],
                }
                if protocol in {"ssh", "telnet"}:
                    credential_payload["kind"] = "CLI_PASSWORD"
                device_payload = {
                    "name": name,
                    "mgmt_host": host,
                    "vendor": values["vendor"],
                    "product": values["product"],
                }
                if protocol in {"ssh", "telnet"}:
                    device_payload["cli_mode"] = protocol
                trust_policy = {
                    "mode": "pinned-sha256" if protocol != "telnet" else "signed-lab"
                }
                if protocol in {"netconf", "ssh"}:
                    trust_policy["pinned_sha256"] = values["host_key"]
                if protocol in {"ssh", "telnet"}:
                    trust_policy.update(
                        {
                            "prompt_pattern": "[>#] ?$",
                            "encoding": "utf-8",
                        }
                    )
                if protocol == "telnet":
                    trust_policy.update(
                        {
                            "username_prompt_pattern": "Login: ?$",
                            "password_prompt_pattern": "Password: ?$",
                        }
                    )

            credential = self.client.request(
                "POST", "/v1/credentials", payload=credential_payload, mutation=True
            )
            _require_ok(credential)
            selected_device_id = values["device_id"]
            if not selected_device_id:
                device = self.client.request(
                    "POST",
                    f"/v1/projects/{selected_project_id}/devices",
                    payload=device_payload,
                    mutation=True,
                )
                _require_ok(device)
                selected_device_id = device.body["device"]["id"]
            endpoint = self.client.request(
                "POST",
                f"/v1/devices/{selected_device_id}/endpoints",
                payload={
                    "protocol": endpoint_protocol,
                    "role": "management",
                    "host": host,
                    "port": values["port"],
                    "transport": endpoint_transport,
                    "address_family": address_family,
                    "timeout_ms": values["timeout_ms"],
                    "trust_policy": trust_policy,
                    "credential_ref_id": credential.body["credential"]["credential_id"],
                },
                mutation=True,
            )
            _require_ok(endpoint)
            endpoint_id = endpoint.body.get("endpoint", {}).get("id")
            if not endpoint_id:
                raise ValueError("생성한 Endpoint ID가 응답에 없습니다.")
            category = (
                "sftp"
                if values["origin"] == "sftp" and protocol == "ssh"
                else "snmp"
                if protocol.startswith("snmp-")
                else "cli"
                if protocol in {"ssh", "telnet"}
                else "netconf"
            )
            return {
                "project_id": str(selected_project_id),
                "device_id": str(selected_device_id),
                "endpoint_id": str(endpoint_id),
                "category": category,
                "project_created": "true" if project_created else "false",
            }

        self._start(
            "빠른 대상 저장",
            operation,
            self._quick_target_created,
            self.quick_target_save_button,
        )

    def _quick_target_created(self, result: Mapping[str, str]) -> None:
        self._pending_quick_target = dict(result)
        self.project_devices.pop(str(result.get("project_id") or ""), None)
        if self.quick_target_dialog is not None:
            self.quick_target_dialog.accept()
        self.status_label.setText("● 대상이 저장되었습니다. 목록을 갱신합니다")
        self._load_projects()

    def _advanced_target_host_key_observed(
        self, response: CliApiResponse, protocol: str
    ) -> None:
        observation = response.body.get("observation", {})
        if not isinstance(observation, dict):
            self._show_error(
                "SSH_HOST_KEY_OBSERVATION_INVALID",
                "SSH 서버 키 응답이 올바르지 않습니다.",
            )
            return
        if protocol == "netconf":
            current_endpoint = ("netconf", self.device_host.text().strip(), 830)
        elif protocol == "ssh" and self.cli_protocol.currentText().casefold() == "ssh":
            current_endpoint = (
                "ssh",
                self.cli_device_host.text().strip(),
                self.cli_device_port.value(),
            )
        else:
            self._show_error(
                "SSH_TARGET_CHANGED",
                "서버 키를 확인하는 동안 대상 프로토콜이 변경되었습니다. 다시 저장하세요.",
            )
            return
        if (
            observation.get("host") != current_endpoint[1]
            or observation.get("port") != current_endpoint[2]
        ):
            self._show_error(
                "SSH_TARGET_CHANGED",
                "서버 키를 확인하는 동안 대상 주소 또는 포트가 변경되었습니다. 다시 저장하세요.",
            )
            return
        fingerprint = str(observation.get("sha256_fingerprint", ""))
        if not fingerprint.startswith("SHA256:"):
            self._show_error(
                "SSH_HOST_KEY_OBSERVATION_INVALID",
                "SSH 서버 지문 형식이 올바르지 않습니다.",
            )
            return
        if not self._confirm_ssh_host_key(observation):
            self.status_label.setText("○ SSH 서버 키를 신뢰하지 않아 대상 저장을 취소했습니다")
            return
        self._advanced_target_approved_host_key = fingerprint
        self._advanced_target_approved_endpoint = current_endpoint
        if protocol == "netconf":
            self._create_target()
        else:
            self._create_cli_target()

    def _create_target(self) -> None:
        project_id = self.device_project.currentData()
        values = {
            "project_id": project_id,
            "name": self.device_name.text().strip(),
            "host": self.device_host.text().strip(),
            "username": self.device_username.text().strip(),
            "password": self.device_password.text(),
            "vendor": self.device_vendor.text().strip() or None,
            "product": self.device_product.text().strip() or None,
            "timeout_ms": self.device_timeout.value(),
        }
        required = ("project_id", "name", "host", "username", "password")
        if not all(values[key] for key in required):
            self._show_error(
                "INPUT_REQUIRED",
                "프로젝트, 장비 이름, 주소, 사용자 이름과 비밀번호를 모두 입력하세요.",
            )
            return
        approved_endpoint = ("netconf", str(values["host"]), 830)
        if (
            self._advanced_target_approved_endpoint != approved_endpoint
            or self._advanced_target_approved_host_key is None
        ):
            self._start_ssh_host_key_observation(
                host=str(values["host"]),
                port=830,
                timeout_ms=int(values["timeout_ms"]),
                succeeded=lambda response: self._advanced_target_host_key_observed(
                    response, "netconf"
                ),
                button=self.create_target_button,
            )
            return
        values["pinned"] = self._advanced_target_approved_host_key

        def operation() -> CliApiResponse:
            credential = self.client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "label": f"{values['name']} NETCONF",
                    "username": values["username"],
                    "password": values["password"],
                },
                mutation=True,
            )
            _require_ok(credential)
            device = self.client.request(
                "POST",
                f"/v1/projects/{values['project_id']}/devices",
                payload={
                    "name": values["name"],
                    "mgmt_host": values["host"],
                    "vendor": values["vendor"],
                    "product": values["product"],
                },
                mutation=True,
            )
            _require_ok(device)
            return self.client.request(
                "POST",
                f"/v1/devices/{device.body['device']['id']}/endpoints",
                payload={
                    "protocol": "netconf",
                    "role": "management",
                    "host": values["host"],
                    "port": 830,
                    "transport": "ssh",
                    "address_family": "auto",
                    "timeout_ms": values["timeout_ms"],
                    "trust_policy": {
                        "mode": "pinned-sha256",
                        "pinned_sha256": values["pinned"],
                    },
                    "credential_ref_id": credential.body["credential"]["credential_id"],
                },
                mutation=True,
            )

        self._start(
            "NETCONF 대상 저장",
            operation,
            lambda response: self._target_created(response, str(project_id)),
            self.create_target_button,
        )

    def _target_created(self, response: CliApiResponse, project_id: str) -> None:
        _require_ok(response)
        self.project_devices.pop(project_id, None)
        self.device_password.clear()
        self._clear_advanced_target_host_key_approval()
        self.status_label.setText("● NETCONF 대상이 저장되었습니다")
        index = self.netconf_project.findData(project_id)
        if index >= 0:
            self.netconf_project.setCurrentIndex(index)
        self._project_changed()

    def _cli_protocol_changed(self, protocol: str) -> None:
        is_ssh = protocol.casefold() == "ssh"
        self._clear_advanced_target_host_key_approval()
        self.cli_username_prompt_pattern.setEnabled(not is_ssh)
        self.cli_password_prompt_pattern.setEnabled(not is_ssh)
        self.cli_device_port.setValue(22 if is_ssh else 23)

    def _create_cli_target(self) -> None:
        protocol = self.cli_protocol.currentText().casefold()
        project_id = self.cli_device_project.currentData()
        values = {
            "project_id": project_id,
            "protocol": protocol,
            "name": self.cli_device_name.text().strip(),
            "host": self.cli_device_host.text().strip(),
            "port": self.cli_device_port.value(),
            "username": self.cli_device_username.text().strip(),
            "password": self.cli_device_password.text(),
            "prompt_pattern": self.cli_prompt_pattern.text().strip(),
            "username_prompt_pattern": self.cli_username_prompt_pattern.text().strip(),
            "password_prompt_pattern": self.cli_password_prompt_pattern.text().strip(),
            "encoding": self.cli_encoding.currentText(),
            "vendor": self.cli_device_vendor.text().strip() or None,
            "product": self.cli_device_product.text().strip() or None,
            "timeout_ms": self.cli_timeout.value(),
        }
        required = ("project_id", "name", "host", "username", "password", "prompt_pattern")
        if not all(values[key] for key in required):
            self._show_error(
                "INPUT_REQUIRED",
                "프로젝트, 장비 이름, 주소, 사용자 이름, 비밀번호, Prompt 정규식을 입력하세요.",
            )
            return
        if protocol == "ssh":
            approved_endpoint = (protocol, str(values["host"]), int(values["port"]))
            if (
                self._advanced_target_approved_endpoint != approved_endpoint
                or self._advanced_target_approved_host_key is None
            ):
                self._start_ssh_host_key_observation(
                    host=str(values["host"]),
                    port=int(values["port"]),
                    timeout_ms=int(values["timeout_ms"]),
                    succeeded=lambda response: self._advanced_target_host_key_observed(
                        response, "ssh"
                    ),
                    button=self.create_cli_target_button,
                )
                return
            values["pinned"] = self._advanced_target_approved_host_key
        if protocol == "telnet":
            try:
                ipaddress.ip_address(str(values["host"]))
            except ValueError:
                self._show_error("TELNET_IP_REQUIRED", "Telnet 대상은 정확한 IP 주소여야 합니다.")
                return

        def operation() -> CliApiResponse:
            credential = self.client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "kind": "CLI_PASSWORD",
                    "label": f"{values['name']} {protocol.upper()}",
                    "username": values["username"],
                    "password": values["password"],
                },
                mutation=True,
            )
            _require_ok(credential)
            device = self.client.request(
                "POST",
                f"/v1/projects/{values['project_id']}/devices",
                payload={
                    "name": values["name"],
                    "mgmt_host": values["host"],
                    "vendor": values["vendor"],
                    "product": values["product"],
                    "cli_mode": protocol,
                },
                mutation=True,
            )
            _require_ok(device)
            settings: dict[str, object] = {
                "mode": "pinned-sha256" if protocol == "ssh" else "signed-lab",
                "prompt_pattern": values["prompt_pattern"],
                "encoding": values["encoding"],
            }
            if protocol == "ssh":
                settings["pinned_sha256"] = values["pinned"]
            else:
                settings.update(
                    {
                        "username_prompt_pattern": values["username_prompt_pattern"],
                        "password_prompt_pattern": values["password_prompt_pattern"],
                    }
                )
            return self.client.request(
                "POST",
                f"/v1/devices/{device.body['device']['id']}/endpoints",
                payload={
                    "protocol": protocol,
                    "role": "management",
                    "host": values["host"],
                    "port": values["port"],
                    "transport": protocol,
                    "address_family": "auto",
                    "timeout_ms": values["timeout_ms"],
                    "trust_policy": settings,
                    "credential_ref_id": credential.body["credential"]["credential_id"],
                },
                mutation=True,
            )

        self._start(
            "CLI 대상 저장",
            operation,
            lambda response: self._cli_target_created(response, str(project_id)),
            self.create_cli_target_button,
        )

    def _cli_target_created(self, response: CliApiResponse, project_id: str) -> None:
        _require_ok(response)
        self.project_devices.pop(project_id, None)
        self.cli_device_password.clear()
        self._clear_advanced_target_host_key_approval()
        self.status_label.setText("● CLI 대상이 저장되었습니다")
        index = self.cli_project.findData(project_id)
        if index >= 0:
            self.cli_project.setCurrentIndex(index)
        self._project_changed()

    def _create_snmp_target(self) -> None:
        project_id = self.snmp_device_project.currentData()
        version = self.snmp_version.currentText()
        values = {
            "project_id": project_id,
            "name": self.snmp_device_name.text().strip(),
            "host": self.snmp_device_host.text().strip(),
            "port": self.snmp_device_port.value(),
            "version": version,
            "transport": self.snmp_transport.currentText(),
            "community": self.snmp_community.text(),
            "usm_user": self.snmp_usm_user.text().strip(),
            "auth_passphrase": self.snmp_usm_auth_passphrase.text(),
            "privacy_passphrase": self.snmp_usm_privacy_passphrase.text(),
            "context_name": self.snmp_usm_context.text(),
            "timeout_ms": self.snmp_timeout.value(),
        }
        required = (
            "project_id",
            "name",
            "host",
            "usm_user",
            "auth_passphrase",
            "privacy_passphrase",
        )
        if version != "v3":
            required = ("project_id", "name", "host", "community")
        if not all(values[key] for key in required):
            self._show_error(
                "INPUT_REQUIRED",
                "프로젝트, 장비 이름과 선택한 SNMP 버전의 자격증명을 입력하세요.",
            )
            return

        def operation() -> CliApiResponse:
            credential_payload = {
                "kind": "SNMP_COMMUNITY",
                "label": f"{values['name']} SNMP",
                "community": values["community"],
            }
            trust_policy = {
                "version": values["version"],
                "transport": values["transport"],
                "scope": "loopback-lab" if values["host"] == "127.0.0.1" else "remote-lab",
            }
            if values["version"] == "v3":
                credential_payload = {
                    "kind": "SNMP_USM",
                    "label": f"{values['name']} SNMPv3 USM",
                    "user_name": values["usm_user"],
                    "auth_passphrase": values["auth_passphrase"],
                    "privacy_passphrase": values["privacy_passphrase"],
                }
                trust_policy.update(
                    {
                        "security_level": "authPriv",
                        "auth_protocol": "HMAC-SHA-256-192",
                        "privacy_protocol": "AES-128-CFB",
                        "context_name": values["context_name"],
                    }
                )
            credential = self.client.request(
                "POST",
                "/v1/credentials",
                payload=credential_payload,
                mutation=True,
            )
            _require_ok(credential)
            device = self.client.request(
                "POST",
                f"/v1/projects/{values['project_id']}/devices",
                payload={"name": values["name"], "mgmt_host": values["host"]},
                mutation=True,
            )
            _require_ok(device)
            return self.client.request(
                "POST",
                f"/v1/devices/{device.body['device']['id']}/endpoints",
                payload={
                    "protocol": "snmp",
                    "role": "management",
                    "host": values["host"],
                    "port": values["port"],
                    "transport": values["transport"],
                    "address_family": "ipv4",
                    "timeout_ms": values["timeout_ms"],
                    "trust_policy": trust_policy,
                    "credential_ref_id": credential.body["credential"]["credential_id"],
                },
                mutation=True,
            )

        self._start(
            "SNMP 대상 저장",
            operation,
            lambda response: self._snmp_target_created(response, str(project_id)),
            self.create_snmp_target_button,
        )

    def _snmp_target_created(self, response: CliApiResponse, project_id: str) -> None:
        _require_ok(response)
        self.project_devices.pop(project_id, None)
        self.snmp_community.clear()
        self.snmp_usm_auth_passphrase.clear()
        self.snmp_usm_privacy_passphrase.clear()
        self.status_label.setText("● SNMP 대상이 저장되었습니다")
        index = self.snmp_project.findData(project_id)
        if index >= 0:
            self.snmp_project.setCurrentIndex(index)
        self._project_changed()

    def _snmp_device_version_changed(self, version: str) -> None:
        if not hasattr(self, "snmp_device_form"):
            return
        is_v3 = version.casefold() == "v3"
        self.snmp_device_form.setRowVisible(self.snmp_community, not is_v3)
        for widget in (
            self.snmp_usm_user,
            self.snmp_usm_auth_passphrase,
            self.snmp_usm_privacy_passphrase,
            self.snmp_usm_context,
        ):
            self.snmp_device_form.setRowVisible(widget, is_v3)

    def _browse_file(self, editor: QLineEdit, *, save: bool) -> None:
        operation = str(self.file_operation.currentData() or "")
        choose_destination = save or (
            editor is self.file_local_path and operation in {"download", "rrq"}
        )
        if choose_destination:
            selected, _ = QFileDialog.getSaveFileName(self, "로컬 저장 경로 선택")
        else:
            selected, _ = QFileDialog.getOpenFileName(self, "로컬 파일 선택")
        if selected:
            editor.setText(selected)

    def _browse_directory(self, editor: QLineEdit) -> None:
        selected = QFileDialog.getExistingDirectory(self, "서버 루트 디렉터리 선택")
        if selected:
            editor.setText(selected)

    def _clear_file_client_credential(self, *_: object) -> None:
        self.file_client_credential_ref = None

    def _clear_ftp_browser_credential(self, *_: object) -> None:
        self.file_ftp_browser_credential_ref = None

    def _ftp_browser_protocol_changed(self, *_: object) -> None:
        is_ftps = self.file_ftp_browser_protocol.currentData() == "ftps-explicit"
        self.file_ftp_browser_tls_group.setVisible(is_ftps)
        if not self.file_ftp_browser_connected:
            self.file_ftp_browser_port.setValue(21)
        self._clear_ftp_browser_credential()

    def _ftp_browser_values(self) -> dict[str, object] | None:
        project_id = self.file_project.currentData()
        protocol = str(self.file_ftp_browser_protocol.currentData() or "")
        username = self.file_ftp_browser_username.text().strip()
        password = self.file_ftp_browser_password.text()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "프로젝트를 선택하세요.")
            return None
        if not self.file_ftp_browser_lab.isChecked():
            self._show_error(
                "FILE_TRANSFER_LAB_OPT_IN_REQUIRED",
                "FTP/FTPS 탐색을 시작하려면 입력한 Lab 장비에 대한 동의가 필요합니다.",
            )
            return None
        if not self.file_ftp_browser_credential_ref and (not username or not password):
            self._show_error(
                "CREDENTIAL_REQUIRED", "FTP/FTPS 사용자와 비밀번호를 입력하세요."
            )
            return None
        if protocol == "ftps-explicit" and not self.file_ftp_browser_ca.text().strip():
            self._show_error("FTPS_TRUST_STORE_REQUIRED", "FTPS 신뢰 CA 파일을 선택하세요.")
            return None
        return {
            "project_id": str(project_id),
            "protocol": protocol,
            "host": self.file_ftp_browser_host.text().strip(),
            "port": self.file_ftp_browser_port.value(),
            "username": username,
            "password": password,
            "trust_store_path": self.file_ftp_browser_ca.text().strip(),
            "expected_server_identity": self.file_ftp_browser_identity.text().strip(),
            "pinned_certificate_sha256": self.file_ftp_browser_pin.text().strip(),
        }

    def _ftp_browser_request(
        self,
        values: Mapping[str, object],
        credential_ref: str | None,
        *,
        operation: str,
        remote_path: str,
        local_path: str = "",
        allow_overwrite: bool = False,
    ) -> tuple[CliApiResponse, str]:
        actual_ref = credential_ref
        if actual_ref is None:
            created = self.client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "kind": "FILE_TRANSFER_PASSWORD",
                    "label": f"{values['protocol']} explorer {values['username']}",
                    "username": values["username"],
                    "password": values["password"],
                },
                mutation=True,
            )
            _require_ok(created)
            actual_ref = str(created.body["credential"]["credential_id"])
        response = self.client.request(
            "POST",
            "/v1/file-transfer/execute",
            payload={
                "project_id": values["project_id"],
                "protocol": values["protocol"],
                "host": values["host"],
                "port": values["port"],
                "operation": operation,
                "credential_ref_id": actual_ref,
                "remote_path": remote_path,
                "secondary_remote_path": "",
                "local_path": local_path,
                "secondary_local_path": "",
                "data_mode": "passive",
                "transfer_mode": "image",
                "verify_redownload": True,
                "allow_overwrite": allow_overwrite,
                "trust_store_path": values["trust_store_path"],
                "expected_server_identity": values["expected_server_identity"],
                "cipher_allowlist": [
                    "TLS_AES_256_GCM_SHA384",
                    "TLS_AES_128_GCM_SHA256",
                    "ECDHE-RSA-AES256-GCM-SHA384",
                    "ECDHE-RSA-AES128-GCM-SHA256",
                ],
                "pinned_certificate_sha256": values["pinned_certificate_sha256"],
                "client_certificate_path": "",
                "client_private_key_path": "",
                "client_private_key_password": "",
                "lab_opt_in": True,
            },
            mutation=True,
        )
        _require_ok(response)
        return response, actual_ref

    def _connect_ftp_browser(self) -> None:
        values = self._ftp_browser_values()
        if values is None:
            return
        self._set_ftp_browser_tree_state("FTP/FTPS 연결 및 루트 폴더 불러오는 중...")
        credential_ref = self.file_ftp_browser_credential_ref
        self._start(
            "FTP/FTPS 탐색기 연결",
            lambda: self._ftp_browser_request(
                values,
                credential_ref,
                operation="list",
                remote_path="/",
            ),
            lambda result: self._ftp_browser_directory_loaded(result, history="push"),
            self.file_ftp_browser_connect,
            failure=self._ftp_browser_failed,
        )

    def _disconnect_ftp_browser(self) -> None:
        self.file_ftp_browser_connected = False
        self.file_ftp_browser_project_id = None
        self._clear_ftp_browser()
        self.file_ftp_browser_status.setText("FTP/FTPS 탐색 연결을 종료했습니다.")
        self.status_label.setText("● FTP/FTPS 탐색 연결 종료")

    def _accept_ftp_browser_credential(self, credential_ref: str) -> None:
        self.file_ftp_browser_credential_ref = credential_ref
        self.file_ftp_browser_password.blockSignals(True)
        self.file_ftp_browser_password.clear()
        self.file_ftp_browser_password.blockSignals(False)

    def _browse_ftp_browser_path(self, path: str, *, history: str = "push") -> None:
        if not self.file_ftp_browser_connected or not path.strip():
            return
        values = self._ftp_browser_values()
        if values is None:
            return
        credential_ref = self.file_ftp_browser_credential_ref
        self._set_ftp_browser_tree_state("원격 폴더 불러오는 중...")
        self._start(
            "FTP/FTPS 폴더 불러오기",
            lambda: self._ftp_browser_request(
                values,
                credential_ref,
                operation="list",
                remote_path=path,
            ),
            lambda result: self._ftp_browser_directory_loaded(result, history=history),
            announce=False,
            failure=self._ftp_browser_failed,
        )

    def _ftp_browser_directory_loaded(
        self,
        result: tuple[CliApiResponse, str],
        *,
        history: str,
    ) -> None:
        response, credential_ref = result
        self._accept_ftp_browser_credential(credential_ref)
        receipt = response.body.get("receipt", {})
        result_body = receipt.get("result", {}) if isinstance(receipt, dict) else {}
        directory = result_body.get("directory", {}) if isinstance(result_body, dict) else {}
        if not isinstance(directory, dict):
            self._ftp_browser_failed(
                "FTP_DIRECTORY_RESPONSE_INVALID", "FTP/FTPS 폴더 응답이 없습니다."
            )
            return
        self.file_ftp_browser_connected = True
        self.file_ftp_browser_project_id = str(self.file_project.currentData() or "")
        self.file_result.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self._render_ftp_browser_directory(directory, history=history)
        self.status_label.setText("● FTP/FTPS 폴더 불러오기 완료")
        self._load_file_transfer_data()

    def _ftp_browser_failed(self, code: str, message: str) -> None:
        if not self.file_ftp_browser_connected:
            self._clear_ftp_browser()
        else:
            self._set_ftp_browser_tree_state("원격 폴더를 표시할 수 없습니다.")
        self._show_error(code, message)

    def _render_ftp_browser_directory(
        self, directory: dict[str, Any], *, history: str
    ) -> None:
        path = str(directory.get("path", "/"))
        entries = [
            item for item in directory.get("entries", []) if isinstance(item, dict)
        ]
        self.file_ftp_browser_directory = directory
        self.file_ftp_browser_entries = entries
        self.file_ftp_browser_path.setText(path)
        self.file_ftp_browser_tree.set_current_remote_path(path)
        if history == "push":
            self.file_ftp_browser_history = self.file_ftp_browser_history[
                : self.file_ftp_browser_history_index + 1
            ]
            if not self.file_ftp_browser_history or self.file_ftp_browser_history[-1] != path:
                self.file_ftp_browser_history.append(path)
            self.file_ftp_browser_history_index = len(self.file_ftp_browser_history) - 1
        self.file_ftp_browser_tree.clear()
        directory_icon = self.style().standardIcon(QStyle.StandardPixmap.SP_DirIcon)
        file_icon = self.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon)
        for entry in entries:
            is_directory = bool(entry.get("is_directory"))
            item = QTreeWidgetItem(
                [
                    str(entry.get("name", "")),
                    "폴더"
                    if is_directory
                    else "링크"
                    if entry.get("kind") == "symlink"
                    else "파일",
                    "" if is_directory else _format_file_size(entry.get("size")),
                    str(entry.get("modified_at") or "-"),
                    str(entry.get("permissions") or "-"),
                ]
            )
            item.setIcon(0, directory_icon if is_directory else file_icon)
            item.setData(0, _SFTP_REMOTE_PATH_ROLE, entry.get("path"))
            item.setData(0, _SFTP_DIRECTORY_ROLE, is_directory)
            self.file_ftp_browser_tree.addTopLevelItem(item)
        if not entries:
            item = QTreeWidgetItem(["폴더가 비어 있습니다.", "", "", "", ""])
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            self.file_ftp_browser_tree.addTopLevelItem(item)
        protocol = self.file_ftp_browser_protocol.currentText()
        host = self.file_ftp_browser_host.text().strip()
        port = self.file_ftp_browser_port.value()
        self.file_ftp_browser_status.setText(
            f"연결됨: {protocol} {host}:{port} | 현재 폴더 {path} | {len(entries)}개 항목"
        )
        self._set_ftp_browser_connected_state(True)

    def _set_ftp_browser_tree_state(self, message: str) -> None:
        self.file_ftp_browser_tree.clear()
        item = QTreeWidgetItem([message, "", "", "", ""])
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
        self.file_ftp_browser_tree.addTopLevelItem(item)

    def _clear_ftp_browser(self) -> None:
        self.file_ftp_browser_entries = []
        self.file_ftp_browser_directory = {}
        self.file_ftp_browser_history = []
        self.file_ftp_browser_history_index = -1
        if not hasattr(self, "file_ftp_browser_tree"):
            return
        self.file_ftp_browser_path.clear()
        self.file_ftp_browser_tree.set_current_remote_path("/")
        self._set_ftp_browser_tree_state(
            "FTP 또는 FTPS 연결 후 원격 폴더가 표시됩니다."
        )
        self._set_ftp_browser_connected_state(False)

    def _set_ftp_browser_connected_state(self, connected: bool) -> None:
        self.file_ftp_browser_connected = connected
        for widget in (
            self.file_ftp_browser_protocol,
            self.file_ftp_browser_host,
            self.file_ftp_browser_port,
            self.file_ftp_browser_username,
            self.file_ftp_browser_password,
            self.file_ftp_browser_ca,
            self.file_ftp_browser_identity,
            self.file_ftp_browser_pin,
            self.file_ftp_browser_lab,
        ):
            widget.setEnabled(not connected)
        self.file_ftp_browser_connect.setEnabled(not connected)
        self.file_ftp_browser_disconnect.setEnabled(connected)
        for widget in (
            self.file_ftp_browser_up,
            self.file_ftp_browser_home,
            self.file_ftp_browser_refresh,
            self.file_ftp_browser_path,
            self.file_ftp_browser_go,
            self.file_ftp_browser_upload,
            self.file_ftp_browser_new_folder,
            self.file_ftp_browser_tree,
        ):
            widget.setEnabled(connected)
        self.file_ftp_browser_back.setEnabled(
            connected and self.file_ftp_browser_history_index > 0
        )
        self._ftp_browser_selection_changed()

    def _ftp_browser_item_opened(self, item: QTreeWidgetItem, _column: int) -> None:
        if bool(item.data(0, _SFTP_DIRECTORY_ROLE)):
            self._browse_ftp_browser_path(
                str(item.data(0, _SFTP_REMOTE_PATH_ROLE) or "")
            )

    def _ftp_browser_selection_changed(self) -> None:
        selected = self.file_ftp_browser_tree.currentItem()
        downloadable = (
            self.file_ftp_browser_connected
            and selected is not None
            and bool(selected.data(0, _SFTP_REMOTE_PATH_ROLE))
            and not bool(selected.data(0, _SFTP_DIRECTORY_ROLE))
        )
        self.file_ftp_browser_download.setEnabled(downloadable)

    def _ftp_browser_go_to_path(self) -> None:
        self._browse_ftp_browser_path(self.file_ftp_browser_path.text())

    def _ftp_browser_go_back(self) -> None:
        if self.file_ftp_browser_history_index <= 0:
            return
        self.file_ftp_browser_history_index -= 1
        self._browse_ftp_browser_path(
            self.file_ftp_browser_history[self.file_ftp_browser_history_index],
            history="stay",
        )

    def _ftp_browser_go_up(self) -> None:
        parent = str(self.file_ftp_browser_directory.get("parent_path", ""))
        if parent:
            self._browse_ftp_browser_path(parent)

    def _ftp_browser_go_home(self) -> None:
        self._browse_ftp_browser_path("/")

    def _refresh_ftp_browser(self) -> None:
        path = str(self.file_ftp_browser_directory.get("path", ""))
        if path:
            self._browse_ftp_browser_path(path, history="stay")

    def _choose_ftp_browser_upload(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "FTP/FTPS 업로드 파일 선택")
        if paths:
            self._upload_ftp_browser_files(
                tuple(paths), self.file_ftp_browser_path.text()
            )

    def _upload_ftp_browser_files(self, paths: object, remote_directory: str) -> None:
        local_paths = (
            tuple(str(path) for path in paths)
            if isinstance(paths, (tuple, list))
            else ()
        )
        if not self.file_ftp_browser_connected or not local_paths:
            return
        values = self._ftp_browser_values()
        if values is None:
            return
        credential_ref = self.file_ftp_browser_credential_ref
        self._start(
            "FTP/FTPS 업로드 확인",
            lambda: self._ftp_browser_request(
                values,
                credential_ref,
                operation="list",
                remote_path=remote_directory,
            ),
            lambda result: self._ftp_browser_upload_preflight_finished(
                local_paths, remote_directory, values, result
            ),
            announce=False,
            failure=self._ftp_browser_failed,
        )

    def _ftp_browser_upload_preflight_finished(
        self,
        local_paths: tuple[str, ...],
        remote_directory: str,
        values: Mapping[str, object],
        result: tuple[CliApiResponse, str],
    ) -> None:
        response, credential_ref = result
        self._accept_ftp_browser_credential(credential_ref)
        receipt = response.body.get("receipt", {})
        result_body = receipt.get("result", {}) if isinstance(receipt, dict) else {}
        directory = result_body.get("directory", {}) if isinstance(result_body, dict) else {}
        entries = directory.get("entries", []) if isinstance(directory, dict) else []
        remote_names = {
            str(item.get("name", "")).casefold()
            for item in entries
            if isinstance(item, dict)
        }
        conflicts = [
            Path(path).name
            for path in local_paths
            if Path(path).name.casefold() in remote_names
        ]
        allow_overwrite = False
        if conflicts:
            answer = QMessageBox.question(
                self,
                "같은 이름의 파일",
                "다음 원격 파일이 이미 있습니다. 덮어쓸까요?\n\n"
                + "\n".join(conflicts[:10]),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True
        self._submit_ftp_browser_upload(
            local_paths,
            remote_directory,
            values,
            credential_ref,
            allow_overwrite,
        )

    def _submit_ftp_browser_upload(
        self,
        local_paths: tuple[str, ...],
        remote_directory: str,
        values: Mapping[str, object],
        credential_ref: str,
        allow_overwrite: bool,
    ) -> None:
        def operation() -> tuple[list[CliApiResponse], str]:
            responses: list[CliApiResponse] = []
            actual_ref = credential_ref
            for local_path in local_paths:
                remote_path = posixpath.join(
                    remote_directory.rstrip("/") or "/", Path(local_path).name
                )
                response, actual_ref = self._ftp_browser_request(
                    values,
                    actual_ref,
                    operation="upload",
                    remote_path=remote_path,
                    local_path=local_path,
                    allow_overwrite=allow_overwrite,
                )
                responses.append(response)
            return responses, actual_ref

        self._start(
            f"FTP/FTPS 파일 {len(local_paths)}개 업로드",
            operation,
            lambda result: self._ftp_browser_transfer_finished(result, "업로드"),
            self.file_ftp_browser_upload,
        )

    def _download_ftp_browser_selection(self) -> None:
        item = self.file_ftp_browser_tree.currentItem()
        if item is None or bool(item.data(0, _SFTP_DIRECTORY_ROLE)):
            return
        remote_path = str(item.data(0, _SFTP_REMOTE_PATH_ROLE) or "")
        suggested = str(Path.home() / Path(remote_path).name)
        local_path, _ = QFileDialog.getSaveFileName(
            self, "FTP/FTPS 파일 저장", suggested
        )
        if not local_path:
            return
        allow_overwrite = False
        if Path(local_path).exists():
            answer = QMessageBox.question(
                self,
                "로컬 파일 덮어쓰기",
                "같은 이름의 로컬 파일이 있습니다. 덮어쓸까요?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True
        values = self._ftp_browser_values()
        if values is None:
            return
        credential_ref = self.file_ftp_browser_credential_ref
        self._start(
            "FTP/FTPS 다운로드",
            lambda: self._ftp_browser_request(
                values,
                credential_ref,
                operation="download",
                remote_path=remote_path,
                local_path=local_path,
                allow_overwrite=allow_overwrite,
            ),
            lambda result: self._ftp_browser_transfer_finished(([result[0]], result[1]), "다운로드"),
            self.file_ftp_browser_download,
        )

    def _create_ftp_browser_directory(self) -> None:
        name, accepted = QInputDialog.getText(self, "새 원격 폴더", "폴더 이름")
        if not accepted or not name.strip():
            return
        if any(character in name for character in ("/", "\\", "\r", "\n", "\x00")):
            self._show_error(
                "FTP_DIRECTORY_NAME_INVALID",
                "새 폴더 이름은 경로 구분자 없는 한 항목이어야 합니다.",
            )
            return
        values = self._ftp_browser_values()
        if values is None:
            return
        remote_path = posixpath.join(
            self.file_ftp_browser_path.text().rstrip("/") or "/", name.strip()
        )
        credential_ref = self.file_ftp_browser_credential_ref
        self._start(
            "FTP/FTPS 새 폴더 만들기",
            lambda: self._ftp_browser_request(
                values,
                credential_ref,
                operation="mkdir",
                remote_path=remote_path,
            ),
            lambda result: self._ftp_browser_transfer_finished(([result[0]], result[1]), "새 폴더 생성"),
            self.file_ftp_browser_new_folder,
        )

    def _ftp_browser_transfer_finished(
        self, result: tuple[list[CliApiResponse], str], label: str
    ) -> None:
        responses, credential_ref = result
        self._accept_ftp_browser_credential(credential_ref)
        if responses:
            receipt = responses[-1].body.get("receipt", {})
            self.file_result.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self.status_label.setText(f"● FTP/FTPS {label} 완료")
        self._refresh_ftp_browser()
        self._load_file_transfer_data()

    def _clear_file_server_credential(self, *_: object) -> None:
        self.file_server_credential_ref = None

    def _file_protocol_changed(self, *_: object) -> None:
        protocol = self.file_protocol.currentData()
        current = self.file_operation.currentData()
        self.file_operation.blockSignals(True)
        self.file_operation.clear()
        if protocol == "tftp":
            self.file_operation.addItem("RRQ 다운로드", "rrq")
            self.file_operation.addItem("WRQ 업로드", "wrq")
            self.file_port.setValue(69)
        else:
            for label, value in (
                ("디렉터리 목록", "list"),
                ("다운로드", "download"),
                ("이어받기", "resume"),
                ("검증 업로드", "upload"),
                ("이름 변경", "rename"),
                ("삭제", "delete"),
            ):
                self.file_operation.addItem(label, value)
            self.file_port.setValue(21)
        index = self.file_operation.findData(current)
        if index >= 0:
            self.file_operation.setCurrentIndex(index)
        self.file_operation.blockSignals(False)
        is_ftps = protocol == "ftps-explicit"
        self.file_ftps_group.setVisible(is_ftps)
        has_login = protocol != "tftp"
        self.file_username.setEnabled(has_login)
        self.file_password.setEnabled(has_login)
        self.file_data_mode.setEnabled(has_login)
        self.file_transfer_mode.setEnabled(has_login)
        self._file_operation_changed()

    def _file_operation_changed(self, *_: object) -> None:
        operation = self.file_operation.currentData()
        self.file_secondary_remote_path.setEnabled(operation == "rename")
        self.file_secondary_local_path.setEnabled(operation == "resume")
        self.file_local_path.setEnabled(operation not in {"list", "rename", "delete"})
        self.file_verify.setEnabled(operation in {"upload", "wrq"})

    def _file_server_protocol_changed(self, *_: object) -> None:
        is_ftp = self.file_server_protocol.currentData() == "ftp"
        for widget in (
            self.file_server_username,
            self.file_server_password,
            self.file_passive_min,
            self.file_passive_max,
        ):
            widget.setEnabled(is_ftp)

    def _load_file_transfer_data(self, *_: object) -> None:
        if not hasattr(self, "file_project"):
            return
        project_id = self.file_project.currentData()
        if (
            self.file_ftp_browser_connected
            and self.file_ftp_browser_project_id != str(project_id or "")
        ):
            self._disconnect_ftp_browser()
        if not project_id:
            self.file_servers = []
            self.file_receipts = []
            self.file_sftp_targets = []
            self.file_sftp_sessions = []
            self.file_sftp_active_session_id = None
            self._clear_sftp_directory()
            self._render_file_transfer_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[
            CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse
        ]:
            servers = self.client.request("GET", f"/v1/file-transfer/servers?project_id={encoded}")
            _require_ok(servers)
            receipts = self.client.request(
                "GET", f"/v1/file-transfer/receipts?project_id={encoded}"
            )
            _require_ok(receipts)
            targets = self.client.request(
                "GET", f"/v1/file-transfer/sftp/targets?project_id={encoded}"
            )
            _require_ok(targets)
            sessions = self.client.request(
                "GET", f"/v1/file-transfer/sftp/sessions?project_id={encoded}"
            )
            _require_ok(sessions)
            return servers, receipts, targets, sessions

        self._start("파일 전송 상태 불러오기", operation, self._file_transfer_data_loaded)

    def _file_transfer_data_loaded(
        self,
        responses: tuple[CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse],
    ) -> None:
        servers, receipts, targets, sessions = responses
        self.file_servers = [
            item for item in servers.body.get("items", []) if isinstance(item, dict)
        ]
        self.file_receipts = [
            item for item in receipts.body.get("items", []) if isinstance(item, dict)
        ]
        self.file_sftp_targets = [
            item for item in targets.body.get("items", []) if isinstance(item, dict)
        ]
        self.file_sftp_sessions = [
            item for item in sessions.body.get("items", []) if isinstance(item, dict)
        ]
        active_ids = {
            str(item.get("session_id", "")) for item in self.file_sftp_sessions
        }
        if self.file_sftp_active_session_id not in active_ids:
            self.file_sftp_active_session_id = (
                str(self.file_sftp_sessions[0].get("session_id"))
                if self.file_sftp_sessions
                else None
            )
        self._render_file_transfer_data()

    def _render_file_transfer_data(self) -> None:
        self._render_sftp_targets()
        current = self.file_server_combo.currentData()
        self.file_server_combo.blockSignals(True)
        self.file_server_combo.clear()
        for server in self.file_servers:
            label = (
                f"{str(server.get('protocol', '-')).upper()}  "
                f"{server.get('host')}:{server.get('port')}  ·  {server.get('root')}"
            )
            self.file_server_combo.addItem(label, server.get("server_id"))
        if current:
            index = self.file_server_combo.findData(current)
            if index >= 0:
                self.file_server_combo.setCurrentIndex(index)
        self.file_server_combo.blockSignals(False)
        self.file_server_count.setText(f"{len(self.file_servers)}개")
        self.file_server_stop_button.setEnabled(bool(self.file_servers))
        self._file_server_selected()

        self.file_history_table.setRowCount(len(self.file_receipts))
        for row, receipt in enumerate(self.file_receipts):
            values = (
                receipt.get("status"),
                str(receipt.get("protocol", "-")).upper(),
                receipt.get("operation"),
                receipt.get("endpoint"),
                receipt.get("duration_ms"),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value or "-"))
                item.setData(Qt.ItemDataRole.UserRole, receipt.get("receipt_id"))
                self.file_history_table.setItem(row, column, item)

    def _file_server_selected(self, *_: object) -> None:
        server_id = self.file_server_combo.currentData()
        selected = next(
            (item for item in self.file_servers if item.get("server_id") == server_id), None
        )
        if selected is None:
            self.file_server_status.setText("실행 중인 파일 전송 서버가 없습니다.")
            return
        self.file_server_status.setText(
            f"RUNNING · {str(selected.get('protocol', '-')).upper()} · "
            f"{selected.get('host')}:{selected.get('port')}\n루트: {selected.get('root')}"
        )

    def _render_sftp_targets(self) -> None:
        current_endpoint = self.file_sftp_target.currentData()
        session = self._active_sftp_session()
        if session is not None:
            current_endpoint = session.get("endpoint_id")
        self.file_sftp_target.blockSignals(True)
        self.file_sftp_target.clear()
        for target in self.file_sftp_targets:
            fingerprint = str(target.get("host_key_fingerprint") or "")
            key_id = fingerprint.removeprefix("SHA256:")[:8]
            label = (
                f"{target.get('device_name', '이름 없음')}  "
                f"{target.get('host')}:{target.get('port')}"
                + (f"  |  키 {key_id}…" if key_id else "")
            )
            self.file_sftp_target.addItem(label, target.get("endpoint_id"))
            index = self.file_sftp_target.count() - 1
            self.file_sftp_target.setItemData(index, target.get("device_id"), _DEVICE_ID_ROLE)
        if not self.file_sftp_targets:
            self.file_sftp_target.addItem("등록된 SSH 장비 없음", None)
        selected_index = self.file_sftp_target.findData(current_endpoint)
        if selected_index >= 0:
            self.file_sftp_target.setCurrentIndex(selected_index)
        self.file_sftp_target.blockSignals(False)
        self._select_pending_quick_target("sftp", self.file_sftp_target)
        self._set_sftp_connected_state(session is not None)
        if session is not None:
            self.file_sftp_status.setText(
                f"연결됨: {session.get('username')}@{session.get('host')}:{session.get('port')}\n"
                f"SSH 키: {session.get('host_key_fingerprint')} | "
                f"암호화: {session.get('send_cipher')}"
            )
        else:
            self._sftp_target_changed()

    def _sftp_target_changed(self, *_: object) -> None:
        if self._active_sftp_session() is not None:
            return
        endpoint_id = self.file_sftp_target.currentData()
        target = next(
            (item for item in self.file_sftp_targets if item.get("endpoint_id") == endpoint_id),
            None,
        )
        if target is None:
            self.file_sftp_status.setText(
                "등록된 SSH 장비가 없습니다. 대상 추가에서 장비 주소와 계정을 저장하세요."
            )
            return
        trust = "SSH 서버 키 저장됨" if target.get("host_key_saved") else "SSH 서버 키 확인 필요"
        self.file_sftp_status.setText(
            f"연결 준비: {target.get('device_name')} ({target.get('host')}:{target.get('port')})\n"
            f"{trust}"
        )

    def _active_sftp_session(self) -> dict[str, Any] | None:
        return next(
            (
                item
                for item in self.file_sftp_sessions
                if str(item.get("session_id", "")) == self.file_sftp_active_session_id
            ),
            None,
        )

    def _set_sftp_connected_state(self, connected: bool) -> None:
        self.file_sftp_target.setEnabled(not connected and bool(self.file_sftp_targets))
        self.file_sftp_add_target.setEnabled(not connected)
        self.file_sftp_connect.setEnabled(not connected and bool(self.file_sftp_targets))
        self.file_sftp_disconnect.setEnabled(connected)
        for widget in (
            self.file_sftp_up,
            self.file_sftp_home,
            self.file_sftp_refresh,
            self.file_sftp_path,
            self.file_sftp_go,
            self.file_sftp_upload,
            self.file_sftp_new_folder,
            self.file_sftp_tree,
        ):
            widget.setEnabled(connected)
        self.file_sftp_back.setEnabled(
            connected and self.file_sftp_history_index > 0
        )
        self._sftp_selection_changed()

    def _connect_sftp(self) -> None:
        project_id = self.file_project.currentData()
        endpoint_id = self.file_sftp_target.currentData()
        if not project_id or not endpoint_id:
            self._show_error("SFTP_TARGET_REQUIRED", "연결할 SSH 장비를 선택하세요.")
            return
        self._set_sftp_tree_state("SFTP 연결 및 홈 폴더 불러오는 중...")
        self._start(
            "SFTP 연결",
            lambda: self.client.request(
                "POST",
                "/v1/file-transfer/sftp/connect",
                payload={"project_id": str(project_id), "endpoint_id": str(endpoint_id)},
                mutation=True,
            ),
            self._sftp_connected,
            self.file_sftp_connect,
            failure=self._sftp_connection_failed,
        )

    def _sftp_connected(self, response: CliApiResponse) -> None:
        _require_ok(response)
        connection = response.body.get("connection", {})
        if not isinstance(connection, dict):
            self._sftp_connection_failed("SFTP_RESPONSE_INVALID", "SFTP 연결 응답이 없습니다.")
            return
        session = connection.get("session", {})
        directory = connection.get("directory", {})
        if not isinstance(session, dict) or not isinstance(directory, dict):
            self._sftp_connection_failed("SFTP_RESPONSE_INVALID", "SFTP 연결 응답이 없습니다.")
            return
        self.file_sftp_active_session_id = str(session.get("session_id", "")) or None
        self.file_sftp_sessions = [
            item
            for item in self.file_sftp_sessions
            if item.get("session_id") != self.file_sftp_active_session_id
        ]
        self.file_sftp_sessions.append(session)
        self.file_sftp_history = []
        self.file_sftp_history_index = -1
        self._render_sftp_directory(directory, history="push")
        self._render_sftp_targets()
        self.status_label.setText("● SFTP 연결 완료")

    def _sftp_connection_failed(self, code: str, message: str) -> None:
        self._clear_sftp_directory()
        self._set_sftp_tree_state("연결에 실패했습니다. 장비와 SSH 서버 키를 확인하세요.")
        self._show_error(code, message)

    def _disconnect_sftp(self) -> None:
        session_id = self.file_sftp_active_session_id
        if not session_id:
            return
        self._start(
            "SFTP 연결 종료",
            lambda: self.client.request(
                "POST",
                f"/v1/file-transfer/sftp/sessions/{session_id}/disconnect",
                payload={},
                mutation=True,
            ),
            self._sftp_disconnected,
            self.file_sftp_disconnect,
        )

    def _sftp_disconnected(self, response: CliApiResponse) -> None:
        _require_ok(response)
        session_id = self.file_sftp_active_session_id
        self.file_sftp_sessions = [
            item for item in self.file_sftp_sessions if item.get("session_id") != session_id
        ]
        self.file_sftp_active_session_id = None
        self._clear_sftp_directory()
        self._render_sftp_targets()
        self.status_label.setText("● SFTP 연결 종료")

    def _browse_sftp_path(self, path: str, *, history: str = "push") -> None:
        session_id = self.file_sftp_active_session_id
        if not session_id or not path.strip():
            return
        encoded = quote(path.strip(), safe="")
        self._set_sftp_tree_state("원격 폴더 불러오는 중...")
        self._start(
            "SFTP 폴더 불러오기",
            lambda: self.client.request(
                "GET",
                f"/v1/file-transfer/sftp/sessions/{session_id}/entries?path={encoded}",
            ),
            lambda response: self._sftp_directory_loaded(response, history=history),
            announce=False,
            failure=self._sftp_browse_failed,
        )

    def _sftp_directory_loaded(self, response: CliApiResponse, *, history: str) -> None:
        _require_ok(response)
        directory = response.body.get("directory", {})
        if not isinstance(directory, dict):
            self._sftp_browse_failed("SFTP_RESPONSE_INVALID", "원격 폴더 응답이 없습니다.")
            return
        self._render_sftp_directory(directory, history=history)

    def _sftp_browse_failed(self, code: str, message: str) -> None:
        self._set_sftp_tree_state("원격 폴더를 표시할 수 없습니다.")
        self._show_error(code, message)

    def _render_sftp_directory(self, directory: dict[str, Any], *, history: str) -> None:
        path = str(directory.get("path", ""))
        entries = [
            item for item in directory.get("entries", []) if isinstance(item, dict)
        ]
        self.file_sftp_directory = directory
        self.file_sftp_entries = entries
        self.file_sftp_path.setText(path)
        self.file_sftp_tree.set_current_remote_path(path)
        if history == "push" and path:
            self.file_sftp_history = self.file_sftp_history[
                : self.file_sftp_history_index + 1
            ]
            if not self.file_sftp_history or self.file_sftp_history[-1] != path:
                self.file_sftp_history.append(path)
            self.file_sftp_history_index = len(self.file_sftp_history) - 1
        self.file_sftp_tree.clear()
        directory_icon = self.style().standardIcon(QStyle.StandardPixmap.SP_DirIcon)
        file_icon = self.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon)
        for entry in entries:
            is_directory = bool(entry.get("is_directory"))
            item = QTreeWidgetItem(
                [
                    str(entry.get("name", "")),
                    "폴더" if is_directory else "링크" if entry.get("kind") == "symlink" else "파일",
                    "" if is_directory else _format_file_size(entry.get("size")),
                    str(entry.get("modified_at") or "-"),
                    str(entry.get("permissions") or "-"),
                ]
            )
            item.setIcon(0, directory_icon if is_directory else file_icon)
            item.setData(0, _SFTP_REMOTE_PATH_ROLE, entry.get("path"))
            item.setData(0, _SFTP_DIRECTORY_ROLE, is_directory)
            self.file_sftp_tree.addTopLevelItem(item)
        if not entries:
            item = QTreeWidgetItem(["폴더가 비어 있습니다.", "", "", "", ""])
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            self.file_sftp_tree.addTopLevelItem(item)
        session = self._active_sftp_session()
        username = session.get("username") if session is not None else "-"
        self.file_sftp_status.setText(
            f"연결됨: {username} | 현재 폴더 {path} | {len(entries)}개 항목"
        )
        self._set_sftp_connected_state(True)

    def _set_sftp_tree_state(self, message: str) -> None:
        self.file_sftp_tree.clear()
        item = QTreeWidgetItem([message, "", "", "", ""])
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
        self.file_sftp_tree.addTopLevelItem(item)

    def _clear_sftp_directory(self) -> None:
        self.file_sftp_entries = []
        self.file_sftp_directory = {}
        self.file_sftp_history = []
        self.file_sftp_history_index = -1
        if hasattr(self, "file_sftp_path"):
            self.file_sftp_path.clear()
            self.file_sftp_tree.set_current_remote_path("/")
            self._set_sftp_tree_state("SFTP 연결 후 원격 폴더가 표시됩니다.")
            self._set_sftp_connected_state(False)

    def _sftp_item_opened(self, item: QTreeWidgetItem, _column: int) -> None:
        if bool(item.data(0, _SFTP_DIRECTORY_ROLE)):
            self._browse_sftp_path(str(item.data(0, _SFTP_REMOTE_PATH_ROLE) or ""))

    def _sftp_selection_changed(self) -> None:
        selected = self.file_sftp_tree.currentItem()
        downloadable = (
            self.file_sftp_active_session_id is not None
            and selected is not None
            and bool(selected.data(0, _SFTP_REMOTE_PATH_ROLE))
            and not bool(selected.data(0, _SFTP_DIRECTORY_ROLE))
        )
        self.file_sftp_download.setEnabled(downloadable)

    def _sftp_go_to_path(self) -> None:
        self._browse_sftp_path(self.file_sftp_path.text())

    def _sftp_go_back(self) -> None:
        if self.file_sftp_history_index <= 0:
            return
        self.file_sftp_history_index -= 1
        self._browse_sftp_path(
            self.file_sftp_history[self.file_sftp_history_index], history="stay"
        )

    def _sftp_go_up(self) -> None:
        parent = str(self.file_sftp_directory.get("parent_path", ""))
        if parent:
            self._browse_sftp_path(parent)

    def _sftp_go_home(self) -> None:
        home = str(self.file_sftp_directory.get("home_path", ""))
        if home:
            self._browse_sftp_path(home)

    def _refresh_sftp_directory(self) -> None:
        path = str(self.file_sftp_directory.get("path", ""))
        if path:
            self._browse_sftp_path(path, history="stay")

    def _choose_sftp_upload_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "SFTP 업로드 파일 선택")
        if paths:
            self._upload_sftp_files(tuple(paths), self.file_sftp_path.text())

    def _upload_sftp_files(self, paths: object, remote_directory: str) -> None:
        local_paths = (
            tuple(str(path) for path in paths)
            if isinstance(paths, (tuple, list))
            else ()
        )
        session_id = self.file_sftp_active_session_id
        if not session_id or not local_paths:
            return
        encoded = quote(remote_directory, safe="")
        self._start(
            "SFTP 업로드 확인",
            lambda: self.client.request(
                "GET",
                f"/v1/file-transfer/sftp/sessions/{session_id}/entries?path={encoded}",
            ),
            lambda response: self._sftp_upload_preflight_finished(
                local_paths, remote_directory, response
            ),
            announce=False,
        )

    def _sftp_upload_preflight_finished(
        self,
        local_paths: tuple[str, ...],
        remote_directory: str,
        response: CliApiResponse,
    ) -> None:
        _require_ok(response)
        directory = response.body.get("directory", {})
        entries = directory.get("entries", []) if isinstance(directory, dict) else []
        remote_names = {
            str(item.get("name", "")).casefold()
            for item in entries
            if isinstance(item, dict)
        }
        conflicts = [
            Path(path).name
            for path in local_paths
            if Path(path).name.casefold() in remote_names
        ]
        allow_overwrite = False
        if conflicts:
            answer = QMessageBox.question(
                self,
                "같은 이름의 파일",
                "다음 원격 파일이 이미 있습니다. 덮어쓸까요?\n\n"
                + "\n".join(conflicts[:10]),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True
        self._submit_sftp_upload(local_paths, remote_directory, allow_overwrite)

    def _submit_sftp_upload(
        self,
        local_paths: tuple[str, ...],
        remote_directory: str,
        allow_overwrite: bool,
    ) -> None:
        session_id = self.file_sftp_active_session_id
        if not session_id:
            return
        self._start(
            f"SFTP 파일 {len(local_paths)}개 업로드",
            lambda: self.client.request(
                "POST",
                f"/v1/file-transfer/sftp/sessions/{session_id}/upload",
                payload={
                    "local_paths": list(local_paths),
                    "remote_directory": remote_directory,
                    "allow_overwrite": allow_overwrite,
                },
                mutation=True,
            ),
            lambda response: self._sftp_transfer_finished(response, "업로드"),
            self.file_sftp_upload,
        )

    def _download_sftp_selection(self) -> None:
        item = self.file_sftp_tree.currentItem()
        if item is None or bool(item.data(0, _SFTP_DIRECTORY_ROLE)):
            return
        remote_path = str(item.data(0, _SFTP_REMOTE_PATH_ROLE) or "")
        suggested = str(Path.home() / Path(remote_path).name)
        local_path, _ = QFileDialog.getSaveFileName(self, "SFTP 파일 저장", suggested)
        if not local_path:
            return
        allow_overwrite = False
        if Path(local_path).exists():
            answer = QMessageBox.question(
                self,
                "로컬 파일 덮어쓰기",
                "같은 이름의 로컬 파일이 있습니다. 덮어쓸까요?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True
        session_id = self.file_sftp_active_session_id
        if not session_id:
            return
        self._start(
            "SFTP 다운로드",
            lambda: self.client.request(
                "POST",
                f"/v1/file-transfer/sftp/sessions/{session_id}/download",
                payload={
                    "remote_path": remote_path,
                    "local_path": local_path,
                    "allow_overwrite": allow_overwrite,
                },
                mutation=True,
            ),
            lambda response: self._sftp_transfer_finished(response, "다운로드"),
            self.file_sftp_download,
        )

    def _create_sftp_directory(self) -> None:
        name, accepted = QInputDialog.getText(self, "새 원격 폴더", "폴더 이름")
        session_id = self.file_sftp_active_session_id
        if not accepted or not name.strip() or not session_id:
            return
        self._start(
            "SFTP 새 폴더 만들기",
            lambda: self.client.request(
                "POST",
                f"/v1/file-transfer/sftp/sessions/{session_id}/directories",
                payload={"parent_path": self.file_sftp_path.text(), "name": name.strip()},
                mutation=True,
            ),
            lambda response: self._sftp_transfer_finished(response, "새 폴더 생성"),
            self.file_sftp_new_folder,
        )

    def _sftp_transfer_finished(self, response: CliApiResponse, label: str) -> None:
        _require_ok(response)
        receipt = response.body.get("receipt", {})
        self.file_result.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self.status_label.setText(f"● SFTP {label} 완료")
        self._refresh_sftp_directory()
        self._load_file_transfer_data()

    def _start_file_server(self) -> None:
        project_id = self.file_project.currentData()
        protocol = str(self.file_server_protocol.currentData() or "")
        username = self.file_server_username.text().strip()
        password = self.file_server_password.text()
        credential_ref = self.file_server_credential_ref
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "프로젝트를 선택하세요.")
            return
        if protocol == "ftp" and not credential_ref and (not username or not password):
            self._show_error("CREDENTIAL_REQUIRED", "FTP 서버 사용자와 비밀번호를 입력하세요.")
            return
        payload = {
            "project_id": str(project_id),
            "protocol": protocol,
            "bind_host": self.file_server_bind_host.text().strip(),
            "root_path": self.file_server_root.text().strip(),
            "port": self.file_server_port.value(),
            "allow_overwrite": self.file_server_overwrite.isChecked(),
            "passive_port_min": self.file_passive_min.value(),
            "passive_port_max": self.file_passive_max.value(),
            "lab_opt_in": self.file_server_lab_opt_in.isChecked(),
        }

        def operation() -> tuple[CliApiResponse, str | None]:
            actual_ref = credential_ref
            if protocol == "ftp" and actual_ref is None:
                created = self.client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "FILE_TRANSFER_PASSWORD",
                        "label": f"FTP server {username}",
                        "username": username,
                        "password": password,
                    },
                    mutation=True,
                )
                _require_ok(created)
                actual_ref = str(created.body["credential"]["credential_id"])
            payload["credential_ref_id"] = actual_ref or ""
            response = self.client.request(
                "POST", "/v1/file-transfer/servers/start", payload=payload, mutation=True
            )
            _require_ok(response)
            return response, actual_ref

        self._start(
            "파일 전송 서버 시작",
            operation,
            self._file_server_started,
            self.file_server_start_button,
        )

    def _file_server_started(self, result: tuple[CliApiResponse, str | None]) -> None:
        response, credential_ref = result
        server = response.body.get("server", {})
        if credential_ref:
            self.file_server_credential_ref = credential_ref
            self.file_server_password.blockSignals(True)
            self.file_server_password.clear()
            self.file_server_password.blockSignals(False)
        if isinstance(server, dict):
            self.file_protocol.setCurrentIndex(
                max(0, self.file_protocol.findData(server.get("protocol")))
            )
            self.file_host.setText(str(server.get("host", "127.0.0.1")))
            self.file_port.setValue(int(server.get("port", 21)))
            self.file_result.setPlainText(json.dumps(server, ensure_ascii=False, indent=2))
        self.status_label.setText("● 로컬 파일 전송 서버가 시작되었습니다")
        self._load_file_transfer_data()

    def _stop_file_server(self) -> None:
        server_id = self.file_server_combo.currentData()
        if not server_id:
            self._show_error("SERVER_REQUIRED", "중지할 파일 전송 서버를 선택하세요.")
            return
        self._start(
            "파일 전송 서버 중지",
            lambda: self.client.request(
                "POST", f"/v1/file-transfer/servers/{server_id}/stop", payload={}, mutation=True
            ),
            lambda response: self._file_server_stopped(response),
            self.file_server_stop_button,
        )

    def _file_server_stopped(self, response: CliApiResponse) -> None:
        _require_ok(response)
        self.file_result.setPlainText(
            json.dumps(response.body.get("server", {}), ensure_ascii=False, indent=2)
        )
        self.status_label.setText("● 파일 전송 서버가 중지되었습니다")
        self._load_file_transfer_data()

    def _execute_file_transfer(self) -> None:
        project_id = self.file_project.currentData()
        protocol = str(self.file_protocol.currentData() or "")
        username = self.file_username.text().strip()
        password = self.file_password.text()
        credential_ref = self.file_client_credential_ref
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "프로젝트를 선택하세요.")
            return
        if protocol != "tftp" and not credential_ref and (not username or not password):
            self._show_error("CREDENTIAL_REQUIRED", "FTP/FTPS 사용자와 비밀번호를 입력하세요.")
            return
        ciphers = tuple(
            item.strip() for item in self.file_ciphers.text().split(",") if item.strip()
        )
        payload: dict[str, object] = {
            "project_id": str(project_id),
            "protocol": protocol,
            "host": self.file_host.text().strip(),
            "port": self.file_port.value(),
            "operation": str(self.file_operation.currentData() or ""),
            "remote_path": self.file_remote_path.text().strip(),
            "secondary_remote_path": self.file_secondary_remote_path.text().strip(),
            "local_path": self.file_local_path.text().strip(),
            "secondary_local_path": self.file_secondary_local_path.text().strip(),
            "data_mode": str(self.file_data_mode.currentData() or "passive"),
            "transfer_mode": str(self.file_transfer_mode.currentData() or "image"),
            "verify_redownload": self.file_verify.isChecked(),
            "allow_overwrite": self.file_allow_overwrite.isChecked(),
            "trust_store_path": self.file_trust_store.text().strip(),
            "expected_server_identity": self.file_expected_identity.text().strip(),
            "cipher_allowlist": list(ciphers),
            "pinned_certificate_sha256": self.file_certificate_pin.text().strip(),
            "client_certificate_path": self.file_client_certificate.text().strip(),
            "client_private_key_path": self.file_client_private_key.text().strip(),
            "client_private_key_password": self.file_client_key_password.text(),
            "lab_opt_in": self.file_lab_opt_in.isChecked(),
        }

        def operation() -> tuple[CliApiResponse, str | None]:
            actual_ref = credential_ref
            if protocol != "tftp" and actual_ref is None:
                created = self.client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "FILE_TRANSFER_PASSWORD",
                        "label": f"{protocol} client {username}",
                        "username": username,
                        "password": password,
                    },
                    mutation=True,
                )
                _require_ok(created)
                actual_ref = str(created.body["credential"]["credential_id"])
            payload["credential_ref_id"] = actual_ref or ""
            response = self.client.request(
                "POST", "/v1/file-transfer/execute", payload=payload, mutation=True
            )
            _require_ok(response)
            return response, actual_ref

        self._start(
            "파일 전송 실행",
            operation,
            self._file_transfer_finished,
            self.file_execute_button,
        )

    def _file_transfer_finished(self, result: tuple[CliApiResponse, str | None]) -> None:
        response, credential_ref = result
        if credential_ref:
            self.file_client_credential_ref = credential_ref
            self.file_password.blockSignals(True)
            self.file_password.clear()
            self.file_password.blockSignals(False)
        self.file_client_key_password.clear()
        receipt = response.body.get("receipt", {})
        self.file_result.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self.status_label.setText(
            f"● 파일 전송 {getattr(receipt, 'get', lambda *_: '완료')('status', '완료')}"
        )
        self._load_file_transfer_data()
        self._load_receipts()

    def _file_receipt_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.file_receipts):
            return
        receipt_id = self.file_receipts[row].get("receipt_id")
        if not receipt_id:
            return
        self._start(
            "파일 전송 증적 불러오기",
            lambda: self.client.request("GET", f"/v1/file-transfer/receipts/{receipt_id}/evidence"),
            lambda response: self.file_result.setPlainText(
                json.dumps(response.body.get("evidence", {}), ensure_ascii=False, indent=2)
            ),
        )

    def _load_flow_data(self, *_: object) -> None:
        if not hasattr(self, "flow_project"):
            return
        project_id = self.flow_project.currentData()
        if not project_id:
            self.flow_collectors = []
            self.flow_observations = []
            self._clear_flow_pcap_analysis()
            self._render_flow_data()
            return
        if (
            self.flow_pcap_analysis is not None
            and self.flow_pcap_analysis.get("project_id") != project_id
        ):
            self._clear_flow_pcap_analysis()
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            collectors = self.client.request("GET", f"/v1/flow/collectors?project_id={encoded}")
            _require_ok(collectors)
            observations = self.client.request(
                "GET", f"/v1/flow/observations?project_id={encoded}&limit=200"
            )
            _require_ok(observations)
            return collectors, observations

        self._start("Flow 수집 상태 불러오기", operation, self._flow_data_loaded)

    def _flow_data_loaded(self, responses: tuple[CliApiResponse, CliApiResponse]) -> None:
        collectors, observations = responses
        self.flow_collectors = [
            item for item in collectors.body.get("items", []) if isinstance(item, dict)
        ]
        self.flow_observations = [
            item for item in observations.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_flow_data()
        self.status_label.setText("● Flow 수집 상태를 불러왔습니다")

    def _poll_flow_live(self) -> None:
        if (
            self.pages.currentIndex() != 6
            or self.flow_live_inflight
            or self.portability_runtime_closed
        ):
            return
        project_id = self.flow_project.currentData()
        if not project_id:
            return
        project_id = str(project_id)
        encoded = quote(project_id, safe="")
        self.flow_live_inflight = True

        def operation() -> dict[str, object]:
            collectors = self.client.request("GET", f"/v1/flow/collectors?project_id={encoded}")
            _require_ok(collectors)
            observations = self.client.request(
                "GET", f"/v1/flow/observations?project_id={encoded}&limit=200"
            )
            _require_ok(observations)
            return {
                "project_id": project_id,
                "collectors": collectors.body.get("items", []),
                "observations": observations.body.get("items", []),
            }

        self._start(
            "Flow 실시간 갱신",
            operation,
            self._flow_live_loaded,
            announce=False,
            failure=self._flow_live_failed,
        )

    def _flow_live_loaded(self, payload: Mapping[str, object]) -> None:
        self.flow_live_inflight = False
        if (
            self.pages.currentIndex() != 6
            or str(self.flow_project.currentData() or "") != payload.get("project_id")
        ):
            return
        collectors = [
            item for item in payload.get("collectors", []) if isinstance(item, dict)
        ]
        observations = [
            item for item in payload.get("observations", []) if isinstance(item, dict)
        ]
        if collectors == self.flow_collectors and observations == self.flow_observations:
            return
        self.flow_collectors = collectors
        self.flow_observations = observations
        self._render_flow_data()

    def _flow_live_failed(self, _code: str, _message: str) -> None:
        self.flow_live_inflight = False

    def _render_flow_data(self) -> None:
        selected_collector = self.flow_collector_combo.currentData()
        selected_generator = self.flow_generator_collector.currentData()
        for combo in (self.flow_collector_combo, self.flow_generator_collector):
            combo.blockSignals(True)
            combo.clear()
            for collector in self.flow_collectors:
                label = (
                    f"{str(collector.get('protocol', '')).upper()} · "
                    f"{collector.get('host')}:{collector.get('port')}"
                )
                combo.addItem(label, collector.get("collector_id"))
            combo.blockSignals(False)
        for combo, previous in (
            (self.flow_collector_combo, selected_collector),
            (self.flow_generator_collector, selected_generator),
        ):
            index = combo.findData(previous)
            if index >= 0:
                combo.setCurrentIndex(index)
            combo.setEnabled(bool(self.flow_collectors))
        self.flow_stop_button.setEnabled(bool(self.flow_collectors))
        self.flow_generate_button.setEnabled(bool(self.flow_collectors))
        self._flow_collector_selection_changed()
        self._flow_generator_selection_changed()
        self.flow_count.setText(
            f"수집기 {len(self.flow_collectors)}개 / 관측 {len(self.flow_observations)}건"
        )
        self.flow_observation_summary.setText(f"수신 관측 {len(self.flow_observations)}건")
        self.flow_observation_table.setRowCount(len(self.flow_observations))
        for row, observation in enumerate(self.flow_observations):
            received = int(observation.get("received_at_ns", 0) or 0)
            timestamp = (
                datetime.fromtimestamp(received / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if received
                else "-"
            )
            sequence = observation.get("sequence", {})
            if isinstance(sequence, dict):
                sequence_text = sequence.get(
                    "sequence_number",
                    sequence.get("flow_sequence", sequence.get("expected_sequence", "-")),
                )
            else:
                sequence_text = "-"
            templates = observation.get("template_events", [])
            quarantines = observation.get("quarantine_events", [])
            exporter = (
                f"{observation.get('exporter_address', '-')}:"
                f"{observation.get('exporter_port', '-')}"
            )
            values = (
                timestamp,
                str(observation.get("wire_protocol", "-")).upper(),
                exporter,
                sequence_text,
                observation.get("record_count", 0),
                len(templates) if isinstance(templates, list) else 0,
                len(quarantines) if isinstance(quarantines, list) else 0,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, observation.get("observation_id"))
                self.flow_observation_table.setItem(row, column, item)
        if self.flow_observations:
            self.flow_observation_table.selectRow(len(self.flow_observations) - 1)
        else:
            self.flow_packet_tree.clear()
            self.flow_packet_hex.clear()
            self.flow_observation_detail.clear()

    def _flow_collector_selection_changed(self, *_: object) -> None:
        collector_id = self.flow_collector_combo.currentData()
        collector = next(
            (item for item in self.flow_collectors if item.get("collector_id") == collector_id),
            None,
        )
        if collector is None:
            self.flow_collector_status.setText("실행 중인 수집기가 없습니다.")
            return
        stats = collector.get("stats", {})
        stats_text = (
            ", ".join(f"{key}={value}" for key, value in stats.items())
            if isinstance(stats, dict)
            else "-"
        )
        host = str(collector.get("host", "-"))
        receive_hint = ""
        if isinstance(stats, dict) and int(stats.get("datagrams_received", 0) or 0) == 0:
            receive_hint = (
                "\n아직 UDP 패킷이 도착하지 않았습니다. 장비의 collector 대상은 이 PC의 "
                f"VPN/Lab IP와 UDP/{collector.get('port')}여야 하며 Windows 방화벽도 확인하세요."
            )
        self.flow_collector_status.setText(
            f"RUNNING · {str(collector.get('protocol', '')).upper()} · "
            f"{host}:{collector.get('port')}\n"
            f"통계: {stats_text}{receive_hint}"
        )

    def _flow_protocol_changed(self, *_: object) -> None:
        current = self.flow_port.value()
        if current not in {0, 2055, 4739}:
            return
        self.flow_port.setValue(4739 if self.flow_protocol.currentData() == "ipfix" else 2055)

    def _flow_generator_selection_changed(self, *_: object) -> None:
        collector_id = self.flow_generator_collector.currentData()
        collector = next(
            (item for item in self.flow_collectors if item.get("collector_id") == collector_id),
            None,
        )
        protocol = collector.get("protocol") if collector else None
        supports_options = protocol in {"netflow-v9", "ipfix"}
        supports_redefinition = protocol == "netflow-v9"
        self.flow_include_options.setEnabled(supports_options)
        self.flow_include_redefinition.setEnabled(supports_redefinition)
        if not supports_options:
            self.flow_include_options.setChecked(False)
        if not supports_redefinition:
            self.flow_include_redefinition.setChecked(False)

    def _start_flow_collector(self) -> None:
        project_id = self.flow_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 생성하고 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "protocol": self.flow_protocol.currentData(),
            "bind_host": self.flow_bind_host.text().strip(),
            "port": self.flow_port.value(),
            "lab_opt_in": self.flow_collector_lab.isChecked(),
        }
        self._start(
            "Flow 수집기 시작",
            lambda: self.client.request(
                "POST", "/v1/flow/collectors/start", payload=payload, mutation=True
            ),
            self._flow_collector_started,
            self.flow_start_button,
        )

    def _flow_collector_started(self, response: CliApiResponse) -> None:
        collector = response.body.get("collector", {})
        self.status_label.setText(
            f"● {str(getattr(collector, 'get', lambda *_: '')('protocol', '')).upper()} "
            f"수집기가 시작되었습니다"
        )
        self._load_flow_data()

    def _stop_flow_collector(self) -> None:
        collector_id = self.flow_collector_combo.currentData()
        if not collector_id:
            self._show_error("SELECTION_REQUIRED", "중지할 Flow 수집기를 선택하세요.")
            return
        self._start(
            "Flow 수집기 중지",
            lambda: self.client.request(
                "POST", f"/v1/flow/collectors/{collector_id}/stop", payload={}, mutation=True
            ),
            lambda _: self._load_flow_data(),
            self.flow_stop_button,
        )

    def _generate_flow(self) -> None:
        collector_id = self.flow_generator_collector.currentData()
        if not collector_id:
            self._show_error("SELECTION_REQUIRED", "대상 Flow 수집기를 선택하세요.")
            return
        payload = {
            "collector_id": collector_id,
            "unit_count": self.flow_unit_count.value(),
            "records_per_unit": self.flow_records_per_unit.value(),
            "seed": self.flow_seed.value(),
            "initial_sequence": self.flow_initial_sequence.value(),
            "include_options": self.flow_include_options.isChecked(),
            "include_redefinition": self.flow_include_redefinition.isChecked(),
            "include_reboot": self.flow_include_reboot.isChecked(),
            "rate_per_second": self.flow_rate.value(),
            "lab_opt_in": self.flow_generator_lab.isChecked(),
        }
        self._start(
            "Flow fixture 생성 및 전송",
            lambda: self.client.request(
                "POST", "/v1/flow/generate", payload=payload, mutation=True
            ),
            self._flow_generated,
            self.flow_generate_button,
        )

    def _flow_generated(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        self.status_label.setText(
            f"● Flow fixture {getattr(receipt, 'get', lambda *_: '완료')('status', '완료')}"
        )
        self._load_flow_data()
        self._load_receipts()

    def _browse_flow_pcap(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "PCAPNG 파일 선택",
            "",
            "PCAPNG 파일 (*.pcapng);;모든 파일 (*)",
        )
        if selected:
            self.flow_pcap_path.setText(selected)

    def _clear_flow_pcap_analysis(self) -> None:
        self.flow_pcap_analysis = None
        self.flow_pcap_items = []
        self.flow_pcap_page = {}
        self.flow_pcap_offset = 0
        if hasattr(self, "flow_pcap_table"):
            self._render_flow_pcap_summary()
            self._render_flow_pcap_page()

    def _analyze_flow_pcap(self) -> None:
        project_id = self.flow_project.currentData()
        file_path = self.flow_pcap_path.text().strip()
        if not project_id or not file_path:
            self._show_error(
                "INPUT_REQUIRED", "프로젝트와 분석할 PCAPNG 파일을 선택하세요."
            )
            return
        payload = {"project_id": project_id, "file_path": file_path}
        self._start(
            "PCAPNG 오프라인 분석",
            lambda: self.client.request(
                "POST",
                "/v1/flow/pcap-analyses",
                payload=payload,
                mutation=True,
            ),
            self._flow_pcap_analyzed,
            self.flow_pcap_analyze_button,
        )

    def _flow_pcap_analyzed(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        result = receipt.get("result", {}) if isinstance(receipt, dict) else {}
        if not isinstance(result, dict) or not result.get("analysis_id"):
            self._show_error("RESPONSE_INVALID", "PCAPNG 분석 결과 형식이 올바르지 않습니다.")
            return
        self.flow_pcap_analysis = result
        self.flow_pcap_offset = 0
        self.flow_result_tabs.setCurrentIndex(1)
        self._render_flow_pcap_summary()
        self._load_flow_pcap_page()
        self._load_receipts()
        self.status_label.setText(
            f"● PCAPNG 분석 완료 · packet {result.get('packet_count', 0)}개 · "
            f"record {result.get('normalized_record_count', 0)}개 · 전송 0건"
        )

    def _render_flow_pcap_summary(self) -> None:
        analysis = self.flow_pcap_analysis
        if not analysis:
            self.flow_pcap_control_summary.setText("분석 결과가 없습니다.")
            self.flow_pcap_summary.setText("PCAPNG 파일을 분석하면 결과가 표시됩니다.")
            return
        sha256 = str(analysis.get("pcapng_sha256", ""))
        text = (
            f"{analysis.get('file_name', '-')} · interface {analysis.get('interface_count', 0)}개 · "
            f"packet {analysis.get('packet_count', 0)}개 · "
            f"record {analysis.get('normalized_record_count', 0)}개 · "
            f"전송 {analysis.get('transmitted_packet_count', 0)}건\n"
            f"SHA-256 {sha256[:24]}… · {analysis.get('duration_ms', 0)} ms"
        )
        self.flow_pcap_control_summary.setText(text)
        dispositions = analysis.get("dispositions", {})
        protocols = analysis.get("protocol_record_counts", {})
        self.flow_pcap_summary.setText(
            f"OFFLINE · 네트워크 전송 {analysis.get('transmitted_packet_count', 0)}건 · "
            f"Packet 판정 {json.dumps(dispositions, ensure_ascii=False)} · "
            f"레코드 {json.dumps(protocols, ensure_ascii=False)}"
        )

    def _load_flow_pcap_page(self) -> None:
        analysis = self.flow_pcap_analysis
        if not analysis:
            self.flow_pcap_items = []
            self.flow_pcap_page = {}
            self._render_flow_pcap_page()
            return
        analysis_id = quote(str(analysis.get("analysis_id", "")), safe="")
        view = str(self.flow_pcap_view.currentData() or "records")
        offset = self.flow_pcap_offset
        limit = self.flow_pcap_page_size
        self._start(
            "PCAPNG 결과 페이지 불러오기",
            lambda: self.client.request(
                "GET",
                f"/v1/flow/pcap-analyses/{analysis_id}/{view}?offset={offset}&limit={limit}",
            ),
            self._flow_pcap_page_loaded,
        )

    def _flow_pcap_page_loaded(self, response: CliApiResponse) -> None:
        page = response.body.get("page", {})
        if not isinstance(page, dict):
            self._show_error("RESPONSE_INVALID", "PCAPNG 페이지 형식이 올바르지 않습니다.")
            return
        self.flow_pcap_page = page
        self.flow_pcap_items = [
            item for item in page.get("items", []) if isinstance(item, dict)
        ]
        self.flow_pcap_offset = int(page.get("offset", 0) or 0)
        self._render_flow_pcap_page()

    def _render_flow_pcap_page(self) -> None:
        view = str(self.flow_pcap_view.currentData() or "records")
        if view == "records":
            headers = ["프로토콜", "Packet", "Record", "Exporter", "Flow", "Packets", "Bytes"]
        else:
            headers = ["Packet", "판정", "버전", "레코드", "길이", "Link", "오류"]
        self.flow_pcap_table.setHorizontalHeaderLabels(headers)
        self.flow_pcap_table.setRowCount(len(self.flow_pcap_items))
        for row, item in enumerate(self.flow_pcap_items):
            if view == "records":
                exporter = (
                    f"{item.get('exporter_source_address', '-')}:"
                    f"{item.get('exporter_source_port', '-')}"
                )
                flow = (
                    f"{item.get('source_address', '-')}:{item.get('source_port', '-')} → "
                    f"{item.get('destination_address', '-')}:{item.get('destination_port', '-')}"
                )
                values = (
                    item.get("wire_protocol", "-"),
                    item.get("packet_index", "-"),
                    item.get("record_index", "-"),
                    exporter,
                    flow,
                    item.get("packet_count", "-"),
                    item.get("octet_count", "-"),
                )
            else:
                values = (
                    item.get("packet_index", "-"),
                    item.get("disposition", "-"),
                    item.get("flow_version", "-"),
                    item.get("normalized_record_count", 0),
                    item.get("captured_length", "-"),
                    item.get("link_type", "-"),
                    item.get("error_code", "-"),
                )
            for column, value in enumerate(values):
                self.flow_pcap_table.setItem(row, column, QTableWidgetItem(str(value)))
        total = int(self.flow_pcap_page.get("total", 0) or 0)
        start = self.flow_pcap_offset + 1 if self.flow_pcap_items else 0
        end = self.flow_pcap_offset + len(self.flow_pcap_items)
        self.flow_pcap_page_label.setText(f"{start}-{end} / {total}")
        self.flow_pcap_previous_button.setEnabled(
            bool(self.flow_pcap_page.get("has_previous"))
        )
        self.flow_pcap_next_button.setEnabled(bool(self.flow_pcap_page.get("has_next")))
        if self.flow_pcap_items:
            self.flow_pcap_table.selectRow(0)
        else:
            self.flow_pcap_detail.clear()

    def _flow_pcap_view_changed(self, *_: object) -> None:
        self.flow_pcap_offset = 0
        self._load_flow_pcap_page()

    def _flow_pcap_previous(self) -> None:
        previous = self.flow_pcap_page.get("previous_offset")
        if isinstance(previous, int):
            self.flow_pcap_offset = previous
            self._load_flow_pcap_page()

    def _flow_pcap_next(self) -> None:
        next_offset = self.flow_pcap_page.get("next_offset")
        if isinstance(next_offset, int):
            self.flow_pcap_offset = next_offset
            self._load_flow_pcap_page()

    def _flow_pcap_item_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.flow_pcap_items):
            return
        self.flow_pcap_detail.setPlainText(
            json.dumps(self.flow_pcap_items[row], ensure_ascii=False, indent=2)
        )

    def _flow_observation_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.flow_observations):
            return
        observation = self.flow_observations[row]
        _populate_flow_packet_tree(self.flow_packet_tree, observation)
        self.flow_packet_hex.setPlainText(_flow_hex_dump(str(observation.get("raw_hex", ""))))
        self.flow_observation_detail.setPlainText(json.dumps(observation, ensure_ascii=False, indent=2))

    def _clear_flow_observations(self) -> None:
        project_id = self.flow_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 선택하세요.")
            return
        if not self.flow_observations:
            self.status_label.setText("● 지울 Flow 수신 관측이 없습니다")
            return
        answer = QMessageBox.question(
            self,
            "수신 관측 지우기",
            "현재 프로젝트의 저장된 Flow/IPFIX 수신 관측을 모두 지우시겠습니까?\n"
            "실행 중인 수집기는 계속 수신합니다.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start(
            "Flow 수신 관측 지우기",
            lambda: self.client.request(
                "POST",
                "/v1/flow/observations/clear",
                payload={"project_id": str(project_id)},
                mutation=True,
            ),
            self._flow_observations_cleared,
            self.flow_clear_button,
        )

    def _flow_observations_cleared(self, response: CliApiResponse) -> None:
        result = response.body.get("result", {})
        deleted = result.get("deleted_count", 0) if isinstance(result, dict) else 0
        self.flow_observations = []
        self._render_flow_data()
        self.flow_packet_tree.clear()
        self.flow_packet_hex.clear()
        self.flow_observation_detail.clear()
        self.status_label.setText(f"● Flow/IPFIX 수신 관측 {deleted}건을 지웠습니다")

    def _load_ntp_data(self, *_: object) -> None:
        if not hasattr(self, "ntp_project"):
            return
        project_id = self.ntp_project.currentData()
        if not project_id:
            self.ntp_responders = []
            self.ntp_receipts = []
            self._render_ntp_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            responders = self.client.request("GET", f"/v1/ntp/responders?project_id={encoded}")
            _require_ok(responders)
            receipts = self.client.request("GET", f"/v1/ntp/receipts?project_id={encoded}")
            _require_ok(receipts)
            return responders, receipts

        self._start("NTP 상태 불러오기", operation, self._ntp_data_loaded)

    def _ntp_data_loaded(self, responses: tuple[CliApiResponse, CliApiResponse]) -> None:
        responders, receipts = responses
        self.ntp_responders = [
            item for item in responders.body.get("items", []) if isinstance(item, dict)
        ]
        self.ntp_receipts = [
            item for item in receipts.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_ntp_data()
        self.status_label.setText("● NTP 상태를 불러왔습니다")

    def _poll_ntp_live(self) -> None:
        if (
            self.pages.currentIndex() != 7
            or self.ntp_live_inflight
            or self.portability_runtime_closed
        ):
            return
        project_id = self.ntp_project.currentData()
        if not project_id:
            return
        project_id = str(project_id)
        encoded = quote(project_id, safe="")
        self.ntp_live_inflight = True

        def operation() -> dict[str, object]:
            responders = self.client.request("GET", f"/v1/ntp/responders?project_id={encoded}")
            _require_ok(responders)
            receipts = self.client.request("GET", f"/v1/ntp/receipts?project_id={encoded}")
            _require_ok(receipts)
            return {
                "project_id": project_id,
                "responders": responders.body.get("items", []),
                "receipts": receipts.body.get("items", []),
            }

        self._start(
            "NTP 실시간 갱신",
            operation,
            self._ntp_live_loaded,
            announce=False,
            failure=self._ntp_live_failed,
        )

    def _ntp_live_loaded(self, payload: Mapping[str, object]) -> None:
        self.ntp_live_inflight = False
        if (
            self.pages.currentIndex() != 7
            or str(self.ntp_project.currentData() or "") != payload.get("project_id")
        ):
            return
        responders = [
            item for item in payload.get("responders", []) if isinstance(item, dict)
        ]
        receipts = [
            item for item in payload.get("receipts", []) if isinstance(item, dict)
        ]
        if responders == self.ntp_responders and receipts == self.ntp_receipts:
            return
        self.ntp_responders = responders
        self.ntp_receipts = receipts
        self._render_ntp_data()

    def _ntp_live_failed(self, _code: str, _message: str) -> None:
        self.ntp_live_inflight = False

    def _render_ntp_data(self) -> None:
        selected_responder = (
            self.ntp_preferred_responder_id or self.ntp_responder_combo.currentData()
        )
        selected_query = self.ntp_query_responder.currentData()
        for combo in (self.ntp_responder_combo, self.ntp_query_responder):
            combo.blockSignals(True)
            combo.clear()
            for responder in self.ntp_responders:
                profile = responder.get("profile", {})
                offset_ns = profile.get("offset_ns", 0) if isinstance(profile, dict) else 0
                label = (
                    f"{responder.get('host', '-')}:{responder.get('port')} · "
                    f"offset {_format_ns(offset_ns)}"
                )
                combo.addItem(label, responder.get("responder_id"))
            combo.blockSignals(False)
        for combo, previous in (
            (self.ntp_responder_combo, selected_responder),
            (self.ntp_query_responder, selected_query),
        ):
            index = combo.findData(previous)
            if index >= 0:
                combo.setCurrentIndex(index)
            combo.setEnabled(bool(self.ntp_responders))
        self.ntp_stop_button.setEnabled(bool(self.ntp_responders))
        self._ntp_responder_selection_changed()
        self._ntp_query_responder_changed()
        if self.ntp_responder_combo.currentData() == self.ntp_preferred_responder_id:
            self.ntp_preferred_responder_id = None
        self.ntp_count.setText(
            f"responder {len(self.ntp_responders)}개 / 질의 {len(self.ntp_receipts)}건"
        )

    def _ntp_responder_selection_changed(self, *_: object) -> None:
        responder_id = self.ntp_responder_combo.currentData()
        responder = next(
            (item for item in self.ntp_responders if item.get("responder_id") == responder_id),
            None,
        )
        if responder is None:
            self.ntp_responder_status.setText("실행 중인 responder가 없습니다.")
            self.ntp_ledger_summary.setText("서버 요청 기록 0건")
            self.ntp_ledger_table.setRowCount(0)
            self.ntp_ledger_detail.clear()
            return
        profile = responder.get("profile", {})
        stats = responder.get("stats", {})
        stats_text = (
            ", ".join(f"{key}={value}" for key, value in stats.items())
            if isinstance(stats, dict)
            else "-"
        )
        offset_ns = profile.get("offset_ns", 0) if isinstance(profile, dict) else 0
        self.ntp_responder_status.setText(
            f"RUNNING · {responder.get('host', '-')}:{responder.get('port')} · "
            f"offset {_format_ns(offset_ns)}\n"
            f"통계: {stats_text}"
        )
        ledger = responder.get("ledger", [])
        entries = ledger if isinstance(ledger, list) else []
        self.ntp_ledger_summary.setText(f"서버 요청 기록 {len(entries)}건")
        self.ntp_ledger_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            client = entry.get("client_endpoint", [])
            endpoint = ":".join(str(value) for value in client) if isinstance(client, list) else "-"
            values = (
                entry.get("sequence"),
                entry.get("disposition"),
                endpoint,
                entry.get("request_bytes"),
                entry.get("response_bytes"),
                entry.get("reason"),
            )
            for column, value in enumerate(values):
                self.ntp_ledger_table.setItem(row, column, QTableWidgetItem(str(value or "-")))
        if entries:
            self.ntp_ledger_table.selectRow(len(entries) - 1)
        else:
            self.ntp_ledger_detail.clear()

    def _ntp_query_responder_changed(self, *_: object) -> None:
        responder_id = self.ntp_query_responder.currentData()
        responder = next(
            (item for item in self.ntp_responders if item.get("responder_id") == responder_id),
            None,
        )
        if responder is not None:
            self.ntp_host.setText(str(responder.get("host", "127.0.0.1")))
            self.ntp_query_port.setValue(int(responder.get("port", 12_312)))

    def _start_ntp_responder(self) -> None:
        project_id = self.ntp_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 생성하고 선택하세요.")
            return
        kiss_code = self.ntp_kiss_code.text().strip()
        payload = {
            "project_id": project_id,
            "host": self.ntp_bind_host.text().strip(),
            "client_cidrs": _comma_values(self.ntp_client_cidrs.text()),
            "port": self.ntp_port.value(),
            "lease_seconds": self.ntp_lease.value(),
            "max_requests_per_second": self.ntp_rate_limit.value(),
            "offset_ns": round(self.ntp_offset_ms.value() * 1_000_000),
            "drift_ppb": self.ntp_drift_ppb.value(),
            "jitter_ns": self.ntp_jitter_ns.value(),
            "jitter_seed": self.ntp_jitter_seed.value(),
            "stratum": self.ntp_stratum.value(),
            "leap_indicator": self.ntp_leap.currentData(),
            "kiss_code": kiss_code or None,
            "response_delay_ms": self.ntp_response_delay_ms.value(),
            "drop_every_n": self.ntp_drop_every.value(),
            "malformed_every_n": self.ntp_malformed_every.value(),
            "lab_opt_in": self.ntp_responder_lab.isChecked(),
        }
        self._start(
            "NTP responder 시작",
            lambda: self.client.request(
                "POST", "/v1/ntp/responders/start", payload=payload, mutation=True
            ),
            self._ntp_responder_started,
            self.ntp_start_button,
        )

    def _ntp_responder_started(self, response: CliApiResponse) -> None:
        responder = response.body.get("responder", {})
        if isinstance(responder, dict) and responder.get("responder_id"):
            self.ntp_preferred_responder_id = str(responder["responder_id"])
        self.status_label.setText(
            f"● NTP responder가 {getattr(responder, 'get', lambda *_: '-')('host', '-')}:"
            f"{getattr(responder, 'get', lambda *_: '-')('port', '-')}에서 시작되었습니다"
        )
        self._load_ntp_data()

    def _stop_ntp_responder(self) -> None:
        responder_id = self.ntp_responder_combo.currentData()
        if not responder_id:
            self._show_error("SELECTION_REQUIRED", "중지할 NTP responder를 선택하세요.")
            return
        self._start(
            "NTP responder 중지",
            lambda: self.client.request(
                "POST", f"/v1/ntp/responders/{responder_id}/stop", payload={}, mutation=True
            ),
            lambda _: self._load_ntp_data(),
            self.ntp_stop_button,
        )

    def _query_ntp(self) -> None:
        project_id = self.ntp_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 생성하고 선택하세요.")
            return
        if self.ntp_samples.value() % 2 == 0:
            self._show_error("NTP_SAMPLE_COUNT_INVALID", "NTP 샘플 수는 홀수여야 합니다.")
            return
        payload = {
            "project_id": project_id,
            "server_host": self.ntp_host.text().strip(),
            "server_port": self.ntp_query_port.value(),
            "sample_count": self.ntp_samples.value(),
            "timeout_seconds": self.ntp_timeout.value(),
            "max_retries": self.ntp_retries.value(),
            "sample_interval_seconds": self.ntp_interval.value(),
        }
        self._start(
            "NTPv4 다중 샘플 질의",
            lambda: self.client.request("POST", "/v1/ntp/query", payload=payload, mutation=True),
            self._ntp_query_finished,
            self.ntp_query_button,
        )

    def _ntp_query_finished(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "NTP 질의 결과 형식이 올바르지 않습니다.")
            return
        self.ntp_last_receipt = receipt
        self._render_ntp_query_result()
        self.status_label.setText(f"● NTP 질의 {receipt.get('status', '완료')}")
        self._load_ntp_data()
        self._load_radius_data()
        self._load_tacacs_data()
        self._load_receipts()

    def _render_ntp_query_result(self) -> None:
        receipt = self.ntp_last_receipt or {}
        result = receipt.get("result", {})
        query = result.get("query", {}) if isinstance(result, dict) else {}
        if not isinstance(query, dict):
            query = {}
        samples = query.get("samples", [])
        sample_items = samples if isinstance(samples, list) else []
        self.ntp_result_status.setText(str(receipt.get("status", "질의 전")))
        self.ntp_valid_samples.setText(
            f"{query.get('valid_sample_count', 0)} / {len(sample_items)}"
        )
        self.ntp_median_offset.setText(_format_ns(query.get("median_offset_ns")))
        self.ntp_median_delay.setText(_format_ns(query.get("median_delay_ns")))
        self.ntp_root_distance.setText(_format_ns(query.get("median_root_distance_ns")))
        self.ntp_tolerance.setText(_format_ns(query.get("acceptance_tolerance_ns")))
        self.ntp_sample_table.setRowCount(len(sample_items))
        for row, sample in enumerate(sample_items):
            endpoint = sample.get("response_endpoint", [])
            endpoint_text = (
                ":".join(str(value) for value in endpoint) if isinstance(endpoint, list) else "-"
            )
            values = (
                sample.get("status"),
                sample.get("stratum"),
                _ns_to_ms(sample.get("offset_ns")),
                _ns_to_ms(sample.get("delay_ns")),
                _ns_to_ms(sample.get("root_distance_ns")),
                sample.get("attempt_count"),
                endpoint_text,
            )
            for column, value in enumerate(values):
                self.ntp_sample_table.setItem(row, column, QTableWidgetItem(str(value)))
        if sample_items:
            self.ntp_sample_table.selectRow(len(sample_items) - 1)
        else:
            self.ntp_sample_detail.clear()

    def _ntp_sample_selected(self, row: int, *_: object) -> None:
        receipt = self.ntp_last_receipt or {}
        result = receipt.get("result", {})
        query = result.get("query", {}) if isinstance(result, dict) else {}
        samples = query.get("samples", []) if isinstance(query, dict) else []
        if not isinstance(samples, list) or not 0 <= row < len(samples):
            return
        self.ntp_sample_detail.setPlainText(json.dumps(samples[row], ensure_ascii=False, indent=2))

    def _ntp_ledger_selected(self, row: int, *_: object) -> None:
        responder_id = self.ntp_responder_combo.currentData()
        responder = next(
            (item for item in self.ntp_responders if item.get("responder_id") == responder_id),
            None,
        )
        ledger = responder.get("ledger", []) if responder else []
        if not isinstance(ledger, list) or not 0 <= row < len(ledger):
            return
        self.ntp_ledger_detail.setPlainText(json.dumps(ledger[row], ensure_ascii=False, indent=2))

    def _load_radius_data(self, *_: object) -> None:
        if not hasattr(self, "radius_project"):
            return
        project_id = self.radius_project.currentData()
        if not project_id:
            self.radius_credentials = []
            self.radius_servers = []
            self.radius_peers = []
            self.radius_receipts = []
            self._render_radius_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[
            CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse
        ]:
            credentials = self.client.request("GET", "/v1/credentials")
            _require_ok(credentials)
            servers = self.client.request("GET", f"/v1/radius/servers?project_id={encoded}")
            _require_ok(servers)
            peers = self.client.request("GET", f"/v1/radius/peers?project_id={encoded}")
            _require_ok(peers)
            receipts = self.client.request("GET", f"/v1/radius/receipts?project_id={encoded}")
            _require_ok(receipts)
            return credentials, servers, peers, receipts

        self._start("RADIUS 상태 불러오기", operation, self._radius_data_loaded)

    def _radius_data_loaded(
        self,
        responses: tuple[CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse],
    ) -> None:
        credentials, servers, peers, receipts = responses
        self.radius_credentials = [
            item
            for item in credentials.body.get("items", [])
            if isinstance(item, dict) and item.get("kind") == "RADIUS_SHARED_SECRET"
        ]
        self.radius_servers = [
            item for item in servers.body.get("items", []) if isinstance(item, dict)
        ]
        self.radius_peers = [
            item for item in peers.body.get("items", []) if isinstance(item, dict)
        ]
        self.radius_receipts = [
            item for item in receipts.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_radius_data()
        self.status_label.setText("● RADIUS 상태를 불러왔습니다")

    def _render_radius_data(self) -> None:
        selected_credential = self.radius_credential_combo.currentData()
        self.radius_credential_combo.blockSignals(True)
        self.radius_credential_combo.clear()
        for credential in self.radius_credentials:
            self.radius_credential_combo.addItem(
                str(credential.get("label", "RADIUS 공유 비밀")),
                credential.get("credential_id"),
            )
        credential_index = self.radius_credential_combo.findData(selected_credential)
        if credential_index >= 0:
            self.radius_credential_combo.setCurrentIndex(credential_index)
        self.radius_credential_combo.blockSignals(False)
        self.radius_credential_combo.setEnabled(bool(self.radius_credentials))

        selected_server = self.radius_server_combo.currentData()
        selected_nas_server = self.radius_nas_server.currentData()
        for combo in (self.radius_server_combo, self.radius_nas_server):
            combo.blockSignals(True)
            combo.clear()
            for server in self.radius_servers:
                combo.addItem(
                    f"127.0.0.1:{server.get('port')} · {server.get('username')}",
                    server.get("server_id"),
                )
            combo.blockSignals(False)
        for combo, previous in (
            (self.radius_server_combo, selected_server),
            (self.radius_nas_server, selected_nas_server),
        ):
            index = combo.findData(previous)
            if index >= 0:
                combo.setCurrentIndex(index)
            combo.setEnabled(bool(self.radius_servers))
        self.radius_server_stop_button.setEnabled(bool(self.radius_servers))

        selected_peer = self.radius_peer_combo.currentData()
        self.radius_peer_combo.blockSignals(True)
        self.radius_peer_combo.clear()
        for peer in self.radius_peers:
            self.radius_peer_combo.addItem(
                f"127.0.0.1:{peer.get('port')} · {str(peer.get('outcome', '')).upper()}",
                peer.get("peer_id"),
            )
        self.radius_peer_combo.blockSignals(False)
        peer_index = self.radius_peer_combo.findData(selected_peer)
        if peer_index >= 0:
            self.radius_peer_combo.setCurrentIndex(peer_index)
        self.radius_peer_combo.setEnabled(bool(self.radius_peers))
        self.radius_peer_stop_button.setEnabled(bool(self.radius_peers))

        self.radius_result_summary.setText(f"RADIUS 실행 기록 {len(self.radius_receipts)}건")
        self.radius_receipt_table.setRowCount(len(self.radius_receipts))
        for row, receipt in enumerate(self.radius_receipts):
            ended = int(receipt.get("ended_at_ns", 0))
            timestamp = (
                datetime.fromtimestamp(ended / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if ended
                else "-"
            )
            values = (
                receipt.get("status"),
                receipt.get("operation"),
                receipt.get("endpoint"),
                receipt.get("duration_ms"),
                timestamp,
                "보호됨" if receipt.get("artifact_id") else "없음",
            )
            for column, value in enumerate(values):
                self.radius_receipt_table.setItem(row, column, QTableWidgetItem(str(value or "-")))
        if self.radius_receipts:
            self.radius_receipt_table.selectRow(0)
        else:
            self.radius_receipt_detail.clear()

        self._radius_server_selected()
        self._radius_nas_server_selected()
        self._radius_peer_selected()
        self.radius_count.setText(
            f"AAA {len(self.radius_servers)}개 / CoA 피어 {len(self.radius_peers)}개 / "
            f"실행 {len(self.radius_receipts)}건"
        )

    def _create_radius_credential(self) -> None:
        label = self.radius_credential_label.text().strip()
        shared_secret = self.radius_shared_secret.text()
        if not label or not shared_secret:
            self._show_error("INPUT_REQUIRED", "표시 이름과 RADIUS 공유 비밀을 입력하세요.")
            return
        payload = {
            "kind": "RADIUS_SHARED_SECRET",
            "label": label,
            "shared_secret": shared_secret,
        }
        self._start(
            "RADIUS 공유 비밀 저장",
            lambda: self.client.request(
                "POST", "/v1/credentials", payload=payload, mutation=True
            ),
            self._radius_credential_created,
            self.radius_create_credential_button,
        )

    def _radius_credential_created(self, response: CliApiResponse) -> None:
        credential = response.body.get("credential", {})
        credential_id = credential.get("credential_id") if isinstance(credential, dict) else None
        self.radius_shared_secret.clear()
        self.status_label.setText("● RADIUS 공유 비밀을 DPAPI로 저장했습니다")
        self._load_radius_data()
        if credential_id:
            self.radius_credential_combo.setProperty("pendingCredential", credential_id)

    def _start_radius_server(self) -> None:
        project_id = self.radius_project.currentData()
        credential_ref_id = self.radius_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 저장된 RADIUS 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "bind_host": self.radius_server_bind_host.text().strip(),
            "client_cidr": self.radius_server_client_cidr.text().strip(),
            "port": self.radius_server_port.value(),
            "credential_ref_id": credential_ref_id,
            "username": self.radius_server_username.text().strip(),
            "password": self.radius_server_password.text(),
            "default_outcome": self.radius_default_outcome.currentData(),
            "lease_seconds": self.radius_server_lease.value(),
            "max_requests_per_second": self.radius_server_rate.value(),
            "max_packets": self.radius_server_packets.value(),
            "primary_delay_ms": self.radius_server_delay.value(),
            "drop_every_n": self.radius_server_drop.value(),
            "lab_opt_in": self.radius_server_lab.isChecked(),
        }
        self._start(
            "RADIUS AAA 서버 시작",
            lambda: self.client.request(
                "POST", "/v1/radius/servers/start", payload=payload, mutation=True
            ),
            self._radius_server_started,
            self.radius_server_start_button,
        )

    def _radius_server_started(self, response: CliApiResponse) -> None:
        server = response.body.get("server", {})
        self.status_label.setText(
            f"● RADIUS AAA 서버가 127.0.0.1:{server.get('port', '-')}에서 시작되었습니다"
        )
        self._load_radius_data()

    def _stop_radius_server(self) -> None:
        server_id = self.radius_server_combo.currentData()
        if not server_id:
            self._show_error("SELECTION_REQUIRED", "중지할 RADIUS AAA 서버를 선택하세요.")
            return
        self._start(
            "RADIUS AAA 서버 중지",
            lambda: self.client.request(
                "POST", f"/v1/radius/servers/{server_id}/stop", payload={}, mutation=True
            ),
            lambda _: self._load_radius_data(),
            self.radius_server_stop_button,
        )

    def _radius_server_selected(self, *_: object) -> None:
        server_id = self.radius_server_combo.currentData()
        server = next(
            (item for item in self.radius_servers if item.get("server_id") == server_id), None
        )
        if server is None:
            self.radius_server_status.setText("실행 중인 AAA 서버가 없습니다.")
            self.radius_aaa_ledger_summary.setText("AAA 서버 ledger 0건")
            self.radius_aaa_ledger_table.setRowCount(0)
            self.radius_aaa_ledger_detail.clear()
            return
        stats = server.get("stats", {})
        stats_text = (
            ", ".join(f"{key}={value}" for key, value in stats.items())
            if isinstance(stats, dict)
            else "-"
        )
        self.radius_server_status.setText(
            f"RUNNING · 127.0.0.1:{server.get('port')} · 사용자 {server.get('username')}\n"
            f"통계: {stats_text}\n보안: RADIUS/UDP legacy MD5/HMAC-MD5"
        )
        ledger = server.get("ledger", [])
        entries = ledger if isinstance(ledger, list) else []
        self.radius_aaa_ledger_summary.setText(f"AAA 서버 ledger {len(entries)}건")
        self.radius_aaa_ledger_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            values = (
                entry.get("sequence"),
                entry.get("code"),
                entry.get("disposition"),
                entry.get("decision"),
                entry.get("username_sha256"),
                entry.get("reason"),
            )
            for column, value in enumerate(values):
                self.radius_aaa_ledger_table.setItem(
                    row, column, QTableWidgetItem(str(value or "-"))
                )
        if entries:
            self.radius_aaa_ledger_table.selectRow(len(entries) - 1)

    def _radius_nas_server_selected(self, *_: object) -> None:
        server_id = self.radius_nas_server.currentData()
        server = next(
            (item for item in self.radius_servers if item.get("server_id") == server_id), None
        )
        if server is None:
            return
        self.radius_nas_port.setValue(int(server.get("port", 18_120)))
        credential_id = server.get("credential_ref_id")
        index = self.radius_credential_combo.findData(credential_id)
        if index >= 0:
            self.radius_credential_combo.setCurrentIndex(index)
        self.radius_nas_username.setText(str(server.get("username", "alice")))

    def _radius_nas_action_changed(self, *_: object) -> None:
        accounting = self.radius_nas_action.currentData() == "accounting"
        self.radius_nas_password.setEnabled(not accounting)
        self.radius_nas_auth.setEnabled(not accounting)
        self.radius_accounting_event.setEnabled(accounting)
        self.radius_session_id.setEnabled(accounting)

    def _run_radius_nas(self) -> None:
        project_id = self.radius_project.currentData()
        credential_ref_id = self.radius_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 RADIUS 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "destination_port": self.radius_nas_port.value(),
            "credential_ref_id": credential_ref_id,
            "action": self.radius_nas_action.currentData(),
            "username": self.radius_nas_username.text().strip(),
            "password": self.radius_nas_password.text(),
            "auth_method": self.radius_nas_auth.currentData(),
            "accounting_event": self.radius_accounting_event.currentText(),
            "session_id": self.radius_session_id.text().strip(),
            "count": self.radius_nas_count.value(),
            "requests_per_second": self.radius_nas_rate.value(),
            "duplicate_count": self.radius_nas_duplicates.value(),
            "timeout_seconds": self.radius_nas_timeout.value(),
            "seed": self.radius_nas_seed.value(),
            "lab_opt_in": self.radius_nas_lab.isChecked(),
        }
        self._start(
            "RADIUS NAS 요청 실행",
            lambda: self.client.request(
                "POST", "/v1/radius/nas/run", payload=payload, mutation=True
            ),
            self._radius_run_finished,
            self.radius_nas_run_button,
        )

    def _start_radius_peer(self) -> None:
        project_id = self.radius_project.currentData()
        credential_ref_id = self.radius_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 RADIUS 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "port": self.radius_peer_port.value(),
            "credential_ref_id": credential_ref_id,
            "outcome": self.radius_peer_outcome.currentData(),
            "error_cause": self.radius_peer_error_cause.value(),
            "lab_opt_in": self.radius_peer_lab.isChecked(),
        }
        self._start(
            "RADIUS CoA 피어 시작",
            lambda: self.client.request(
                "POST", "/v1/radius/peers/start", payload=payload, mutation=True
            ),
            self._radius_peer_started,
            self.radius_peer_start_button,
        )

    def _radius_peer_started(self, response: CliApiResponse) -> None:
        peer = response.body.get("peer", {})
        self.status_label.setText(
            f"● CoA 피어가 127.0.0.1:{peer.get('port', '-')}에서 시작되었습니다"
        )
        self._load_radius_data()

    def _stop_radius_peer(self) -> None:
        peer_id = self.radius_peer_combo.currentData()
        if not peer_id:
            self._show_error("SELECTION_REQUIRED", "중지할 CoA 피어를 선택하세요.")
            return
        self._start(
            "RADIUS CoA 피어 중지",
            lambda: self.client.request(
                "POST", f"/v1/radius/peers/{peer_id}/stop", payload={}, mutation=True
            ),
            lambda _: self._load_radius_data(),
            self.radius_peer_stop_button,
        )

    def _radius_peer_selected(self, *_: object) -> None:
        peer_id = self.radius_peer_combo.currentData()
        peer = next((item for item in self.radius_peers if item.get("peer_id") == peer_id), None)
        if peer is None:
            self.radius_peer_status.setText("실행 중인 피어가 없습니다.")
            self.radius_coa_ledger_summary.setText("CoA 피어 ledger 0건")
            self.radius_coa_ledger_table.setRowCount(0)
            self.radius_coa_ledger_detail.clear()
            return
        self.radius_coa_port.setValue(int(peer.get("port", 37_990)))
        credential_id = peer.get("credential_ref_id")
        index = self.radius_credential_combo.findData(credential_id)
        if index >= 0:
            self.radius_credential_combo.setCurrentIndex(index)
        stats = peer.get("stats", {})
        stats_text = (
            ", ".join(f"{key}={value}" for key, value in stats.items())
            if isinstance(stats, dict)
            else "-"
        )
        self.radius_peer_status.setText(
            f"RUNNING · 127.0.0.1:{peer.get('port')} · {str(peer.get('outcome')).upper()}\n"
            f"통계: {stats_text}"
        )
        ledger = peer.get("ledger", [])
        entries = ledger if isinstance(ledger, list) else []
        self.radius_coa_ledger_summary.setText(f"CoA 피어 ledger {len(entries)}건")
        self.radius_coa_ledger_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            endpoint = entry.get("client_endpoint", [])
            endpoint_text = (
                ":".join(str(value) for value in endpoint)
                if isinstance(endpoint, list)
                else "-"
            )
            values = (
                entry.get("sequence"),
                entry.get("disposition"),
                endpoint_text,
                entry.get("request_bytes"),
                entry.get("response_bytes"),
            )
            for column, value in enumerate(values):
                self.radius_coa_ledger_table.setItem(
                    row, column, QTableWidgetItem(str(value or "-"))
                )
        if entries:
            self.radius_coa_ledger_table.selectRow(len(entries) - 1)

    def _run_radius_coa(self) -> None:
        project_id = self.radius_project.currentData()
        credential_ref_id = self.radius_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 RADIUS 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "destination_port": self.radius_coa_port.value(),
            "credential_ref_id": credential_ref_id,
            "action": self.radius_coa_action.currentData(),
            "selector_name": self.radius_coa_selector.currentText(),
            "selector_value": self.radius_coa_value.text().strip(),
            "duplicate_count": self.radius_coa_duplicates.value(),
            "replay_count": self.radius_coa_replays.value(),
            "requests_per_second": self.radius_coa_rate.value(),
            "timeout_seconds": self.radius_coa_timeout.value(),
            "seed": self.radius_coa_seed.value(),
            "lab_opt_in": self.radius_coa_lab.isChecked(),
        }
        self._start(
            "RADIUS Dynamic Authorization 실행",
            lambda: self.client.request(
                "POST", "/v1/radius/coa/run", payload=payload, mutation=True
            ),
            self._radius_run_finished,
            self.radius_coa_run_button,
        )

    def _radius_run_finished(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "RADIUS 실행 결과 형식이 올바르지 않습니다.")
            return
        self.radius_last_receipt = receipt
        self.radius_receipt_detail.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self.status_label.setText(
            f"● RADIUS {receipt.get('operation', '작업')} {receipt.get('status', '완료')}"
        )
        self._load_radius_data()
        self._load_receipts()

    def _radius_receipt_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.radius_receipts):
            return
        receipt = self.radius_receipts[row]
        if (
            self.radius_last_receipt is not None
            and self.radius_last_receipt.get("receipt_id") == receipt.get("receipt_id")
        ):
            receipt = self.radius_last_receipt
        self.radius_receipt_detail.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))

    def _radius_aaa_ledger_selected(self, row: int, *_: object) -> None:
        server_id = self.radius_server_combo.currentData()
        server = next(
            (item for item in self.radius_servers if item.get("server_id") == server_id), None
        )
        ledger = server.get("ledger", []) if server else []
        if not isinstance(ledger, list) or not 0 <= row < len(ledger):
            return
        self.radius_aaa_ledger_detail.setPlainText(
            json.dumps(ledger[row], ensure_ascii=False, indent=2)
        )

    def _radius_coa_ledger_selected(self, row: int, *_: object) -> None:
        peer_id = self.radius_peer_combo.currentData()
        peer = next((item for item in self.radius_peers if item.get("peer_id") == peer_id), None)
        ledger = peer.get("ledger", []) if peer else []
        if not isinstance(ledger, list) or not 0 <= row < len(ledger):
            return
        self.radius_coa_ledger_detail.setPlainText(
            json.dumps(ledger[row], ensure_ascii=False, indent=2)
        )

    def _load_tacacs_data(self, *_: object) -> None:
        if not hasattr(self, "tacacs_project"):
            return
        project_id = self.tacacs_project.currentData()
        if not project_id:
            self.tacacs_credentials = []
            self.tacacs_servers = []
            self.tacacs_receipts = []
            self._render_tacacs_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse, CliApiResponse]:
            credentials = self.client.request("GET", "/v1/credentials")
            _require_ok(credentials)
            servers = self.client.request("GET", f"/v1/tacacs/servers?project_id={encoded}")
            _require_ok(servers)
            receipts = self.client.request("GET", f"/v1/tacacs/receipts?project_id={encoded}")
            _require_ok(receipts)
            return credentials, servers, receipts

        self._start("TACACS+ 상태 불러오기", operation, self._tacacs_data_loaded)

    def _tacacs_data_loaded(
        self,
        responses: tuple[CliApiResponse, CliApiResponse, CliApiResponse],
    ) -> None:
        credentials, servers, receipts = responses
        self.tacacs_credentials = [
            item
            for item in credentials.body.get("items", [])
            if isinstance(item, dict) and item.get("kind") == "TACACS_SHARED_SECRET"
        ]
        self.tacacs_servers = [
            item for item in servers.body.get("items", []) if isinstance(item, dict)
        ]
        self.tacacs_receipts = [
            item for item in receipts.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_tacacs_data()
        self.status_label.setText("● TACACS+ 상태를 불러왔습니다")

    def _render_tacacs_data(self) -> None:
        selected_credential = self.tacacs_credential_combo.currentData()
        self.tacacs_credential_combo.blockSignals(True)
        self.tacacs_credential_combo.clear()
        for credential in self.tacacs_credentials:
            self.tacacs_credential_combo.addItem(
                str(credential.get("label", "TACACS+ 공유 비밀")),
                credential.get("credential_id"),
            )
        credential_index = self.tacacs_credential_combo.findData(selected_credential)
        if credential_index >= 0:
            self.tacacs_credential_combo.setCurrentIndex(credential_index)
        self.tacacs_credential_combo.blockSignals(False)
        self.tacacs_credential_combo.setEnabled(bool(self.tacacs_credentials))

        selected_server = self.tacacs_server_combo.currentData()
        selected_generator_server = self.tacacs_generator_server.currentData()
        for combo in (self.tacacs_server_combo, self.tacacs_generator_server):
            combo.blockSignals(True)
            combo.clear()
            for server in self.tacacs_servers:
                combo.addItem(
                    f"127.0.0.1:{server.get('port')} · {server.get('username')}",
                    server.get("server_id"),
                )
            combo.blockSignals(False)
        for combo, previous in (
            (self.tacacs_server_combo, selected_server),
            (self.tacacs_generator_server, selected_generator_server),
        ):
            index = combo.findData(previous)
            if index >= 0:
                combo.setCurrentIndex(index)
            combo.setEnabled(bool(self.tacacs_servers))
        self.tacacs_server_stop_button.setEnabled(bool(self.tacacs_servers))

        self.tacacs_result_summary.setText(f"TACACS+ 실행 기록 {len(self.tacacs_receipts)}건")
        self.tacacs_receipt_table.setRowCount(len(self.tacacs_receipts))
        for row, receipt in enumerate(self.tacacs_receipts):
            ended = int(receipt.get("ended_at_ns", 0))
            timestamp = (
                datetime.fromtimestamp(ended / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if ended
                else "-"
            )
            values = (
                receipt.get("status"),
                receipt.get("operation"),
                receipt.get("endpoint"),
                receipt.get("duration_ms"),
                timestamp,
                "보호됨" if receipt.get("artifact_id") else "없음",
            )
            for column, value in enumerate(values):
                self.tacacs_receipt_table.setItem(
                    row, column, QTableWidgetItem(str(value or "-"))
                )
        if self.tacacs_receipts:
            self.tacacs_receipt_table.selectRow(0)
        else:
            self.tacacs_receipt_detail.clear()

        self._tacacs_server_selected()
        self._tacacs_generator_server_selected()
        self.tacacs_count.setText(
            f"AAA {len(self.tacacs_servers)}개 / 실행 {len(self.tacacs_receipts)}건"
        )

    def _create_tacacs_credential(self) -> None:
        label = self.tacacs_credential_label.text().strip()
        shared_secret = self.tacacs_shared_secret.text()
        if not label or not shared_secret:
            self._show_error("INPUT_REQUIRED", "표시 이름과 TACACS+ 공유 비밀을 입력하세요.")
            return
        payload = {
            "kind": "TACACS_SHARED_SECRET",
            "label": label,
            "shared_secret": shared_secret,
        }
        self._start(
            "TACACS+ 공유 비밀 저장",
            lambda: self.client.request(
                "POST", "/v1/credentials", payload=payload, mutation=True
            ),
            self._tacacs_credential_created,
            self.tacacs_create_credential_button,
        )

    def _tacacs_credential_created(self, response: CliApiResponse) -> None:
        _require_ok(response)
        self.tacacs_shared_secret.clear()
        self.status_label.setText("● TACACS+ 공유 비밀을 DPAPI로 저장했습니다")
        self._load_tacacs_data()

    def _start_tacacs_server(self) -> None:
        project_id = self.tacacs_project.currentData()
        credential_ref_id = self.tacacs_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 저장된 TACACS+ 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "bind_host": self.tacacs_server_bind_host.text().strip(),
            "client_cidr": self.tacacs_server_client_cidr.text().strip(),
            "port": self.tacacs_server_port.value(),
            "credential_ref_id": credential_ref_id,
            "username": self.tacacs_server_username.text().strip(),
            "password": self.tacacs_server_password.text(),
            "otp": self.tacacs_server_otp.text(),
            "authorized_command": self.tacacs_authorized_command.text().strip(),
            "authorized_argument": self.tacacs_authorized_argument.text().strip(),
            "lease_seconds": self.tacacs_server_lease.value(),
            "max_requests_per_second": self.tacacs_server_rate.value(),
            "max_connections": self.tacacs_server_connections.value(),
            "max_sessions_per_connection": self.tacacs_server_sessions.value(),
            "idle_timeout_seconds": self.tacacs_server_idle.value(),
            "response_delay_ms": self.tacacs_server_delay.value(),
            "drop_every_n": self.tacacs_server_drop.value(),
            "disconnect_every_n": self.tacacs_server_disconnect.value(),
            "lab_opt_in": self.tacacs_server_lab.isChecked(),
        }
        self._start(
            "TACACS+ AAA 서버 시작",
            lambda: self.client.request(
                "POST", "/v1/tacacs/servers/start", payload=payload, mutation=True
            ),
            self._tacacs_server_started,
            self.tacacs_server_start_button,
        )

    def _tacacs_server_started(self, response: CliApiResponse) -> None:
        server = response.body.get("server", {})
        self.status_label.setText(
            f"● TACACS+ AAA 서버가 127.0.0.1:{server.get('port', '-')}에서 시작되었습니다"
        )
        self._load_tacacs_data()

    def _stop_tacacs_server(self) -> None:
        server_id = self.tacacs_server_combo.currentData()
        if not server_id:
            self._show_error("SELECTION_REQUIRED", "중지할 TACACS+ AAA 서버를 선택하세요.")
            return
        self._start(
            "TACACS+ AAA 서버 중지",
            lambda: self.client.request(
                "POST", f"/v1/tacacs/servers/{server_id}/stop", payload={}, mutation=True
            ),
            lambda _: self._load_tacacs_data(),
            self.tacacs_server_stop_button,
        )

    def _tacacs_server_selected(self, *_: object) -> None:
        server_id = self.tacacs_server_combo.currentData()
        server = next(
            (item for item in self.tacacs_servers if item.get("server_id") == server_id), None
        )
        if server is None:
            self.tacacs_server_status.setText("실행 중인 TACACS+ AAA 서버가 없습니다.")
            self.tacacs_ledger_summary.setText("TACACS+ 서버 ledger 0건")
            self.tacacs_ledger_table.setRowCount(0)
            self.tacacs_ledger_detail.clear()
            return
        stats = server.get("stats", {})
        stats_text = (
            ", ".join(f"{key}={value}" for key, value in stats.items())
            if isinstance(stats, dict)
            else "-"
        )
        unsupported = server.get("unsupported_authentication_types", [])
        unsupported_text = ", ".join(str(item).upper() for item in unsupported) or "없음"
        self.tacacs_server_status.setText(
            f"RUNNING · 127.0.0.1:{server.get('port')} · 사용자 {server.get('username')}\n"
            f"통계: {stats_text}\n"
            f"보안: {server.get('protocol_security', '-')} · 미지원 인증: {unsupported_text}"
        )
        ledger = server.get("ledger", [])
        entries = ledger if isinstance(ledger, list) else []
        self.tacacs_ledger_summary.setText(f"TACACS+ 서버 ledger {len(entries)}건")
        self.tacacs_ledger_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            values = (
                entry.get("sequence_id"),
                entry.get("packet_type"),
                entry.get("disposition"),
                entry.get("decision"),
                entry.get("session_id"),
                f"{entry.get('action', '-')} / {entry.get('state', '-')}",
            )
            for column, value in enumerate(values):
                self.tacacs_ledger_table.setItem(
                    row, column, QTableWidgetItem(str(value or "-"))
                )
        if entries:
            self.tacacs_ledger_table.selectRow(len(entries) - 1)

    def _tacacs_generator_server_selected(self, *_: object) -> None:
        server_id = self.tacacs_generator_server.currentData()
        server = next(
            (item for item in self.tacacs_servers if item.get("server_id") == server_id), None
        )
        if server is None:
            return
        self.tacacs_generator_port.setValue(int(server.get("port", 49)))
        credential_id = server.get("credential_ref_id")
        index = self.tacacs_credential_combo.findData(credential_id)
        if index >= 0:
            self.tacacs_credential_combo.setCurrentIndex(index)
        self.tacacs_generator_username.setText(str(server.get("username", "alice")))

    def _tacacs_action_changed(self, *_: object) -> None:
        action = self.tacacs_action.currentData()
        authentication = action == "authentication"
        authorization = action == "authorization"
        accounting = action == "accounting"
        self.tacacs_auth_type.setEnabled(authentication)
        self.tacacs_generator_password.setEnabled(authentication)
        self.tacacs_generator_otp.setEnabled(authentication)
        self.tacacs_generator_argument.setEnabled(authorization)
        self.tacacs_accounting_event.setEnabled(accounting)
        self.tacacs_task_id.setEnabled(accounting)

    def _run_tacacs_generator(self) -> None:
        project_id = self.tacacs_project.currentData()
        credential_ref_id = self.tacacs_credential_combo.currentData()
        if not project_id or not credential_ref_id:
            self._show_error("INPUT_REQUIRED", "프로젝트와 TACACS+ 공유 비밀을 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "destination_port": self.tacacs_generator_port.value(),
            "credential_ref_id": credential_ref_id,
            "action": self.tacacs_action.currentData(),
            "username": self.tacacs_generator_username.text().strip(),
            "password": self.tacacs_generator_password.text(),
            "otp": self.tacacs_generator_otp.text(),
            "auth_type": self.tacacs_auth_type.currentData(),
            "command": self.tacacs_generator_command.text().strip(),
            "command_argument": self.tacacs_generator_argument.text().strip(),
            "accounting_event": self.tacacs_accounting_event.currentText(),
            "task_id": self.tacacs_task_id.text().strip(),
            "count": self.tacacs_generator_count.value(),
            "sessions_per_second": self.tacacs_generator_rate.value(),
            "timeout_seconds": self.tacacs_generator_timeout.value(),
            "seed": self.tacacs_generator_seed.value(),
            "single_connection": self.tacacs_single_connection.isChecked(),
            "lab_opt_in": self.tacacs_generator_lab.isChecked(),
        }
        self._start(
            "TACACS+ AAA 세션 실행",
            lambda: self.client.request(
                "POST", "/v1/tacacs/generator/run", payload=payload, mutation=True
            ),
            self._tacacs_run_finished,
            self.tacacs_generator_run_button,
        )

    def _tacacs_run_finished(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "TACACS+ 실행 결과 형식이 올바르지 않습니다.")
            return
        self.tacacs_last_receipt = receipt
        self.tacacs_receipt_detail.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self.status_label.setText(
            f"● TACACS+ {receipt.get('operation', '작업')} {receipt.get('status', '완료')}"
        )
        self._load_tacacs_data()
        self._load_receipts()

    def _tacacs_receipt_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.tacacs_receipts):
            return
        receipt = self.tacacs_receipts[row]
        if (
            self.tacacs_last_receipt is not None
            and self.tacacs_last_receipt.get("receipt_id") == receipt.get("receipt_id")
        ):
            receipt = self.tacacs_last_receipt
        self.tacacs_receipt_detail.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))

    def _tacacs_ledger_selected(self, row: int, *_: object) -> None:
        server_id = self.tacacs_server_combo.currentData()
        server = next(
            (item for item in self.tacacs_servers if item.get("server_id") == server_id), None
        )
        ledger = server.get("ledger", []) if server else []
        if not isinstance(ledger, list) or not 0 <= row < len(ledger):
            return
        self.tacacs_ledger_detail.setPlainText(
            json.dumps(ledger[row], ensure_ascii=False, indent=2)
        )

    def _nms_project_changed(self, *_: object) -> None:
        self.nms_inventory_cursor = None
        self.nms_alarm_cursor = None
        self.nms_timeline_cursor = None
        self._load_nms_data()

    def _load_nms_data(self, *_: object) -> None:
        if not hasattr(self, "nms_project"):
            return
        project_id = self.nms_project.currentData()
        self.nms_inventory_cursor = None
        self.nms_alarm_cursor = None
        self.nms_timeline_cursor = None
        if not project_id:
            self.nms_inventory_items = []
            self.nms_capability_profiles = []
            self.nms_status_views = []
            self.nms_status_snapshot = None
            self.nms_alarms = []
            self.nms_timeline_items = []
            self._render_nms_inventory({}, append=False)
            self._render_nms_status(None)
            self._render_nms_alarms({}, append=False)
            self._render_nms_timeline({}, append=False)
            return
        inventory_path = self._nms_inventory_path(str(project_id))
        alarm_path = self._nms_alarm_path(str(project_id))
        timeline_path = self._nms_timeline_path(str(project_id))
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[
            CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse
        ]:
            inventory = self.client.request("GET", inventory_path)
            _require_ok(inventory)
            status = self.client.request("GET", f"/v1/projects/{encoded}/status")
            if status.status == 404 and _api_error_code(status) == "NMS_STATUS_NOT_FOUND":
                status = CliApiResponse(200, {"status": None}, {})
            _require_ok(status)
            alarms = self.client.request("GET", alarm_path)
            _require_ok(alarms)
            timeline = self.client.request("GET", timeline_path)
            _require_ok(timeline)
            return inventory, status, alarms, timeline

        self._start("NMS 데이터 불러오기", operation, self._nms_data_loaded)

    def _nms_data_loaded(
        self,
        responses: tuple[CliApiResponse, CliApiResponse, CliApiResponse, CliApiResponse],
    ) -> None:
        inventory, status, alarms, timeline = responses
        self._render_nms_inventory(inventory.body, append=False)
        snapshot = status.body.get("status")
        self._render_nms_status(snapshot if isinstance(snapshot, dict) else None)
        self._render_nms_alarms(alarms.body, append=False)
        self._render_nms_timeline(timeline.body, append=False)
        self.status_label.setText("● NMS snapshot을 불러왔습니다")

    def _nms_inventory_path(self, project_id: str, *, cursor: str | None = None) -> str:
        fields = ["device"]
        if self.nms_inventory_endpoints.isChecked():
            fields.append("endpoints")
        if self.nms_inventory_profiles.isChecked():
            fields.append("profiles")
        if self.nms_inventory_capabilities.isChecked():
            fields.append("capabilities")
        parameters = [f"field={quote(field, safe='')}" for field in fields]
        search = self.nms_inventory_search.text().strip()
        if search:
            parameters.append(f"search={quote(search, safe='')}")
        parameters.append("limit=200")
        if cursor:
            parameters.append(f"cursor={quote(cursor, safe='')}")
        return f"/v1/projects/{quote(project_id, safe='')}/inventory?{'&'.join(parameters)}"

    def _search_nms_inventory(self, *_: object) -> None:
        self.nms_inventory_cursor = None
        project_id = self.nms_project.currentData()
        if not project_id:
            return
        self._start(
            "NMS Inventory 검색",
            lambda: self.client.request("GET", self._nms_inventory_path(str(project_id))),
            lambda response: self._render_nms_inventory(response.body, append=False),
        )

    def _reset_nms_inventory_search(self) -> None:
        self.nms_inventory_search.clear()
        self._search_nms_inventory()

    def _next_nms_inventory_page(self) -> None:
        project_id = self.nms_project.currentData()
        cursor = self.nms_inventory_cursor
        if not project_id or not cursor:
            return
        self._start(
            "NMS Inventory 다음 페이지",
            lambda: self.client.request(
                "GET", self._nms_inventory_path(str(project_id), cursor=cursor)
            ),
            lambda response: self._render_nms_inventory(response.body, append=True),
            self.nms_inventory_next_button,
        )

    def _render_nms_inventory(self, payload: Mapping[str, Any], *, append: bool) -> None:
        items = [item for item in payload.get("items", []) if isinstance(item, dict)]
        if append:
            self.nms_inventory_items.extend(items)
        else:
            self.nms_inventory_items = items
        profiles = payload.get("capability_profiles", [])
        if isinstance(profiles, list):
            self.nms_capability_profiles = [item for item in profiles if isinstance(item, dict)]
        self.nms_inventory_cursor = _optional_string(payload.get("next_cursor"))
        self.nms_inventory_next_button.setEnabled(self.nms_inventory_cursor is not None)
        total = int(payload.get("total_matched_devices", len(self.nms_inventory_items)))
        snapshot = str(payload.get("source_snapshot_sha256") or "-")
        self.nms_inventory_summary.setText(
            f"Inventory snapshot {len(self.nms_inventory_items)}/{total}개 · hash {snapshot[:12]}"
        )
        actions = payload.get("bulk_action_ids", [])
        action_items = [str(item) for item in actions] if isinstance(actions, list) else []
        self.nms_inventory_actions.setText(
            "안전 bulk action: " + (", ".join(action_items) if action_items else "없음")
        )
        self.nms_inventory_table.setRowCount(len(self.nms_inventory_items))
        for row, item in enumerate(self.nms_inventory_items):
            device = item.get("device", {})
            device = device if isinstance(device, dict) else {}
            endpoints = item.get("endpoints", [])
            endpoint_items = endpoints if isinstance(endpoints, list) else []
            values = (
                device.get("name") or item.get("id"),
                device.get("mgmt_host"),
                device.get("vendor"),
                device.get("product"),
                len(endpoint_items),
                ", ".join(str(tag) for tag in device.get("tags", []))
                if isinstance(device.get("tags"), list)
                else device.get("tags_json"),
            )
            for column, value in enumerate(values):
                self.nms_inventory_table.setItem(
                    row, column, QTableWidgetItem(str(value if value not in (None, "") else "-"))
                )
        if self.nms_inventory_items:
            self.nms_inventory_table.selectRow(0)
        else:
            self.nms_inventory_detail.clear()
        self._update_nms_count()

    def _nms_inventory_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.nms_inventory_items):
            return
        detail = {
            "snapshot": self.nms_inventory_items[row],
            "capability_profiles": self.nms_capability_profiles,
        }
        self.nms_inventory_detail.setPlainText(json.dumps(detail, ensure_ascii=False, indent=2))

    def _refresh_nms_status(self) -> None:
        project_id = self.nms_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "NMS 프로젝트를 선택하세요.")
            return
        payload = {
            "project_id": project_id,
            "stale_after_seconds": self.nms_stale_seconds.value(),
        }
        self._start(
            "NMS 상태 snapshot 생성",
            lambda: self.client.request(
                "POST", "/v1/nms/status/refresh", payload=payload, mutation=True
            ),
            self._nms_status_refreshed,
            self.nms_status_refresh_button,
        )

    def _nms_status_refreshed(self, response: CliApiResponse) -> None:
        refresh = response.body.get("refresh", {})
        self.status_label.setText(
            f"● NMS 상태 snapshot 완료 · sample {refresh.get('sample_count', 0)}개"
        )
        self._load_nms_data()

    def _render_nms_status(self, snapshot: dict[str, Any] | None) -> None:
        self.nms_status_snapshot = snapshot
        self.nms_status_views = (
            [item for item in snapshot.get("views", []) if isinstance(item, dict)]
            if snapshot is not None
            else []
        )
        if snapshot is None:
            self.nms_status_summary.setText(
                "상태 snapshot이 없습니다. 24x7 polling은 V1에서 꺼져 있습니다."
            )
        else:
            self.nms_status_summary.setText(
                f"Lease {snapshot.get('lease_id', '-')} · {snapshot.get('stop_reason', '-')} · "
                f"KPI {len(self.nms_status_views)}개 · 24x7 off"
            )
        self.nms_status_table.setRowCount(len(self.nms_status_views))
        for row, view in enumerate(self.nms_status_views):
            observed = _timestamp_ns(view.get("last_observed_at_ns"))
            value = view.get("normalized_value")
            if value == "1":
                value = "통과"
            elif value == "0":
                value = "실패"
            values = (
                str(view.get("state", "-")).upper(),
                self._nms_device_name(view.get("device_id")),
                view.get("kpi_id"),
                value,
                view.get("source_id"),
                observed,
                view.get("stale_reason"),
            )
            for column, item in enumerate(values):
                self.nms_status_table.setItem(row, column, QTableWidgetItem(str(item or "-")))
        if self.nms_status_views:
            self.nms_status_table.selectRow(0)
        else:
            self.nms_status_detail.clear()
        self._update_nms_count()

    def _nms_status_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.nms_status_views) or self.nms_status_snapshot is None:
            return
        view = self.nms_status_views[row]
        series_id = view.get("series_id")
        detail = {
            "view": view,
            "series": [
                item
                for item in self.nms_status_snapshot.get("series", [])
                if isinstance(item, dict) and item.get("series_id") == series_id
            ],
            "samples": [
                item
                for item in self.nms_status_snapshot.get("samples", [])
                if isinstance(item, dict) and item.get("series_id") == series_id
            ],
            "attempts": [
                item
                for item in self.nms_status_snapshot.get("attempts", [])
                if isinstance(item, dict) and item.get("device_id") == view.get("device_id")
            ],
            "audits": self.nms_status_snapshot.get("audits", []),
        }
        self.nms_status_detail.setPlainText(json.dumps(detail, ensure_ascii=False, indent=2))

    def _nms_alarm_path(self, project_id: str, *, cursor: str | None = None) -> str:
        parameters = ["limit=200"]
        state = self.nms_alarm_state.currentData()
        severity = self.nms_alarm_severity.currentData()
        stale = self.nms_alarm_stale.currentData()
        if state:
            parameters.append(f"state={quote(str(state), safe='')}")
        if severity:
            parameters.append(f"severity={quote(str(severity), safe='')}")
        if stale:
            parameters.append(f"stale={stale}")
        if cursor:
            parameters.append(f"cursor={quote(cursor, safe='')}")
        return f"/v1/projects/{quote(project_id, safe='')}/alarms?{'&'.join(parameters)}"

    def _load_nms_alarms(self, *_: object) -> None:
        project_id = self.nms_project.currentData()
        if not project_id:
            return
        self.nms_alarm_cursor = None
        self._start(
            "NMS 알람 불러오기",
            lambda: self.client.request("GET", self._nms_alarm_path(str(project_id))),
            lambda response: self._render_nms_alarms(response.body, append=False),
        )

    def _next_nms_alarm_page(self) -> None:
        project_id = self.nms_project.currentData()
        cursor = self.nms_alarm_cursor
        if not project_id or not cursor:
            return
        self._start(
            "NMS 알람 다음 페이지",
            lambda: self.client.request(
                "GET", self._nms_alarm_path(str(project_id), cursor=cursor)
            ),
            lambda response: self._render_nms_alarms(response.body, append=True),
            self.nms_alarm_next_button,
        )

    def _sync_nms_alarms(self) -> None:
        project_id = self.nms_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "NMS 프로젝트를 선택하세요.")
            return
        payload = {"project_id": project_id, "limit": self.nms_alarm_sync_limit.value()}
        self._start(
            "Syslog 알람 동기화",
            lambda: self.client.request(
                "POST", "/v1/nms/alarms/sync", payload=payload, mutation=True
            ),
            self._nms_alarms_synced,
            self.nms_alarm_sync_button,
        )

    def _nms_alarms_synced(self, response: CliApiResponse) -> None:
        sync = response.body.get("sync", {})
        self.status_label.setText(
            f"● Syslog 알람 동기화 · matched {sync.get('matched_event_count', 0)}건"
        )
        self._load_nms_data()

    def _render_nms_alarms(self, payload: Mapping[str, Any], *, append: bool) -> None:
        items = [item for item in payload.get("items", []) if isinstance(item, dict)]
        if append:
            self.nms_alarms.extend(items)
        else:
            self.nms_alarms = items
        self.nms_alarm_cursor = _optional_string(payload.get("next_cursor"))
        self.nms_alarm_next_button.setEnabled(self.nms_alarm_cursor is not None)
        total = int(payload.get("total_matched_alarms", len(self.nms_alarms)))
        self.nms_alarm_summary.setText(
            f"알람 {len(self.nms_alarms)}/{total}건 · acknowledge/assignment 기능 없음"
        )
        self.nms_alarm_table.setRowCount(len(self.nms_alarms))
        for row, alarm in enumerate(self.nms_alarms):
            values = (
                str(alarm.get("severity", "-")).upper(),
                str(alarm.get("state", "-")).upper(),
                self._nms_device_name(alarm.get("device_id")),
                alarm.get("alarm_code"),
                alarm.get("object_key"),
                alarm.get("count"),
                _timestamp_ns(alarm.get("last_received_at_ns")),
                "예" if alarm.get("stale") else "아니요",
            )
            for column, item in enumerate(values):
                self.nms_alarm_table.setItem(row, column, QTableWidgetItem(str(item or "-")))
        if self.nms_alarms:
            self.nms_alarm_table.selectRow(0)
        else:
            self.nms_alarm_detail.clear()
        self._update_nms_count()

    def _nms_alarm_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.nms_alarms):
            return
        self.nms_alarm_detail.setPlainText(
            json.dumps(self.nms_alarms[row], ensure_ascii=False, indent=2)
        )

    def _nms_timeline_path(self, project_id: str, *, cursor: str | None = None) -> str:
        parameters = ["limit=200"]
        kind = self.nms_timeline_kind.currentData()
        if kind:
            parameters.append(f"kind={quote(str(kind), safe='')}")
        if cursor:
            parameters.append(f"cursor={quote(cursor, safe='')}")
        return f"/v1/projects/{quote(project_id, safe='')}/timeline?{'&'.join(parameters)}"

    def _reset_nms_timeline(self) -> None:
        project_id = self.nms_project.currentData()
        if not project_id:
            return
        self.nms_timeline_cursor = None
        self._start(
            "NMS 타임라인 불러오기",
            lambda: self.client.request("GET", self._nms_timeline_path(str(project_id))),
            lambda response: self._render_nms_timeline(response.body, append=False),
        )

    def _next_nms_timeline_page(self) -> None:
        project_id = self.nms_project.currentData()
        cursor = self.nms_timeline_cursor
        if not project_id or not cursor:
            return
        self._start(
            "NMS 타임라인 다음 페이지",
            lambda: self.client.request(
                "GET", self._nms_timeline_path(str(project_id), cursor=cursor)
            ),
            lambda response: self._render_nms_timeline(response.body, append=True),
            self.nms_timeline_next_button,
        )

    def _render_nms_timeline(self, payload: Mapping[str, Any], *, append: bool) -> None:
        items = [item for item in payload.get("items", []) if isinstance(item, dict)]
        if append:
            self.nms_timeline_items.extend(items)
        else:
            self.nms_timeline_items = items
        self.nms_timeline_cursor = _optional_string(payload.get("next_cursor"))
        self.nms_timeline_next_button.setEnabled(self.nms_timeline_cursor is not None)
        total = int(payload.get("total_matched_events", len(self.nms_timeline_items)))
        self.nms_timeline_summary.setText(
            f"타임라인 {len(self.nms_timeline_items)}/{total}건 · cross-epoch uncertainty 보존"
        )
        self.nms_timeline_table.setRowCount(len(self.nms_timeline_items))
        for row, item in enumerate(self.nms_timeline_items):
            clock = item.get("clock", {})
            clock = clock if isinstance(clock, dict) else {}
            links = item.get("links", [])
            link_items = links if isinstance(links, list) else []
            scope = item.get("device_id") or item.get("collector_id") or item.get("run_id")
            values = (
                item.get("kind"),
                item.get("event_code"),
                self._nms_device_name(scope) if item.get("device_id") else scope,
                _timestamp_ns(clock.get("received_at_utc_ns")),
                item.get("order_from_previous"),
                "예" if item.get("order_uncertain") else "아니요",
                ", ".join(
                    str(link.get("kind", "-"))
                    for link in link_items
                    if isinstance(link, dict)
                ),
            )
            for column, value in enumerate(values):
                self.nms_timeline_table.setItem(row, column, QTableWidgetItem(str(value or "-")))
        if self.nms_timeline_items:
            self.nms_timeline_table.selectRow(0)
        else:
            self.nms_timeline_detail.clear()

    def _nms_timeline_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.nms_timeline_items):
            return
        self.nms_timeline_detail.setPlainText(
            json.dumps(self.nms_timeline_items[row], ensure_ascii=False, indent=2)
        )

    def _nms_device_name(self, device_id: object) -> str:
        for item in self.nms_inventory_items:
            if item.get("id") != device_id:
                continue
            device = item.get("device", {})
            if isinstance(device, dict):
                return str(device.get("name") or device_id or "-")
        return str(device_id or "-")

    def _update_nms_count(self) -> None:
        self.nms_count.setText(
            f"장비 {len(self.nms_inventory_items)}개 / KPI {len(self.nms_status_views)}개 / "
            f"알람 {len(self.nms_alarms)}건"
        )

    def _project_changed(self) -> None:
        for project_id in {
            self.netconf_project.currentData(),
            self.cli_project.currentData(),
            self.snmp_project.currentData(),
        }:
            self._load_project_devices(project_id)
        netconf_project_id = self.netconf_project.currentData()
        if not netconf_project_id:
            self.targets = []
            self.target_combo.clear()
            self.target_count.setText("0개")
        else:
            self.targets = []
            encoded = quote(str(netconf_project_id), safe="")
            self._start(
                "NETCONF 대상 불러오기",
                lambda: self.client.request("GET", f"/v1/netconf/targets?project_id={encoded}"),
                self._targets_loaded,
            )
        self._load_netconf_notification_data()
        cli_project_id = self.cli_project.currentData()
        if not cli_project_id:
            self.cli_targets = []
            self.cli_target_combo.clear()
            self.cli_target_count.setText("0개")
        else:
            self.cli_targets = []
            encoded = quote(str(cli_project_id), safe="")
            self._start(
                "CLI 대상 불러오기",
                lambda: self.client.request("GET", f"/v1/cli/targets?project_id={encoded}"),
                self._cli_targets_loaded,
            )
        snmp_project_id = self.snmp_project.currentData()
        if not snmp_project_id:
            self.snmp_targets = []
            self.snmp_target_combo.clear()
            self.snmp_target_count.setText("0개")
        else:
            self.snmp_targets = []
            encoded = quote(str(snmp_project_id), safe="")
            self._start(
                "SNMP 대상 불러오기",
                lambda: self.client.request("GET", f"/v1/snmp/targets?project_id={encoded}"),
                self._snmp_targets_loaded,
            )
        self._load_snmp_notification_data()
        self._load_snmp_agents()
        self._load_snmp_mib_imports()
        self._load_syslog_data()
        self._load_file_transfer_data()
        self._load_flow_data()
        self._load_ntp_data()
        self._load_radius_data()
        self._load_tacacs_data()
        self._load_nms_data()
        self._load_receipts()

    def _load_syslog_data(self, *_: object) -> None:
        if not hasattr(self, "syslog_project"):
            return
        project_id = self.syslog_project.currentData()
        self._ensure_syslog_live_project(str(project_id) if project_id else None)
        if not project_id:
            self.syslog_listeners = []
            self.syslog_events = []
            self._render_syslog_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            listeners = self.client.request("GET", f"/v1/syslog/listeners?project_id={encoded}")
            _require_ok(listeners)
            events = self.client.request("GET", f"/v1/syslog/events?project_id={encoded}&limit=200")
            _require_ok(events)
            return listeners, events

        self._start("Syslog 상태 불러오기", operation, self._syslog_data_loaded)

    def _syslog_project_changed(self, *_: object) -> None:
        project_id = self.syslog_project.currentData()
        self._ensure_syslog_live_project(str(project_id) if project_id else None)
        self._load_syslog_data()

    def _ensure_syslog_live_project(self, project_id: str | None) -> None:
        if project_id == self.syslog_live_project_id:
            if project_id and not self.syslog_live_timer.isActive():
                self.syslog_live_timer.start()
            return
        self.syslog_live_epoch += 1
        self.syslog_live_project_id = project_id
        self.syslog_live_after_id = None
        self.syslog_live_sequence = 0
        self.syslog_live_listener_stats.clear()
        self.syslog_live_viewer.reset(source_state=ViewerSourceState.STOPPED)
        if project_id:
            self.syslog_live_timer.start()
            QTimer.singleShot(0, self._poll_syslog_live_viewer)
        else:
            self.syslog_live_timer.stop()

    def _poll_syslog_live_viewer(self) -> None:
        project_id = self.syslog_live_project_id
        if not project_id or self.syslog_live_inflight or self.portability_runtime_closed:
            return
        epoch = self.syslog_live_epoch
        after_id = self.syslog_live_after_id
        encoded = quote(project_id, safe="")
        event_path = f"/v1/syslog/events?project_id={encoded}&limit=200"
        if after_id:
            event_path += f"&after_id={quote(after_id, safe='')}"
        self.syslog_live_inflight = True

        def operation() -> dict[str, object]:
            listeners = self.client.request(
                "GET", f"/v1/syslog/listeners?project_id={encoded}"
            )
            _require_ok(listeners)
            events = self.client.request("GET", event_path)
            _require_ok(events)
            return {
                "epoch": epoch,
                "project_id": project_id,
                "listeners": listeners.body.get("items", []),
                "events": events.body.get("items", []),
            }

        self._start(
            "Syslog 실시간 Viewer 갱신",
            operation,
            self._syslog_live_loaded,
            announce=False,
            failure=lambda code, message: self._syslog_live_failed(
                epoch, project_id, code, message
            ),
        )

    def _syslog_live_loaded(self, payload: Mapping[str, object]) -> None:
        self.syslog_live_inflight = False
        if (
            payload.get("epoch") != self.syslog_live_epoch
            or payload.get("project_id") != self.syslog_live_project_id
        ):
            return
        listeners = tuple(
            item for item in payload.get("listeners", []) if isinstance(item, dict)
        )
        events = sorted(
            (item for item in payload.get("events", []) if isinstance(item, dict)),
            key=lambda item: str(item.get("observation_id", "")),
        )
        rows: list[ViewerRow] = []
        for event in events:
            observation_id = str(event.get("observation_id", ""))
            if not observation_id:
                continue
            self.syslog_live_sequence += 1
            source = str(event.get("source_host") or event.get("hostname") or "unknown")
            source_port = event.get("source_port")
            if source_port not in {None, "", 0, "0"}:
                source = f"{source}:{source_port}"
            rows.append(
                ViewerRow(
                    sequence=self.syslog_live_sequence,
                    received_at_ns=int(event.get("received_at_ns", 0) or 0),
                    source=source.strip() or "unknown",
                    message=str(event.get("message") or ""),
                )
            )
            self.syslog_live_after_id = observation_id

        received_delta = 0
        dropped_delta = 0
        current_stats: dict[str, tuple[int, int]] = {}
        for listener in listeners:
            listener_id = str(listener.get("listener_id", ""))
            stats = listener.get("stats", {})
            if not listener_id or not isinstance(stats, dict):
                continue
            received = int(stats.get("datagrams_received", stats.get("frames_received", 0)) or 0)
            dropped = int(stats.get("result_notifications_dropped", 0) or 0) + int(
                stats.get("source_policy_rejections", 0) or 0
            )
            previous_received, previous_dropped = self.syslog_live_listener_stats.get(
                listener_id, (0, 0)
            )
            received_delta += max(0, received - previous_received)
            dropped_delta += max(0, dropped - previous_dropped)
            current_stats[listener_id] = (received, dropped)
        self.syslog_live_listener_stats = current_stats

        snapshot = self.syslog_live_viewer.snapshot
        stored_delta = len(rows)
        next_storage_count = snapshot.storage_committed_count + stored_delta
        self.syslog_live_viewer.ingest(
            tuple(rows),
            collector_received_count=max(
                snapshot.collector_received_count + received_delta,
                next_storage_count,
            ),
            storage_committed_count=next_storage_count,
            dropped_count=snapshot.dropped_count + dropped_delta,
        )
        self.syslog_live_viewer.set_source_state(
            ViewerSourceState.LIVE if listeners else ViewerSourceState.STOPPED
        )

    def _syslog_live_failed(
        self, epoch: int, project_id: str, code: str, message: str
    ) -> None:
        self.syslog_live_inflight = False
        if epoch != self.syslog_live_epoch or project_id != self.syslog_live_project_id:
            return
        self.syslog_live_viewer.set_source_state(ViewerSourceState.DISCONNECTED)
        self.status_label.setText(f"! {code}: Syslog Viewer 갱신 실패, {message}")

    def _syslog_data_loaded(self, responses: tuple[CliApiResponse, CliApiResponse]) -> None:
        listeners, events = responses
        self.syslog_listeners = [
            item for item in listeners.body.get("items", []) if isinstance(item, dict)
        ]
        self.syslog_events = [
            item for item in events.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_syslog_data()

    def _render_syslog_data(self) -> None:
        current_listener = self.syslog_listener_combo.currentData()
        current_generator = self.syslog_generator_listener.currentData()
        self.syslog_listener_combo.blockSignals(True)
        self.syslog_listener_combo.clear()
        self.syslog_generator_listener.blockSignals(True)
        self.syslog_generator_listener.clear()
        generator_listeners: list[dict[str, Any]] = []
        for listener in self.syslog_listeners:
            label = (
                f"{str(listener.get('transport', '')).upper()} · "
                f"{listener.get('host')}:{listener.get('port')} · {listener.get('framing')}"
            )
            self.syslog_listener_combo.addItem(label, listener.get("listener_id"))
            generator_listeners.append(listener)
            self.syslog_generator_listener.addItem(label, listener.get("listener_id"))
        if not generator_listeners:
            self.syslog_generator_listener.addItem("실행 중인 수신기 없음", None)
        self.syslog_listener_combo.blockSignals(False)
        self.syslog_generator_listener.blockSignals(False)
        listener_index = self.syslog_listener_combo.findData(current_listener)
        if listener_index >= 0:
            self.syslog_listener_combo.setCurrentIndex(listener_index)
        generator_index = self.syslog_generator_listener.findData(current_generator)
        if generator_index >= 0:
            self.syslog_generator_listener.setCurrentIndex(generator_index)
        self.syslog_listener_combo.setEnabled(bool(self.syslog_listeners))
        self.syslog_generator_listener.setEnabled(bool(generator_listeners))
        self.syslog_stop_button.setEnabled(bool(self.syslog_listeners))
        self.syslog_generate_button.setEnabled(bool(generator_listeners))
        self._syslog_listener_selection_changed()
        self.syslog_count.setText(
            f"수신기 {len(self.syslog_listeners)}개 / 이벤트 {len(self.syslog_events)}건"
        )
        self.syslog_event_summary.setText(f"수신 이벤트 {len(self.syslog_events)}건")
        self.syslog_event_table.setRowCount(len(self.syslog_events))
        for row, event in enumerate(self.syslog_events):
            received = int(event.get("received_at_ns", 0) or 0)
            timestamp = (
                datetime.fromtimestamp(received / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if received
                else "-"
            )
            issues = event.get("issues", [])
            values = (
                timestamp,
                event.get("severity"),
                event.get("hostname") or event.get("source_host"),
                event.get("app_name"),
                event.get("format"),
                event.get("message"),
                len(issues) if isinstance(issues, list) else 0,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value if value is not None else "-"))
                item.setData(Qt.ItemDataRole.UserRole, event.get("event_id"))
                self.syslog_event_table.setItem(row, column, item)

    def _syslog_transport_changed(self, *_: object) -> None:
        is_tls = self.syslog_transport.currentText() == "tls"
        self.syslog_framing.setEnabled(self.syslog_transport.currentText() != "udp")
        for widget in self.syslog_tls_listener_fields:
            widget.setEnabled(is_tls)

    def _syslog_bind_scope_changed(self, *_: object) -> None:
        host = self.syslog_bind_host.text().strip()
        cidrs = tuple(
            item.strip()
            for item in self.syslog_allowed_sources.text().split(",")
            if item.strip()
        )
        try:
            address = ipaddress.ip_address(host)
            external = not address.is_loopback
            wildcard = address.is_unspecified
        except ValueError:
            external = host != "127.0.0.1"
            wildcard = host == "0.0.0.0"
        for cidr in cidrs:
            try:
                source_network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            wildcard = wildcard or (
                isinstance(source_network, ipaddress.IPv4Network)
                and source_network.prefixlen == 0
            )
        self.syslog_external_opt_in.setEnabled(external)
        if not external:
            self.syslog_external_opt_in.setChecked(False)
        self.syslog_wildcard_opt_in.setEnabled(wildcard)
        if not wildcard:
            self.syslog_wildcard_opt_in.setChecked(False)
        self.syslog_start_button.setText(
            "외부 수신기 시작" if external else "루프백 수신기 시작"
        )
        if wildcard:
            self.syslog_bind_note.setText(
                "모든 인터페이스 또는 모든 출발지를 포함합니다. Windows 방화벽 범위도 별도로 제한하세요."
            )
        elif external:
            self.syslog_bind_note.setText(
                "선택한 로컬 IP에서 입력한 장비 CIDR만 저장합니다. Windows 방화벽 인바운드 규칙이 필요할 수 있습니다."
            )
        else:
            self.syslog_bind_note.setText(
                "루프백 수신은 로컬 테스트 전용입니다. 외부 수신은 로컬 IP와 장비 CIDR을 입력하세요."
            )

    def _syslog_listener_selection_changed(self, *_: object) -> None:
        listener_id = self.syslog_listener_combo.currentData()
        listener = next(
            (item for item in self.syslog_listeners if item.get("listener_id") == listener_id),
            None,
        )
        if listener is None:
            self.syslog_listener_status.setText("실행 중인 수신기가 없습니다.")
            return
        stats = listener.get("stats", {})
        received = stats.get("datagrams_received", stats.get("frames_received", 0))
        allowed = ", ".join(str(item) for item in listener.get("allowed_source_cidrs", []))
        self.syslog_listener_status.setText(
            f"RUNNING · {str(listener.get('transport', '')).upper()} "
            f"{listener.get('host')}:{listener.get('port')} · 수신 {received} · "
            f"저장 {stats.get('observations_stored', 0)} · "
            f"정책 차단 {stats.get('source_policy_rejections', 0)} · "
            f"오류 {stats.get('ingest_errors', 0)}\n허용 출발지: {allowed or '-'}"
        )

    def _start_syslog_listener(self) -> None:
        project_id = self.syslog_project.currentData()
        if not project_id:
            self._show_error("PROJECT_REQUIRED", "먼저 프로젝트를 생성하고 선택하세요.")
            return
        bind_host = self.syslog_bind_host.text().strip()
        try:
            allowed_source_cidrs = _comma_values(self.syslog_allowed_sources.text())
        except ValueError as cause:
            self._show_error("SYSLOG_SOURCE_ALLOWLIST_INVALID", str(cause))
            return
        try:
            bind_address = ipaddress.ip_address(bind_host)
        except ValueError:
            self._show_error("SYSLOG_BIND_HOST_INVALID", "수신 주소는 정확한 IPv4 주소여야 합니다.")
            return
        if not isinstance(bind_address, ipaddress.IPv4Address):
            self._show_error("SYSLOG_BIND_HOST_INVALID", "현재 수신 주소는 IPv4만 지원합니다.")
            return
        if not allowed_source_cidrs:
            self._show_error(
                "SYSLOG_SOURCE_ALLOWLIST_REQUIRED", "허용 출발지 CIDR을 하나 이상 입력하세요."
            )
            return
        external = not bind_address.is_loopback
        wildcard = bind_address.is_unspecified
        for cidr in allowed_source_cidrs:
            try:
                source_network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            wildcard = wildcard or (
                isinstance(source_network, ipaddress.IPv4Network)
                and source_network.prefixlen == 0
            )
        if external and not self.syslog_external_opt_in.isChecked():
            self._show_error(
                "SYSLOG_EXTERNAL_BIND_OPT_IN_REQUIRED", "외부 장비 Syslog 수신 승인이 필요합니다."
            )
            return
        if wildcard and not self.syslog_wildcard_opt_in.isChecked():
            self._show_error(
                "SYSLOG_WILDCARD_OPT_IN_REQUIRED",
                "모든 인터페이스 또는 모든 출발지 범위에 대한 별도 승인이 필요합니다.",
            )
            return
        payload = {
            "project_id": project_id,
            "transport": self.syslog_transport.currentText(),
            "bind_host": bind_host,
            "port": self.syslog_port.value(),
            "allowed_source_cidrs": list(allowed_source_cidrs),
            "external_bind_opt_in": external,
            "wildcard_opt_in": wildcard,
            "framing": self.syslog_framing.currentText(),
            "certificate_path": self.syslog_server_certificate.text(),
            "private_key_path": self.syslog_server_private_key.text(),
            "trust_store_path": self.syslog_client_trust_store.text(),
            "expected_peer_identity": self.syslog_expected_peer.text(),
            "cipher": self.syslog_cipher.text(),
        }
        self._start(
            "Syslog 수신기 시작",
            lambda: self.client.request(
                "POST", "/v1/syslog/listeners/start", payload=payload, mutation=True
            ),
            lambda _response: self._syslog_operation_finished("수신기가 시작되었습니다."),
            self.syslog_start_button,
        )

    def _stop_syslog_listener(self) -> None:
        listener_id = self.syslog_listener_combo.currentData()
        if not listener_id:
            self._show_error("LISTENER_REQUIRED", "중지할 수신기를 선택하세요.")
            return
        self._start(
            "Syslog 수신기 중지",
            lambda: self.client.request(
                "POST", f"/v1/syslog/listeners/{listener_id}/stop", payload={}, mutation=True
            ),
            lambda _response: self._syslog_operation_finished("수신기가 중지되었습니다."),
            self.syslog_stop_button,
        )

    def _generate_syslog(self) -> None:
        listener_id = self.syslog_generator_listener.currentData()
        mode = self.syslog_generator_mode.currentData()
        if not listener_id:
            self._show_error("LISTENER_REQUIRED", "먼저 Syslog 수신기를 시작하세요.")
            return
        if mode == "semantic-regenerate" and not self.syslog_source_event.text():
            self._show_error("EVENT_REQUIRED", "의미 재생할 이벤트를 오른쪽 표에서 선택하세요.")
            return
        if not self.syslog_lab_opt_in.isChecked():
            self._show_error("LAB_OPT_IN_REQUIRED", "루프백 Lab 전송 동의가 필요합니다.")
            return
        malformed = str(self.syslog_malformed.currentData() or "")
        interval = self.syslog_malformed_every.value()
        if malformed and interval == 0:
            self._show_error("MALFORMED_INTERVAL_REQUIRED", "오류 fixture 적용 간격을 지정하세요.")
            return
        payload = {
            "listener_id": listener_id,
            "replay_mode": mode,
            "source_event_id": self.syslog_source_event.text(),
            "count": self.syslog_generate_count.value(),
            "rate_per_second": self.syslog_generate_rate.value(),
            "seed": self.syslog_generate_seed.value(),
            "malformed_fixture": malformed,
            "malformed_every": interval if malformed else None,
            "lab_opt_in": True,
            "client_certificate_path": self.syslog_client_certificate.text(),
            "client_private_key_path": self.syslog_client_private_key.text(),
            "client_trust_store_path": self.syslog_server_trust_store.text(),
            "tls_server_hostname": self.syslog_tls_server_hostname.text(),
            "cipher": self.syslog_cipher.text(),
        }
        self._start(
            "Syslog 메시지 생성",
            lambda: self.client.request(
                "POST", "/v1/syslog/generate", payload=payload, mutation=True
            ),
            self._syslog_generated,
            self.syslog_generate_button,
        )

    def _syslog_generated(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        self.syslog_event_detail.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self._syslog_operation_finished(
            f"Syslog {receipt.get('operation', '생성')} {receipt.get('status', '완료')}"
        )
        self._load_receipts()

    def _syslog_operation_finished(self, message: str) -> None:
        self.status_label.setText(f"● {message}")
        self._load_syslog_data()

    def _syslog_event_selected(
        self, current_row: int, _current_column: int, _previous_row: int, _previous_column: int
    ) -> None:
        if not 0 <= current_row < len(self.syslog_events):
            return
        event = self.syslog_events[current_row]
        self.syslog_source_event.setText(str(event.get("event_id", "")))
        self.syslog_event_detail.setPlainText(json.dumps(event, ensure_ascii=False, indent=2))

    def _targets_loaded(self, response: CliApiResponse) -> None:
        self.targets = list(response.body.get("items", []))
        self._render_netconf_target_choices()

    def _render_netconf_target_choices(self) -> None:
        current_endpoint = self.target_combo.currentData()
        current_device = self._selected_combo_device_id(self.target_combo)
        self.target_combo.clear()
        for target in self.targets:
            label = f"{target.get('device_name')} ({target.get('host')}:{target.get('port')})"
            self.target_combo.addItem(label, target.get("endpoint_id"))
            self.target_combo.setItemData(
                self.target_combo.count() - 1, target.get("device_id"), _DEVICE_ID_ROLE
            )
        project_id = str(self.netconf_project.currentData() or "")
        devices = self.project_devices.get(project_id, [])
        self._append_unconfigured_devices(
            self.target_combo, self.targets, devices, "NETCONF"
        )
        self.target_count.setText(f"연결 {len(self.targets)}개 / 장비 {len(devices)}개")
        if self.target_combo.count() == 0:
            self.target_combo.addItem("등록된 NETCONF 대상 없음", None)
        self._restore_target_selection(
            self.target_combo, current_endpoint, current_device
        )
        self._select_pending_quick_target("netconf", self.target_combo)

    def _cli_targets_loaded(self, response: CliApiResponse) -> None:
        self.cli_targets = list(response.body.get("items", []))
        self._render_cli_target_choices()

    def _render_cli_target_choices(self) -> None:
        current_endpoint = self.cli_target_combo.currentData()
        current_device = self._selected_combo_device_id(self.cli_target_combo)
        self.cli_target_combo.clear()
        for target in self.cli_targets:
            label = (
                f"{str(target.get('protocol', '')).upper()} · {target.get('device_name')} "
                f"({target.get('host')}:{target.get('port')})"
            )
            self.cli_target_combo.addItem(label, target.get("endpoint_id"))
            self.cli_target_combo.setItemData(
                self.cli_target_combo.count() - 1,
                target.get("device_id"),
                _DEVICE_ID_ROLE,
            )
        project_id = str(self.cli_project.currentData() or "")
        devices = self.project_devices.get(project_id, [])
        self._append_unconfigured_devices(
            self.cli_target_combo, self.cli_targets, devices, "CLI"
        )
        self.cli_target_count.setText(
            f"연결 {len(self.cli_targets)}개 / 장비 {len(devices)}개"
        )
        if self.cli_target_combo.count() == 0:
            self.cli_target_combo.addItem("등록된 CLI 대상 없음", None)
        self._restore_target_selection(
            self.cli_target_combo, current_endpoint, current_device
        )
        self._select_pending_quick_target("cli", self.cli_target_combo)
        self._cli_target_changed()

    def _snmp_targets_loaded(self, response: CliApiResponse) -> None:
        self.snmp_targets = list(response.body.get("items", []))
        self._render_snmp_target_choices()

    def _render_snmp_target_choices(self) -> None:
        current_endpoint = self.snmp_target_combo.currentData()
        current_device = self._selected_combo_device_id(self.snmp_target_combo)
        self.snmp_target_combo.clear()
        for target in self.snmp_targets:
            version = str(target.get("settings", {}).get("version", "v2c")).upper()
            transport = str(target.get("transport", "udp")).upper()
            label = (
                f"{version}/{transport} / {target.get('device_name')} / "
                f"{target.get('host')}:{target.get('port')}"
            )
            self.snmp_target_combo.addItem(label, target.get("endpoint_id"))
            self.snmp_target_combo.setItemData(
                self.snmp_target_combo.count() - 1,
                target.get("device_id"),
                _DEVICE_ID_ROLE,
            )
        project_id = str(self.snmp_project.currentData() or "")
        devices = self.project_devices.get(project_id, [])
        self._append_unconfigured_devices(
            self.snmp_target_combo, self.snmp_targets, devices, "SNMP"
        )
        self.snmp_target_count.setText(
            f"연결 {len(self.snmp_targets)}개 / 장비 {len(devices)}개"
        )
        if self.snmp_target_combo.count() == 0:
            self.snmp_target_combo.addItem("등록된 SNMP 대상 없음", None)
        self._restore_target_selection(
            self.snmp_target_combo, current_endpoint, current_device
        )
        self._select_pending_quick_target("snmp", self.snmp_target_combo)
        self._snmp_target_changed()

    @staticmethod
    def _append_unconfigured_devices(
        combo: QComboBox,
        targets: list[dict[str, Any]],
        devices: list[dict[str, Any]],
        protocol_label: str,
    ) -> None:
        configured = {str(target.get("device_id")) for target in targets}
        for device in devices:
            device_id = str(device.get("id") or "")
            if not device_id or device_id in configured:
                continue
            name = str(device.get("name") or "이름 없음")
            host = str(device.get("mgmt_host") or "주소 없음")
            combo.addItem(
                f"{name} ({host}) · {protocol_label} 연결 설정 필요", None
            )
            combo.setItemData(combo.count() - 1, device_id, _DEVICE_ID_ROLE)

    @staticmethod
    def _restore_target_selection(
        combo: QComboBox, endpoint_id: object, device_id: str | None
    ) -> None:
        if endpoint_id:
            index = combo.findData(endpoint_id)
            if index >= 0:
                combo.setCurrentIndex(index)
                return
        if not device_id:
            return
        for index in range(combo.count()):
            if combo.itemData(index, _DEVICE_ID_ROLE) == device_id:
                combo.setCurrentIndex(index)
                return

    def _select_pending_quick_target(self, category: str, combo: QComboBox) -> None:
        pending = self._pending_quick_target
        if pending is None or pending.get("category") != category:
            return
        index = combo.findData(pending.get("endpoint_id"))
        if index < 0:
            return
        combo.setCurrentIndex(index)
        created_project = pending.get("project_created") == "true"
        self._pending_quick_target = None
        self.status_label.setText(
            "● 로컬 테스트 프로젝트와 대상을 만들고 선택했습니다"
            if created_project
            else "● 대상을 만들고 선택했습니다"
        )

    def _load_snmp_mib_imports(self, *_: object) -> None:
        if not hasattr(self, "snmp_mib_import_combo"):
            return
        project_id = self.snmp_project.currentData()
        if not project_id:
            self.snmp_mib_imports = []
            self._render_snmp_mib_imports()
            return
        encoded = quote(str(project_id), safe="")
        self._start(
            "SNMP MIB import 목록 불러오기",
            lambda: self.client.request(
                "GET", f"/v1/snmp/mib-imports?project_id={encoded}"
            ),
            self._snmp_mib_imports_loaded,
            self.snmp_mib_refresh_button,
        )

    def _snmp_mib_imports_loaded(self, response: CliApiResponse) -> None:
        _require_ok(response)
        self.snmp_mib_imports = [
            item for item in response.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_snmp_mib_imports()

    def _render_snmp_mib_imports(self) -> None:
        current = getattr(self, "_pending_snmp_mib_import_id", None)
        if current is None:
            current = self.snmp_mib_import_combo.currentData()
        self._pending_snmp_mib_import_id = None
        self.snmp_mib_import_combo.blockSignals(True)
        self.snmp_mib_import_combo.clear()
        if not self.snmp_mib_imports:
            self.snmp_mib_import_combo.addItem("승인된 MIB import 없음", None)
        for item in self.snmp_mib_imports:
            label = (
                f"{item.get('module')} / {item.get('revision')} / "
                f"instance {item.get('instance_count', 0)} / "
                f"writable {item.get('writable_count', 0)}"
            )
            self.snmp_mib_import_combo.addItem(label, item.get("import_id"))
        index = self.snmp_mib_import_combo.findData(current)
        if index >= 0:
            self.snmp_mib_import_combo.setCurrentIndex(index)
        self.snmp_mib_import_combo.blockSignals(False)
        self._snmp_mib_import_selected()
        self._update_snmp_agent_start_enabled()

    def _snmp_mib_import_selected(self, *_: object) -> None:
        import_id = self.snmp_mib_import_combo.currentData()
        selected = next(
            (item for item in self.snmp_mib_imports if item.get("import_id") == import_id),
            None,
        )
        if selected is not None and self.snmp_agent_input_mode.currentData() == "mib_import":
            self._show_snmp_raw_payload(selected, "선택한 MIB import 세부 정보입니다.")
        self._update_snmp_agent_start_enabled()

    def _snmp_agent_input_changed(self, *_: object) -> None:
        mode = self.snmp_agent_input_mode.currentData()
        self.snmp_agent_input_stack.setCurrentIndex(1 if mode == "mib_import" else 0)
        self._update_snmp_agent_start_enabled()

    def _clear_snmp_mib_preflight(self, *_: object) -> None:
        self.snmp_mib_preflight = None
        self.snmp_mib_approval.setChecked(False)
        self.snmp_mib_import_button.setEnabled(False)
        self.snmp_mib_preflight_label.setText(
            "Manifest, source와 instance 값을 사전 확인한 뒤 import를 승인하세요."
        )

    def _update_snmp_mib_import_enabled(self, *_: object) -> None:
        preflight = self.snmp_mib_preflight
        self.snmp_mib_import_button.setEnabled(
            preflight is not None
            and preflight.get("endpoint_id") == self.snmp_target_combo.currentData()
            and self.snmp_mib_approval.isChecked()
        )

    def _load_snmp_mib_editor_file(self) -> None:
        tab_index = self.snmp_mib_editor_tabs.currentIndex()
        editors = (
            self.snmp_mib_manifest,
            self.snmp_mib_source,
            self.snmp_mib_instances,
        )
        editor = editors[tab_index]
        file_filter = (
            "JSON 파일 (*.json);;모든 파일 (*)"
            if tab_index in {0, 2}
            else "MIB 텍스트 (*.mib *.txt);;모든 파일 (*)"
        )
        selected, _ = QFileDialog.getOpenFileName(
            self, "SNMP MIB import 입력 파일 선택", "", file_filter
        )
        if not selected:
            return
        try:
            with open(selected, "rb") as stream:
                content = stream.read(4 * 1024 * 1024 + 1)
            if len(content) > 4 * 1024 * 1024:
                raise ValueError("MIB import 입력 파일은 4 MiB 이하여야 합니다.")
            decoded = content.decode("utf-8-sig")
        except (OSError, UnicodeError, ValueError) as error:
            self._show_error("SNMP_MIB_IMPORT_FILE_INVALID", str(error))
            return
        editor.setPlainText(decoded)
        self.status_label.setText("● MIB import 입력 파일을 불러왔습니다")

    def _preflight_snmp_mib_import(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "MIB를 적용할 SNMP Agent endpoint를 선택하세요.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "manifest_json": self.snmp_mib_manifest.toPlainText(),
            "mib_source": self.snmp_mib_source.toPlainText(),
            "instances_json": self.snmp_mib_instances.toPlainText(),
        }
        self._start(
            "SNMP MIB import 사전 확인",
            lambda: self.client.request(
                "POST",
                "/v1/snmp/mib-imports/preflight",
                payload=payload,
                mutation=True,
            ),
            self._snmp_mib_preflight_loaded,
            self.snmp_mib_preflight_button,
        )

    def _snmp_mib_preflight_loaded(self, response: CliApiResponse) -> None:
        _require_ok(response)
        preflight = response.body.get("preflight", {})
        if not isinstance(preflight, dict):
            self._show_error("SNMP_MIB_IMPORT_PREFLIGHT_INVALID", "사전 확인 결과가 없습니다.")
            return
        self.snmp_mib_preflight = preflight
        self.snmp_mib_approval.setChecked(False)
        self.snmp_mib_preflight_label.setText(
            f"{preflight.get('module')} / {preflight.get('revision')} / "
            f"instance {preflight.get('instance_count', 0)} / "
            f"writable {preflight.get('writable_count', 0)} / "
            f"manifest {str(preflight.get('manifest_sha256', ''))[:12]} / "
            f"source {str(preflight.get('mib_source_sha256', ''))[:12]}"
        )
        self._show_snmp_raw_payload(preflight, "MIB import 사전 확인 결과입니다.")
        self._update_snmp_mib_import_enabled()

    def _import_snmp_mib(self) -> None:
        preflight = self.snmp_mib_preflight
        if preflight is None:
            self._show_error("SNMP_MIB_IMPORT_PREFLIGHT_REQUIRED", "먼저 사전 확인을 실행하세요.")
            return
        if not self.snmp_mib_approval.isChecked():
            self._show_error("SNMP_MIB_IMPORT_APPROVAL_REQUIRED", "MIB import를 승인하세요.")
            return
        payload = {
            "endpoint_id": self.snmp_target_combo.currentData(),
            "manifest_json": self.snmp_mib_manifest.toPlainText(),
            "mib_source": self.snmp_mib_source.toPlainText(),
            "instances_json": self.snmp_mib_instances.toPlainText(),
            "approval_binding_hash": preflight.get("approval_binding_hash"),
            "approval_expires_at_ns": preflight.get("approval_expires_at_ns"),
            "approval_confirmed": True,
        }
        self._start(
            "승인된 SNMP MIB import",
            lambda: self.client.request(
                "POST", "/v1/snmp/mib-imports", payload=payload, mutation=True
            ),
            self._snmp_mib_imported,
            self.snmp_mib_import_button,
        )

    def _snmp_mib_imported(self, response: CliApiResponse) -> None:
        _require_ok(response)
        imported = response.body.get("mib_import", {})
        self._pending_snmp_mib_import_id = imported.get("import_id")
        self._show_snmp_raw_payload(imported, "승인된 MIB import 결과입니다.")
        self.status_label.setText("● 승인된 SNMP MIB를 import했습니다")
        self._clear_snmp_mib_preflight()
        self._load_snmp_mib_imports()
        self._load_receipts()

    def _load_snmp_agents(self, *_: object) -> None:
        if not hasattr(self, "snmp_agent_table"):
            return
        project_id = self.snmp_project.currentData()
        if not project_id:
            self.snmp_agents = []
            self._render_snmp_agents()
            return
        encoded = quote(str(project_id), safe="")
        self._start(
            "SNMP Agent 상태 불러오기",
            lambda: self.client.request("GET", f"/v1/snmp/agents?project_id={encoded}"),
            self._snmp_agents_loaded,
            self.snmp_agent_refresh_button,
        )

    def _snmp_agents_loaded(self, response: CliApiResponse) -> None:
        _require_ok(response)
        self.snmp_agents = [
            item for item in response.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_snmp_agents()

    def _render_snmp_agents(self) -> None:
        self.snmp_agent_table.setRowCount(len(self.snmp_agents))
        for row, item in enumerate(self.snmp_agents):
            stats = item.get("stats", {})
            stats = stats if isinstance(stats, dict) else {}
            mib_import = item.get("mib_import")
            input_label = (
                str(mib_import.get("module", "MIB"))
                if isinstance(mib_import, dict)
                else "Fixture JSON"
            )
            values = (
                item.get("state", "-"),
                item.get("version", "-"),
                input_label,
                f"{item.get('host', '-')}:{item.get('port', '-')}",
                stats.get("datagrams_received", 0),
                stats.get("responses_sent", 0),
            )
            for column, value in enumerate(values):
                self.snmp_agent_table.setItem(row, column, QTableWidgetItem(str(value)))
        if self.snmp_agents:
            self.snmp_agent_table.selectRow(0)
        else:
            self.snmp_agent_stop_button.setEnabled(False)

    def _snmp_agent_selected(self, row: int, *_: object) -> None:
        if not 0 <= row < len(self.snmp_agents):
            self.snmp_agent_stop_button.setEnabled(False)
            return
        agent = self.snmp_agents[row]
        self.snmp_agent_stop_button.setEnabled(agent.get("state") == "RUNNING")
        self._show_snmp_raw_payload(agent, "선택한 로컬 SNMP Agent 상태입니다.")

    def _start_snmp_agent(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "SNMP Agent endpoint를 선택하세요.")
            return
        if not self.snmp_agent_lab_opt_in.isChecked():
            self._show_error("LAB_OPT_IN_REQUIRED", "로컬 Agent listener 시작에 동의하세요.")
            return
        input_mode = self.snmp_agent_input_mode.currentData()
        mib_import_id = self.snmp_mib_import_combo.currentData()
        if input_mode == "mib_import" and not mib_import_id:
            self._show_error(
                "SNMP_MIB_IMPORT_REQUIRED", "Agent에 적용할 승인된 MIB import를 선택하세요."
            )
            return
        payload = {
            "endpoint_id": endpoint_id,
            "fixture_json": (
                "" if input_mode == "mib_import" else self.snmp_agent_fixture.toPlainText()
            ),
            "mib_import_id": mib_import_id if input_mode == "mib_import" else "",
            "restart_state_policy": self.snmp_agent_restart_policy.currentText(),
            "lease_seconds": self.snmp_agent_lease.value(),
            "lab_opt_in": True,
        }
        self._start(
            "SNMP Agent 시작",
            lambda: self.client.request(
                "POST", "/v1/snmp/agents/start", payload=payload, mutation=True
            ),
            self._snmp_agent_started,
            self.snmp_agent_start_button,
        )

    def _snmp_agent_started(self, response: CliApiResponse) -> None:
        _require_ok(response)
        agent = response.body.get("agent", {})
        self._show_snmp_raw_payload(agent, "로컬 SNMP Agent 시작 결과입니다.")
        self.status_label.setText("● 로컬 SNMP Agent가 시작되었습니다")
        self._load_snmp_agents()

    def _stop_snmp_agent(self) -> None:
        row = self.snmp_agent_table.currentRow()
        if not 0 <= row < len(self.snmp_agents):
            self._show_error("AGENT_REQUIRED", "중지할 SNMP Agent를 선택하세요.")
            return
        agent = self.snmp_agents[row]
        if agent.get("state") != "RUNNING":
            self._show_error("AGENT_NOT_RUNNING", "선택한 SNMP Agent는 실행 중이 아닙니다.")
            return
        agent_id = quote(str(agent.get("agent_id")), safe="")
        self._start(
            "SNMP Agent 중지",
            lambda: self.client.request(
                "POST", f"/v1/snmp/agents/{agent_id}/stop", payload={}, mutation=True
            ),
            self._snmp_agent_stopped,
            self.snmp_agent_stop_button,
        )

    def _snmp_agent_stopped(self, response: CliApiResponse) -> None:
        _require_ok(response)
        agent = response.body.get("agent", {})
        self._show_snmp_raw_payload(agent, "로컬 SNMP Agent 중지 결과입니다.")
        self.status_label.setText("● 로컬 SNMP Agent가 중지되었습니다")
        self._load_snmp_agents()

    def _snmp_target_changed(self, *_: object) -> None:
        self._clear_snmp_preflight()
        endpoint_id = self.snmp_target_combo.currentData()
        pending_device_id = self._selected_combo_device_id(self.snmp_target_combo)
        target = next(
            (item for item in self.snmp_targets if item.get("endpoint_id") == endpoint_id),
            None,
        )
        version = str((target or {}).get("settings", {}).get("version", "")).casefold()
        transport = str((target or {}).get("transport", "udp")).casefold()
        is_v3 = version == "v3"
        notifications_available = not is_v3 and transport == "udp"
        agent_available = target is not None and transport == "udp"
        if hasattr(self, "snmp_agent_start_button"):
            self._update_snmp_agent_start_enabled()
            self.snmp_agent_restart_policy.setEnabled(not is_v3)
            if is_v3:
                self.snmp_agent_restart_policy.setCurrentText("persist")
            self.snmp_agent_state_label.setText(
                (
                    "v3는 영속 engine state, authPriv, VACM과 replay 차단을 사용합니다."
                    if is_v3
                    else "v1/v2c는 fault fixture와 reset/persist 상태를 지원합니다."
                )
            )
            self.snmp_mib_preflight_button.setEnabled(agent_available)
            self._clear_snmp_mib_preflight()
        if hasattr(self, "snmp_security_label"):
            if is_v3:
                security = f"V3 authPriv / {transport.upper()} / SHA-256 / AES-128"
            elif version:
                security = f"{version.upper()} / {transport.upper()}"
            elif pending_device_id:
                security = "장비 선택됨 / SNMP 연결 설정 필요"
            else:
                security = "대상을 선택하세요"
            self.snmp_security_label.setText(security)
        if hasattr(self, "snmp_notification_tab_index"):
            self.snmp_tabs.setTabEnabled(
                self.snmp_notification_tab_index, notifications_available
            )
            self.snmp_tabs.setTabToolTip(
                self.snmp_notification_tab_index,
                (
                    "현재 Trap / Inform 도구는 UDP v1/v2c 대상만 지원합니다."
                    if not notifications_available
                    else ""
                ),
            )

    def _update_snmp_agent_start_enabled(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        target = next(
            (item for item in self.snmp_targets if item.get("endpoint_id") == endpoint_id),
            None,
        )
        target_available = (
            target is not None and str(target.get("transport", "udp")).casefold() == "udp"
        )
        import_available = (
            self.snmp_agent_input_mode.currentData() != "mib_import"
            or self.snmp_mib_import_combo.currentData() is not None
        )
        self.snmp_agent_start_button.setEnabled(target_available and import_available)
        if not target_available:
            reason = "로컬 Agent는 UDP endpoint에서만 시작할 수 있습니다."
        elif not import_available:
            reason = "먼저 승인된 MIB import 결과를 생성하거나 선택하세요."
        else:
            reason = ""
        self.snmp_agent_start_button.setToolTip(reason)

    def _load_snmp_notification_data(self, *_: object) -> None:
        if not hasattr(self, "snmp_notification_listener_combo"):
            return
        project_id = self.snmp_project.currentData()
        if not project_id:
            self.snmp_notification_receivers = []
            self.snmp_notification_events = []
            self._render_snmp_notification_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            receivers = self.client.request(
                "GET", f"/v1/snmp/notification-receivers?project_id={encoded}"
            )
            _require_ok(receivers)
            events = self.client.request(
                "GET", f"/v1/snmp/notifications?project_id={encoded}&limit=100"
            )
            _require_ok(events)
            return receivers, events

        self._start(
            "SNMP 알림 상태 불러오기", operation, self._snmp_notification_data_loaded
        )

    def _snmp_notification_data_loaded(
        self, responses: tuple[CliApiResponse, CliApiResponse]
    ) -> None:
        receivers, events = responses
        self.snmp_notification_receivers = [
            item for item in receivers.body.get("items", []) if isinstance(item, dict)
        ]
        self.snmp_notification_events = [
            item for item in events.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_snmp_notification_data()

    def _render_snmp_notification_data(self) -> None:
        current = self.snmp_notification_listener_combo.currentData()
        self.snmp_notification_listener_combo.clear()
        for receiver in self.snmp_notification_receivers:
            stats = receiver.get("stats", {})
            self.snmp_notification_listener_combo.addItem(
                f"{receiver.get('host')}:{receiver.get('port')} · "
                f"수신 {stats.get('accepted', 0)}",
                receiver.get("receiver_id"),
            )
        if not self.snmp_notification_receivers:
            self.snmp_notification_listener_combo.addItem("실행 중인 수신기 없음", None)
        elif current is not None:
            index = self.snmp_notification_listener_combo.findData(current)
            if index >= 0:
                self.snmp_notification_listener_combo.setCurrentIndex(index)
        self.snmp_notification_stop_button.setEnabled(
            self.snmp_notification_listener_combo.currentData() is not None
        )
        self.snmp_notification_table.setRowCount(len(self.snmp_notification_events))
        for row, event in enumerate(self.snmp_notification_events):
            direction = "수신" if event.get("operation") == "notification_receive" else "전송"
            if event.get("error"):
                state = "오류"
            elif event.get("timed_out"):
                state = "시간 초과"
            elif event.get("duplicate"):
                state = "중복"
            elif event.get("acknowledged") is True or event.get("response_sent") is True:
                state = "응답 확인"
            else:
                state = "기록됨"
            values = (
                direction,
                str(event.get("version", "")),
                str(event.get("kind", "")),
                state,
            )
            for column, value in enumerate(values):
                self.snmp_notification_table.setItem(row, column, QTableWidgetItem(value))

    def _snmp_notification_selected(
        self,
        current_row: int,
        _current_column: int,
        _previous_row: int,
        _previous_column: int,
    ) -> None:
        if not 0 <= current_row < len(self.snmp_notification_events):
            return
        self._show_snmp_raw_payload(
            self.snmp_notification_events[current_row],
            "선택한 SNMP 알림 이벤트 정보입니다.",
        )

    def _render_cli_jump_targets(self) -> None:
        current_target = self.cli_target_combo.currentData()
        current_jump = self.cli_jump_target_combo.currentData()
        self.cli_jump_target_combo.blockSignals(True)
        self.cli_jump_target_combo.clear()
        for target in self.cli_targets:
            if (
                target.get("protocol") != "ssh"
                or target.get("endpoint_id") == current_target
            ):
                continue
            label = (
                f"SSH · {target.get('device_name')} "
                f"({target.get('host')}:{target.get('port')})"
            )
            self.cli_jump_target_combo.addItem(label, target.get("endpoint_id"))
        if self.cli_jump_target_combo.count() == 0:
            self.cli_jump_target_combo.addItem("사용 가능한 다른 SSH endpoint 없음", None)
        elif current_jump is not None:
            index = self.cli_jump_target_combo.findData(current_jump)
            if index >= 0:
                self.cli_jump_target_combo.setCurrentIndex(index)
        self.cli_jump_target_combo.blockSignals(False)

    def _cli_jump_mode_changed(self, *_: object) -> None:
        self._invalidate_cli_jump_preflight()
        self._update_cli_jump_controls()

    def _invalidate_cli_jump_preflight(self, *_: object) -> None:
        self.cli_jump_preflight = None
        self.cli_jump_approval.setChecked(False)
        if self.cli_route_mode.currentData() == "one-hop":
            self.cli_jump_preflight_label.setText(
                "Jump endpoint와 최종 대상의 주소·포트·호스트키를 확인한 뒤 승인하세요."
            )
        else:
            self.cli_jump_preflight_label.setText(
                "직접 연결은 선택한 대상 endpoint로 연결합니다."
            )
        self._update_cli_jump_controls()

    def _update_cli_jump_controls(self, *_: object) -> None:
        one_hop = self.cli_route_mode.currentData() == "one-hop"
        target_id = self.cli_target_combo.currentData()
        selected = next(
            (item for item in self.cli_targets if item.get("endpoint_id") == target_id),
            None,
        )
        is_ssh = selected is not None and selected.get("protocol") == "ssh"
        self.cli_jump_target_combo.setVisible(one_hop)
        self.cli_jump_target_label.setVisible(one_hop)
        self.cli_jump_preflight_button.setVisible(one_hop)
        self.cli_jump_preflight_label.setVisible(one_hop)
        self.cli_jump_approval.setVisible(one_hop)
        self.cli_jump_target_combo.setEnabled(one_hop and is_ssh)
        self.cli_jump_preflight_button.setEnabled(
            one_hop and is_ssh and self.cli_jump_target_combo.currentData() is not None
        )
        self.cli_execute_button.setEnabled(
            not one_hop
            or (
                is_ssh
                and self.cli_jump_preflight is not None
                and self.cli_jump_approval.isChecked()
            )
        )

    def _preflight_cli_jump(self) -> None:
        target_id = self.cli_target_combo.currentData()
        jump_id = self.cli_jump_target_combo.currentData()
        if not target_id or not jump_id:
            self._show_error(
                "CLI_SSH_JUMP_TARGET_REQUIRED",
                "서로 다른 SSH Jump endpoint와 최종 대상을 선택하세요.",
            )
            return
        payload = {
            "target_endpoint_id": target_id,
            "jump_endpoint_id": jump_id,
        }
        self._start(
            "SSH Jump 경로 사전 확인",
            lambda: self.client.request(
                "POST", "/v1/cli/jump-preflight", payload=payload, mutation=True
            ),
            self._cli_jump_preflight_finished,
            self.cli_jump_preflight_button,
        )

    def _cli_jump_preflight_finished(self, response: CliApiResponse) -> None:
        preflight = response.body.get("preflight")
        if not isinstance(preflight, dict):
            self._show_error(
                "RESPONSE_INVALID", "SSH Jump 사전 확인 결과 형식이 올바르지 않습니다."
            )
            return
        if (
            preflight.get("target", {}).get("endpoint_id")
            != self.cli_target_combo.currentData()
            or preflight.get("jump", {}).get("endpoint_id")
            != self.cli_jump_target_combo.currentData()
        ):
            self._show_error(
                "CLI_SSH_JUMP_ROUTE_CHANGED", "사전 확인 중 선택한 경로가 변경되었습니다."
            )
            return
        self.cli_jump_preflight = preflight
        self.cli_jump_approval.setChecked(False)
        jump = preflight.get("jump", {})
        target = preflight.get("target", {})
        self.cli_jump_preflight_label.setText(
            f"확인된 1홉 경로: {jump.get('device_name')} "
            f"({jump.get('host')}:{jump.get('port')}) → "
            f"{target.get('device_name')} ({target.get('host')}:{target.get('port')})\n"
            "직접 연결 폴백: 금지 · 승인 유효시간: 5분"
        )
        self._update_cli_jump_controls()
        self.status_label.setText("● SSH Jump 경로 확인 완료. 실행 승인 필요")

    def _cli_target_changed(self, *_: object) -> None:
        endpoint_id = self.cli_target_combo.currentData()
        selected = next(
            (item for item in self.cli_targets if item.get("endpoint_id") == endpoint_id),
            None,
        )
        is_telnet = selected is not None and selected.get("protocol") == "telnet"
        self.telnet_lab_opt_in.setVisible(is_telnet)
        self.cli_channel_mode.setEnabled(not is_telnet)
        if is_telnet:
            self.cli_channel_mode.setCurrentText("shell")
            self.cli_route_mode.setCurrentIndex(0)
            self.cli_route_mode.setEnabled(False)
        else:
            self.cli_route_mode.setEnabled(True)
        if selected is None and self._selected_combo_device_id(self.cli_target_combo):
            self.status_label.setText(
                "○ 선택한 장비에 CLI 연결이 없습니다. 빠른 대상 추가에서 연결 정보를 입력하세요"
            )
        self._render_cli_jump_targets()
        self._invalidate_cli_jump_preflight()

    def _execute_cli(self) -> None:
        endpoint_id = self.cli_target_combo.currentData()
        command = self.cli_command.text().strip()
        if not endpoint_id or not command:
            self._show_error("INPUT_REQUIRED", "CLI 대상과 실행할 한 줄 명령을 입력하세요.")
            return
        selected = next(
            (item for item in self.cli_targets if item.get("endpoint_id") == endpoint_id),
            None,
        )
        if (
            selected
            and selected.get("protocol") == "telnet"
            and not self.telnet_lab_opt_in.isChecked()
        ):
            self._show_error(
                "TELNET_LAB_OPT_IN_REQUIRED",
                "Telnet Lab 대상 실행 동의가 필요합니다.",
            )
            return
        payload = {
            "endpoint_id": endpoint_id,
            "command": command,
            "channel_mode": self.cli_channel_mode.currentText(),
            "telnet_lab_opt_in": self.telnet_lab_opt_in.isChecked(),
        }
        if self.cli_route_mode.currentData() == "one-hop":
            preflight = self.cli_jump_preflight
            if not isinstance(preflight, dict) or not self.cli_jump_approval.isChecked():
                self._show_error(
                    "CLI_SSH_JUMP_APPROVAL_REQUIRED",
                    "Jump 경로 사전 확인 후 표시된 경로를 명시적으로 승인하세요.",
                )
                return
            payload.update(
                {
                    "jump_endpoint_id": self.cli_jump_target_combo.currentData(),
                    "jump_approval_id": preflight.get("approval_id"),
                    "jump_approved_at_ns": preflight.get("approved_at_ns"),
                    "jump_expires_at_ns": preflight.get("expires_at_ns"),
                    "jump_approval_confirmed": True,
                }
            )
        self._start(
            "CLI 명령 실행",
            lambda: self.client.request("POST", "/v1/cli/execute", payload=payload, mutation=True),
            lambda response: self._show_cli_receipt(response.body.get("receipt", {})),
            self.cli_execute_button,
        )

    def _show_cli_receipt(self, receipt: object) -> None:
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "CLI 실행 결과 형식이 올바르지 않습니다.")
            return
        output = str(receipt.get("normalized_output", ""))
        if receipt.get("status") != "PASSED":
            output = (
                f"[{receipt.get('error_code', 'CLI_FAILED')}] "
                f"{receipt.get('error_message', 'CLI 명령 실행에 실패했습니다.')}\n\n{output}"
            )
        self.cli_output.setPlainText(output)
        self.status_label.setText(
            f"● {str(receipt.get('protocol', 'CLI')).upper()} {receipt.get('status', '완료')}"
        )
        self._load_receipts()

    def _execute_snmp_read(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        oids = self.snmp_oids.toPlainText().strip()
        if not endpoint_id or not oids:
            self._show_error("INPUT_REQUIRED", "SNMP 대상과 조회할 OID를 입력하세요.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "operation": self.snmp_read_operation.currentText(),
            "oids": oids,
            "max_repetitions": self.snmp_max_repetitions.value(),
        }
        self._begin_snmp_read()
        self._start(
            "SNMP 조회",
            lambda: self.client.request("POST", "/v1/snmp/read", payload=payload, mutation=True),
            lambda response: self._show_snmp_receipt(response.body.get("receipt", {})),
            self.snmp_read_button,
            failure=self._snmp_read_failed,
        )

    def _apply_snmp_read_example(self, *_: object) -> None:
        key = str(self.snmp_read_example.currentData() or "custom")
        if key == "custom":
            self.snmp_example_note.setText(
                "OID를 직접 입력하거나 테스트 예제를 선택하면 작업과 OID를 자동으로 설정합니다."
            )
            return
        example = _SNMP_READ_EXAMPLES.get(key)
        if example is None:
            return
        operation, oids, note = example
        self._applying_snmp_example = True
        try:
            self.snmp_read_operation.setCurrentText(operation)
            self.snmp_oids.setPlainText(oids)
            self.snmp_example_note.setText(note)
        finally:
            self._applying_snmp_example = False

    def _snmp_oids_edited(self) -> None:
        if getattr(self, "_applying_snmp_example", False):
            return
        if self.snmp_read_example.currentData() != "custom":
            self.snmp_read_example.setCurrentIndex(0)

    def _snmp_read_operation_changed(self, operation: str) -> None:
        self.snmp_max_repetitions.setEnabled(operation in {"GETBULK", "WALK"})
        if (
            not getattr(self, "_applying_snmp_example", False)
            and self.snmp_read_example.currentData() != "custom"
        ):
            self.snmp_read_example.setCurrentIndex(0)

    def _begin_snmp_read(self) -> None:
        self.snmp_result_table.setRowCount(0)
        self.snmp_result_value.clear()
        self.snmp_response.clear()
        self.snmp_result_summary.setText("SNMP 조회 요청을 기다리는 중입니다.")
        self.snmp_response_tabs.setCurrentIndex(0)

    def _snmp_read_failed(self, code: str, message: str) -> None:
        self.snmp_result_table.setRowCount(0)
        self.snmp_result_value.clear()
        self.snmp_result_summary.setText(f"조회 실패 · {code} · {message}")
        self.snmp_response.setPlainText(
            json.dumps(
                {"status": "FAILED", "error_code": code, "error_message": message},
                ensure_ascii=False,
                indent=2,
            )
        )
        self.snmp_response_tabs.setCurrentIndex(0)
        self._show_error(code, message)

    def _start_snmp_notification_receiver(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "먼저 SNMP 대상을 선택하세요.")
            return
        if not self.snmp_notification_lab_opt_in.isChecked():
            self._show_error(
                "APPROVAL_REQUIRED", "루프백 Lab 수신과 테스트 트래픽 동의가 필요합니다."
            )
            return
        payload = {
            "endpoint_id": endpoint_id,
            "port": self.snmp_notification_port.value(),
            "lease_seconds": self.snmp_notification_lease.value(),
            "lab_opt_in": True,
        }
        self._start(
            "SNMP 알림 수신 시작",
            lambda: self.client.request(
                "POST",
                "/v1/snmp/notification-receivers/start",
                payload=payload,
                mutation=True,
            ),
            self._snmp_notification_operation_done,
            self.snmp_notification_start_button,
        )

    def _stop_snmp_notification_receiver(self) -> None:
        receiver_id = self.snmp_notification_listener_combo.currentData()
        if not receiver_id:
            self._show_error("RECEIVER_REQUIRED", "중지할 SNMP 알림 수신기를 선택하세요.")
            return
        encoded = quote(str(receiver_id), safe="")
        self._start(
            "SNMP 알림 수신 중지",
            lambda: self.client.request(
                "POST",
                f"/v1/snmp/notification-receivers/{encoded}/stop",
                payload={},
                mutation=True,
            ),
            self._snmp_notification_operation_done,
            self.snmp_notification_stop_button,
        )

    def _send_snmp_notification(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        receiver_id = self.snmp_notification_listener_combo.currentData()
        if not endpoint_id or not receiver_id:
            self._show_error(
                "RECEIVER_REQUIRED", "SNMP 대상과 실행 중인 알림 수신기를 선택하세요."
            )
            return
        if not self.snmp_notification_lab_opt_in.isChecked():
            self._show_error(
                "APPROVAL_REQUIRED", "루프백 Lab 수신과 테스트 트래픽 동의가 필요합니다."
            )
            return
        payload = {
            "endpoint_id": endpoint_id,
            "receiver_id": receiver_id,
            "version": self.snmp_notification_version.currentText(),
            "kind": self.snmp_notification_kind.currentText().casefold(),
            "notification_oid": self.snmp_notification_oid.text().strip(),
            "varbind_oid": self.snmp_notification_varbind_oid.text().strip(),
            "varbind_type": "INTEGER",
            "varbind_value": self.snmp_notification_varbind_value.text(),
            "count": self.snmp_notification_count.value(),
            "rate_per_second": self.snmp_notification_rate.value(),
            "retry_count": 1 if self.snmp_notification_kind.currentText() == "Inform" else 0,
            "timeout_seconds": 1.0,
            "seed": 73,
            "lab_opt_in": True,
        }
        self._start(
            "SNMP Trap / Inform 전송",
            lambda: self.client.request(
                "POST",
                "/v1/snmp/notifications/send",
                payload=payload,
                mutation=True,
            ),
            self._snmp_notification_sent,
            self.snmp_notification_send_button,
        )

    def _snmp_notification_operation_done(self, response: CliApiResponse) -> None:
        payload = response.body.get("receiver", response.body)
        self._show_snmp_raw_payload(payload, "SNMP 알림 수신기 상태입니다.")
        self.status_label.setText("● SNMP 알림 수신기 상태가 변경되었습니다")
        self._load_snmp_notification_data()

    def _snmp_notification_sent(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        self._show_snmp_receipt(receipt)
        self._load_snmp_notification_data()

    def _update_snmp_notification_kind(self, version: str) -> None:
        inform_index = self.snmp_notification_kind.findText("Inform")
        model_item = self.snmp_notification_kind.model().item(inform_index)
        if model_item is not None:
            model_item.setEnabled(version != "v1")
        if version == "v1" and self.snmp_notification_kind.currentText() == "Inform":
            self.snmp_notification_kind.setCurrentText("Trap")

    def _preflight_snmp_set(self) -> None:
        endpoint_id = self.snmp_target_combo.currentData()
        oid = self.snmp_set_oid.text().strip()
        if not endpoint_id or not oid:
            self._show_error("INPUT_REQUIRED", "SNMP 대상과 SET OID를 입력하세요.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "oid": oid,
            "value_type": self.snmp_set_type.currentText(),
            "value": self.snmp_set_value.text(),
        }
        self._start(
            "SNMP SET 사전 확인",
            lambda: self.client.request(
                "POST", "/v1/snmp/set-preflight", payload=payload, mutation=True
            ),
            self._snmp_preflight_ready,
            self.snmp_preflight_button,
        )

    def _snmp_preflight_ready(self, response: CliApiResponse) -> None:
        self.snmp_preflight = dict(response.body.get("preflight", {}))
        plan_hash = str(self.snmp_preflight.get("plan_hash", ""))
        self.snmp_preflight_label.setText(
            f"사전 확인 통과 · Plan {plan_hash[:16]}…\n"
            "1회 SET → GET 검증 → 불일치 시 정확한 이전 값 복구"
        )
        self._show_snmp_raw_payload(self.snmp_preflight, "SNMP SET 사전 확인 결과입니다.")
        self._update_snmp_set_enabled()

    def _execute_snmp_set(self) -> None:
        if self.snmp_preflight is None or not self.snmp_lab_opt_in.isChecked():
            self._show_error("APPROVAL_REQUIRED", "SET 사전 확인과 Lab 대상 승인이 필요합니다.")
            return
        payload = {
            "endpoint_id": self.snmp_target_combo.currentData(),
            "oid": self.snmp_set_oid.text().strip(),
            "value_type": self.snmp_set_type.currentText(),
            "value": self.snmp_set_value.text(),
            "approval_binding_hash": self.snmp_preflight.get("approval_binding_hash"),
            "approval_expires_at_ns": self.snmp_preflight.get("approval_expires_at_ns"),
            "lab_opt_in": True,
        }
        self._start(
            "SNMP 안전한 SET",
            lambda: self.client.request("POST", "/v1/snmp/set", payload=payload, mutation=True),
            lambda response: self._show_snmp_receipt(response.body.get("receipt", {})),
            self.snmp_set_button,
        )

    def _show_snmp_receipt(self, receipt: object) -> None:
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "SNMP 실행 결과 형식이 올바르지 않습니다.")
            return
        self.snmp_response.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        self._render_snmp_varbinds(receipt)
        self.status_label.setText(
            f"● SNMP {receipt.get('operation', '')} {receipt.get('status', '완료')}"
        )
        self._clear_snmp_preflight()
        self._load_receipts()

    def _render_snmp_varbinds(self, receipt: Mapping[str, object]) -> None:
        raw_varbinds = receipt.get("varbinds", [])
        varbinds = (
            [item for item in raw_varbinds if isinstance(item, dict)]
            if isinstance(raw_varbinds, list)
            else []
        )
        self.snmp_result_table.setRowCount(len(varbinds))
        for row, varbind in enumerate(varbinds):
            oid = str(varbind.get("oid", ""))
            value_payload = varbind.get("value", {})
            value = value_payload if isinstance(value_payload, dict) else {}
            symbol = str(varbind.get("mib_symbol") or _snmp_oid_label(oid))
            value_type = str(value.get("type") or varbind.get("type") or "-")
            exception = value.get("exception", varbind.get("exception"))
            display_value = value.get("display", varbind.get("display"))
            if exception:
                full_value = str(exception)
            elif display_value is None:
                full_value = "-"
            else:
                full_value = str(display_value)
            compact_value = " ".join(full_value.split()) or "-"
            values = (symbol, compact_value, value_type, oid or "-")
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                if column == 1:
                    item.setData(Qt.ItemDataRole.UserRole, full_value)
                    item.setToolTip(full_value)
                self.snmp_result_table.setItem(row, column, item)

        status = str(receipt.get("status", "완료")).upper()
        operation = str(receipt.get("operation", "SNMP"))
        duration = receipt.get("duration_ms")
        duration_text = ""
        if isinstance(duration, int | float) and not isinstance(duration, bool):
            duration_text = f" · {duration:,.1f} ms"
        if status == "PASSED":
            self.snmp_result_summary.setText(
                f"조회 성공 · {operation} · VarBind {len(varbinds)}개{duration_text}"
            )
        else:
            code = str(receipt.get("error_code") or "SNMP_FAILED")
            message = str(receipt.get("error_message") or "SNMP 작업에 실패했습니다.")
            self.snmp_result_summary.setText(f"조회 실패 · {code} · {message}")

        self.snmp_result_value.clear()
        if varbinds:
            self.snmp_result_table.selectRow(0)
            self.snmp_response_tabs.setCurrentIndex(0)
        else:
            self.snmp_response_tabs.setCurrentIndex(1)

    def _snmp_result_selected(self, row: int, *_: object) -> None:
        item = self.snmp_result_table.item(row, 1)
        if item is None:
            self.snmp_result_value.clear()
            return
        value = item.data(Qt.ItemDataRole.UserRole)
        self.snmp_result_value.setPlainText(str(value if value is not None else item.text()))

    def _show_snmp_raw_payload(self, payload: object, summary: str) -> None:
        self.snmp_result_table.setRowCount(0)
        self.snmp_result_value.clear()
        self.snmp_result_summary.setText(summary)
        self.snmp_response.setPlainText(json.dumps(payload, ensure_ascii=False, indent=2))
        self.snmp_response_tabs.setCurrentIndex(1)

    def _execute_read(self) -> None:
        endpoint_id = self.target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "먼저 NETCONF 대상을 등록하고 선택하세요.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "operation": self.read_operation.currentText(),
            "datastore": self.read_datastore.currentText(),
            "subtree_filter": self.filter_xml.toPlainText(),
        }
        self._begin_netconf_read()
        self._start(
            "NETCONF 읽기",
            lambda: self.client.request("POST", "/v1/netconf/read", payload=payload, mutation=True),
            lambda response: self._show_receipt(response.body.get("receipt", {})),
            self.read_button,
            failure=self._netconf_read_failed,
        )

    def _apply_netconf_read_example(self, *_: object) -> None:
        key = str(self.netconf_read_example.currentData() or "custom")
        if key == "custom":
            self.netconf_example_note.setText(
                "XML을 직접 입력하거나 수정합니다. 예시를 선택하면 작업과 XML을 자동으로 채웁니다."
            )
            return
        examples = {
            "nokia-full-config": (
                "get-config",
                "running",
                "",
                "Nokia running 전체 설정을 요청합니다. 설정이 크면 장비 응답 시간이 길어질 수 있습니다.",
            ),
            "nokia-version": (
                "get",
                "running",
                '<state xmlns="urn:nokia.com:sros:ns:yang:sr:state">'
                "<system><version/></system>"
                "</state>",
                "Nokia SR OS 버전과 관련 시스템 상태를 조회합니다.",
            ),
            "nokia-port-state": (
                "get",
                "running",
                '<state xmlns="urn:nokia.com:sros:ns:yang:sr:state"><port/></state>',
                "Nokia 포트의 운영 상태와 통계 구조를 조회합니다.",
            ),
            "nokia-port-config": (
                "get-config",
                "running",
                '<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><port/></configure>',
                "Nokia running Datastore에서 포트 설정을 조회합니다.",
            ),
            "netconf-sessions": (
                "get",
                "running",
                '<netconf-state xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring">'
                "<sessions/>"
                "</netconf-state>",
                "현재 NETCONF 관리 세션을 표준 모델로 조회합니다.",
            ),
        }
        operation, datastore, filter_xml, note = examples[key]
        self._applying_netconf_example = True
        try:
            self.read_operation.setCurrentText(operation)
            self.read_datastore.setCurrentText(datastore)
            self.filter_xml.setPlainText(filter_xml)
            self.netconf_example_note.setText(note)
        finally:
            self._applying_netconf_example = False

    def _netconf_filter_edited(self) -> None:
        if self._applying_netconf_example:
            return
        if self.netconf_read_example.currentData() != "custom":
            self.netconf_read_example.setCurrentIndex(0)

    def _netconf_read_operation_changed(self, operation: str) -> None:
        if (
            not self._applying_netconf_example
            and self.netconf_read_example.currentData() != "custom"
        ):
            self.netconf_read_example.setCurrentIndex(0)
        is_config = operation == "get-config"
        self.read_datastore.setEnabled(is_config)
        if is_config:
            self.read_datastore.setCurrentText("running")
            self.read_datastore.setToolTip("설정을 읽을 Datastore를 선택합니다.")
            self.netconf_filter_label.setText("설정 Subtree filter 내부 XML (선택)")
            self.filter_xml.setPlaceholderText(
                "비워두면 선택한 Datastore의 전체 설정을 요청합니다."
            )
            if "ietf-netconf-monitoring" in self.filter_xml.toPlainText():
                self.filter_xml.clear()
        else:
            self.read_datastore.setToolTip("get 작업은 설정과 운영 상태를 함께 조회합니다.")
            self.netconf_filter_label.setText("상태 Subtree filter 내부 XML (선택)")
            self.filter_xml.setPlaceholderText("비워두면 전체 데이터를 요청합니다.")
            if not self.filter_xml.toPlainText().strip():
                self.filter_xml.setPlainText(
                    '<netconf-state xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring">'
                    "<sessions/>"
                    "</netconf-state>"
                )

    def _clear_netconf_result(self, message: str) -> None:
        self.netconf_result_tree.clear()
        self.netconf_tree_search.clear()
        self.netconf_structure_summary.setText(message)
        self.netconf_expand_button.setEnabled(False)
        self.netconf_collapse_button.setEnabled(False)
        self.netconf_xml_text.clear()

    def _render_netconf_response(self, response_xml: object) -> None:
        xml_text = str(response_xml or "").strip()
        self.netconf_result_tree.clear()
        self.netconf_xml_text.setPlainText(xml_text)
        if not xml_text:
            self.netconf_structure_summary.setText("장비가 XML 본문 없이 작업 완료를 응답했습니다.")
            self.netconf_expand_button.setEnabled(False)
            self.netconf_collapse_button.setEnabled(False)
            return

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            self.netconf_structure_summary.setText(
                "응답이 표시 한도에서 잘렸거나 XML 형식이 완전하지 않습니다. XML 원문에서 확인하세요."
            )
            self.netconf_expand_button.setEnabled(False)
            self.netconf_collapse_button.setEnabled(False)
            self.netconf_result_tabs.setCurrentIndex(1)
            return

        node_limit = 5000
        rendered = 0

        def append_node(element: ET.Element, parent: QTreeWidgetItem | None) -> None:
            nonlocal rendered
            if rendered >= node_limit:
                return
            rendered += 1
            tag = _xml_local_name(element.tag)
            value = (element.text or "").strip()
            if len(value) > 500:
                value = value[:500] + "..."
            values = [tag, value]
            item = (
                QTreeWidgetItem(self.netconf_result_tree, values)
                if parent is None
                else QTreeWidgetItem(parent, values)
            )
            item.setToolTip(0, str(element.tag))
            if element.attrib:
                for key, attribute_value in element.attrib.items():
                    attribute = QTreeWidgetItem(
                        item, [f"@{_xml_local_name(key)}", str(attribute_value)]
                    )
                    attribute.setToolTip(0, str(key))
            for child in element:
                if rendered >= node_limit:
                    break
                append_node(child, item)

        append_node(root, None)
        truncated = rendered >= node_limit
        suffix = " (화면 표시 한도 도달)" if truncated else ""
        self.netconf_structure_summary.setText(f"XML 구조 {rendered:,}개 항목{suffix}")
        self.netconf_expand_button.setEnabled(True)
        self.netconf_collapse_button.setEnabled(True)
        self.netconf_result_tree.expandToDepth(1)
        self.netconf_result_tabs.setCurrentIndex(0)

    def _filter_netconf_result_tree(self, query: str) -> None:
        normalized = query.strip().casefold()

        def apply(item: QTreeWidgetItem) -> bool:
            child_results = [
                apply(item.child(index)) for index in range(item.childCount())
            ]
            child_match = any(child_results)
            own_match = not normalized or normalized in (
                item.text(0) + " " + item.text(1)
            ).casefold()
            visible = own_match or child_match
            item.setHidden(not visible)
            if normalized and child_match:
                item.setExpanded(True)
            return visible

        for index in range(self.netconf_result_tree.topLevelItemCount()):
            apply(self.netconf_result_tree.topLevelItem(index))

    def _begin_netconf_read(self) -> None:
        started = datetime.now().astimezone().isoformat(timespec="seconds")
        target = self.target_combo.currentText()
        operation = self.read_operation.currentText().upper()
        self.netconf_response_state_label.setText(f"실행 중 | 시작 {started}")
        self._clear_netconf_result("장비 응답을 기다리고 있습니다.")
        self.response_text.setPlainText(
            f"NETCONF {operation} 실행 중\n"
            f"시작: {started}\n"
            f"대상: {target}\n\n"
            "장비 응답을 기다리고 있습니다. 완료되면 이 내용이 새 결과로 교체됩니다."
        )

    def _netconf_read_failed(self, code: str, message: str) -> None:
        ended = datetime.now().astimezone().isoformat(timespec="seconds")
        self.netconf_response_state_label.setText(f"실패 | 완료 {ended}")
        self._clear_netconf_result("조회에 실패했습니다. 실행 정보에서 원인을 확인하세요.")
        self.response_text.setPlainText(
            f"NETCONF 읽기 실패\n완료: {ended}\n오류 코드: {code}\n오류: {message}"
        )
        self.netconf_result_tabs.setCurrentIndex(2)
        self._show_error(code, message)

    def _netconf_target_changed(self, *_: object) -> None:
        self._clear_preflight()
        if (
            self.target_combo.currentData() is None
            and self._selected_combo_device_id(self.target_combo)
        ):
            self.status_label.setText(
                "○ 선택한 장비에 NETCONF 연결이 없습니다. 빠른 대상 추가에서 연결 정보를 입력하세요"
            )
        if not hasattr(self, "netconf_stream_combo"):
            return
        self.netconf_streams = []
        self.netconf_stream_combo.clear()
        self.netconf_stream_summary.setText("검색 전")
        self.netconf_yang_inventory = None
        self.netconf_yang_modules = []
        self.netconf_yang_metadata = []
        self._render_yang_inventory()

    def _execute_yang_library(self) -> None:
        endpoint_id = self.target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "먼저 NETCONF 대상을 등록하고 선택하세요.")
            return
        self._start(
            "NETCONF YANG Library 조회",
            lambda: self.client.request(
                "POST",
                "/v1/netconf/yang-library",
                payload={"endpoint_id": endpoint_id},
                mutation=True,
            ),
            self._show_yang_library_receipt,
            self.netconf_yang_query_button,
        )

    def _show_yang_library_receipt(self, response: CliApiResponse) -> None:
        receipt = response.body.get("receipt", {})
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "YANG Library 응답 형식이 올바르지 않습니다.")
            return
        inventory = receipt.get("inventory")
        self.response_text.setPlainText(json.dumps(receipt, ensure_ascii=False, indent=2))
        if receipt.get("status") != "PASSED" or not isinstance(inventory, dict):
            self.netconf_yang_inventory = None
            self.netconf_yang_modules = []
            self.netconf_yang_metadata = []
            self._render_yang_inventory()
            self.status_label.setText(
                f"! NETCONF YANG Library {receipt.get('error_code') or 'FAILED'}"
            )
            self._load_receipts()
            return
        self.netconf_yang_inventory = inventory
        self.netconf_yang_modules = [
            module
            for module_set in inventory.get("module_sets", [])
            if isinstance(module_set, dict)
            for module in module_set.get("modules", [])
            if isinstance(module, dict)
        ]
        metadata: list[dict[str, Any]] = []
        metadata.extend(
            {
                "kind": "schema",
                "name": str(item.get("name", "")),
                "binding": ", ".join(str(value) for value in item.get("module_sets", [])),
                "detail": item,
            }
            for item in inventory.get("schemas", [])
            if isinstance(item, dict)
        )
        metadata.extend(
            {
                "kind": "datastore",
                "name": str(item.get("name", "")),
                "binding": str(item.get("schema", "")),
                "detail": item,
            }
            for item in inventory.get("datastores", [])
            if isinstance(item, dict)
        )
        metadata.extend(
            {
                "kind": "unknown XML",
                "name": str(item.get("local_name", "")),
                "binding": str(item.get("namespace", "")),
                "detail": item,
            }
            for item in inventory.get("unknown_xml", [])
            if isinstance(item, dict)
        )
        self.netconf_yang_metadata = metadata
        self._render_yang_inventory()
        self.status_label.setText(
            f"● NETCONF YANG Library 모듈 {len(self.netconf_yang_modules)}개"
        )
        self._load_receipts()

    def _render_yang_inventory(self, *_: object) -> None:
        if not hasattr(self, "netconf_yang_module_table"):
            return
        inventory = self.netconf_yang_inventory
        if inventory is None:
            self.netconf_yang_visible_modules = []
            self.netconf_yang_summary.setText("조회 전")
            self.netconf_yang_identity.setText(
                "RFC 8525 content-id와 inventory hash가 여기에 표시됩니다."
            )
            self.netconf_yang_module_table.setRowCount(0)
            self.netconf_yang_metadata_table.setRowCount(0)
            return
        query = self.netconf_yang_filter.text().strip().casefold()
        self.netconf_yang_visible_modules = [
            item
            for item in self.netconf_yang_modules
            if not query
            or query
            in " ".join(
                str(item.get(key, ""))
                for key in ("module_set", "name", "revision", "namespace", "conformance")
            ).casefold()
        ]
        summary = inventory.get("summary", {})
        if not isinstance(summary, dict):
            summary = {}
        self.netconf_yang_summary.setText(
            f"모듈 {len(self.netconf_yang_visible_modules)}/{summary.get('module_count', 0)} · "
            f"스키마 {summary.get('schema_count', 0)} · Datastore {summary.get('datastore_count', 0)}"
        )
        self.netconf_yang_identity.setText(
            f"content-id: {inventory.get('content_id', '-')}\n"
            f"inventory SHA-256: {inventory.get('inventory_hash', '-')}\n"
            f"module-set {summary.get('module_set_count', 0)}, module {summary.get('module_count', 0)}, "
            f"submodule {summary.get('submodule_count', 0)}, unknown XML {summary.get('unknown_xml_count', 0)}"
        )
        self.netconf_yang_module_table.setRowCount(len(self.netconf_yang_visible_modules))
        for row, item in enumerate(self.netconf_yang_visible_modules):
            values = (
                item.get("module_set", "-"),
                item.get("name", "-"),
                item.get("revision") or "-",
                item.get("conformance", "-"),
                len(item.get("features", [])),
                len(item.get("deviations", [])),
                item.get("namespace", "-"),
            )
            for column, value in enumerate(values):
                self.netconf_yang_module_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )
        self.netconf_yang_metadata_table.setRowCount(len(self.netconf_yang_metadata))
        for row, item in enumerate(self.netconf_yang_metadata):
            detail = item.get("detail", {})
            information = ""
            if isinstance(detail, dict):
                information = str(
                    detail.get("sha256")
                    or detail.get("byte_count")
                    or detail.get("schema")
                    or "-"
                )
            values = (
                item.get("kind", "-"),
                item.get("name", "-"),
                item.get("binding", "-"),
                information,
            )
            for column, value in enumerate(values):
                self.netconf_yang_metadata_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )

    def _yang_module_selected(self, row: int, *_: object) -> None:
        if 0 <= row < len(self.netconf_yang_visible_modules):
            self.response_text.setPlainText(
                json.dumps(
                    self.netconf_yang_visible_modules[row], ensure_ascii=False, indent=2
                )
            )

    def _yang_metadata_selected(self, row: int, *_: object) -> None:
        if 0 <= row < len(self.netconf_yang_metadata):
            self.response_text.setPlainText(
                json.dumps(self.netconf_yang_metadata[row], ensure_ascii=False, indent=2)
            )

    def _discover_netconf_streams(self) -> None:
        endpoint_id = self.target_combo.currentData()
        if not endpoint_id:
            self._show_error("TARGET_REQUIRED", "먼저 NETCONF 대상을 등록하고 선택하세요.")
            return
        self._start(
            "NETCONF 알림 스트림 검색",
            lambda: self.client.request(
                "POST",
                "/v1/netconf/streams/discover",
                payload={"endpoint_id": endpoint_id},
                mutation=True,
            ),
            self._netconf_streams_discovered,
            self.netconf_discover_button,
        )

    def _netconf_streams_discovered(self, response: CliApiResponse) -> None:
        inventory = response.body.get("inventory", {})
        if not isinstance(inventory, dict):
            self._show_error("RESPONSE_INVALID", "NETCONF 스트림 검색 결과가 올바르지 않습니다.")
            return
        self.netconf_streams = [
            item for item in inventory.get("streams", []) if isinstance(item, dict)
        ]
        self.netconf_stream_combo.clear()
        for stream in self.netconf_streams:
            replay = "replay" if stream.get("replay_support") else "live"
            self.netconf_stream_combo.addItem(
                f"{stream.get('name', '-')} · {replay}", stream.get("name")
            )
        self.netconf_stream_summary.setText(f"{len(self.netconf_streams)}개")
        self.response_text.setPlainText(json.dumps(inventory, ensure_ascii=False, indent=2))
        self.status_label.setText(f"● NETCONF 알림 스트림 {len(self.netconf_streams)}개 확인")

    def _start_netconf_subscription(self) -> None:
        endpoint_id = self.target_combo.currentData()
        stream = self.netconf_stream_combo.currentData()
        if not endpoint_id or not stream:
            self._show_error("STREAM_REQUIRED", "대상을 선택하고 알림 스트림을 먼저 검색하세요.")
            return
        namespaces_text = self.netconf_xpath_namespaces.text().strip()
        try:
            namespaces = json.loads(namespaces_text) if namespaces_text else {}
        except json.JSONDecodeError:
            self._show_error("XPATH_NAMESPACE_INVALID", "XPath namespace는 JSON 객체로 입력하세요.")
            return
        if not isinstance(namespaces, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in namespaces.items()
        ):
            self._show_error("XPATH_NAMESPACE_INVALID", "XPath namespace는 문자열 키/값 JSON 객체여야 합니다.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "stream": stream,
            "filter_kind": self.netconf_notification_filter_kind.currentText(),
            "filter_value": self.netconf_notification_filter.toPlainText().strip(),
            "xpath_namespaces": namespaces,
            "start_time": self.netconf_replay_start.text().strip(),
            "stop_time": self.netconf_replay_stop.text().strip(),
        }
        self._start(
            "NETCONF 알림 구독 시작",
            lambda: self.client.request(
                "POST", "/v1/netconf/subscriptions", payload=payload, mutation=True
            ),
            self._netconf_subscription_started,
            self.netconf_subscribe_button,
        )

    def _netconf_subscription_started(self, response: CliApiResponse) -> None:
        subscription = response.body.get("subscription", {})
        self.response_text.setPlainText(json.dumps(subscription, ensure_ascii=False, indent=2))
        self.status_label.setText("● NETCONF 알림 구독 활성")
        self.netconf_notification_timer.start()
        self._load_netconf_notification_data()

    def _load_netconf_notification_data(self, *_: object) -> None:
        if not hasattr(self, "netconf_project") or self._tasks:
            return
        project_id = self.netconf_project.currentData()
        if not project_id:
            self.netconf_subscriptions = []
            self.netconf_notifications = []
            if hasattr(self, "netconf_subscription_table"):
                self._render_netconf_notification_data()
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[CliApiResponse, CliApiResponse]:
            subscriptions = self.client.request(
                "GET", f"/v1/netconf/subscriptions?project_id={encoded}"
            )
            _require_ok(subscriptions)
            notifications = self.client.request(
                "GET", f"/v1/netconf/notifications?project_id={encoded}&limit=200"
            )
            _require_ok(notifications)
            return subscriptions, notifications

        self.netconf_notification_timer.stop()
        self._start(
            "NETCONF 알림 상태 불러오기",
            operation,
            self._netconf_notification_data_loaded,
            announce=False,
        )

    def _netconf_notification_data_loaded(
        self, responses: tuple[CliApiResponse, CliApiResponse]
    ) -> None:
        subscriptions, notifications = responses
        self.netconf_subscriptions = [
            item for item in subscriptions.body.get("items", []) if isinstance(item, dict)
        ]
        self.netconf_notifications = [
            item for item in notifications.body.get("items", []) if isinstance(item, dict)
        ]
        self._render_netconf_notification_data()
        active = any(
            item.get("phase") in {"replaying", "live", "replay-complete"}
            for item in self.netconf_subscriptions
        )
        if active:
            self.netconf_notification_timer.start()

    def _render_netconf_notification_data(self) -> None:
        self.netconf_notification_count.setText(
            f"구독 {len(self.netconf_subscriptions)} / 알림 {len(self.netconf_notifications)}"
        )
        self.netconf_subscription_table.setRowCount(len(self.netconf_subscriptions))
        for row, item in enumerate(self.netconf_subscriptions):
            values = (
                item.get("device_name", "-"),
                item.get("stream", "-"),
                item.get("phase", "-"),
                item.get("notification_count", 0),
                item.get("error_code") or "-",
            )
            for column, value in enumerate(values):
                self.netconf_subscription_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )
        self.netconf_notification_table.setRowCount(len(self.netconf_notifications))
        for row, item in enumerate(self.netconf_notifications):
            values = (
                item.get("event_time", "-"),
                item.get("kind", "-"),
                item.get("device_name", "-"),
                item.get("phase_after", "-"),
                str(item.get("payload_sha256", "-"))[:16],
            )
            for column, value in enumerate(values):
                self.netconf_notification_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )
        self.netconf_stop_subscription_button.setEnabled(bool(self.netconf_subscriptions))
        self.netconf_notification_evidence_button.setEnabled(bool(self.netconf_notifications))

    def _stop_netconf_subscription(self) -> None:
        row = self.netconf_subscription_table.currentRow()
        if not 0 <= row < len(self.netconf_subscriptions):
            self._show_error("SUBSCRIPTION_REQUIRED", "종료할 NETCONF 구독을 선택하세요.")
            return
        subscription_id = self.netconf_subscriptions[row].get("subscription_id")
        self._start(
            "NETCONF 알림 구독 종료",
            lambda: self.client.request(
                "DELETE",
                f"/v1/netconf/subscriptions/{quote(str(subscription_id), safe='')}",
                mutation=True,
            ),
            self._netconf_subscription_stopped,
            self.netconf_stop_subscription_button,
        )

    def _netconf_subscription_stopped(self, response: CliApiResponse) -> None:
        self.response_text.setPlainText(
            json.dumps(response.body.get("subscription", {}), ensure_ascii=False, indent=2)
        )
        self.status_label.setText("● NETCONF 알림 구독 종료")
        self._load_netconf_notification_data()

    def _netconf_subscription_selected(self, row: int, *_: object) -> None:
        if 0 <= row < len(self.netconf_subscriptions):
            self.response_text.setPlainText(
                json.dumps(self.netconf_subscriptions[row], ensure_ascii=False, indent=2)
            )

    def _netconf_notification_selected(self, row: int, *_: object) -> None:
        if 0 <= row < len(self.netconf_notifications):
            self.response_text.setPlainText(
                json.dumps(self.netconf_notifications[row], ensure_ascii=False, indent=2)
            )

    def _view_netconf_notification_evidence(self) -> None:
        row = self.netconf_notification_table.currentRow()
        if not 0 <= row < len(self.netconf_notifications):
            self._show_error("NOTIFICATION_REQUIRED", "원문을 볼 NETCONF 알림을 선택하세요.")
            return
        notification_id = self.netconf_notifications[row].get("notification_id")
        self._start(
            "NETCONF 알림 원문 증적 복호화",
            lambda: self.client.request(
                "GET",
                f"/v1/netconf/notifications/{quote(str(notification_id), safe='')}/evidence",
            ),
            lambda response: self.response_text.setPlainText(
                json.dumps(response.body.get("evidence", {}), ensure_ascii=False, indent=2)
            ),
            self.netconf_notification_evidence_button,
        )

    def _preflight_write(self) -> None:
        endpoint_id = self.target_combo.currentData()
        config_xml = self.config_xml.toPlainText().strip()
        if not endpoint_id or not config_xml:
            self._show_error("INPUT_REQUIRED", "NETCONF 대상과 Config XML을 입력하세요.")
            return
        payload = {
            "endpoint_id": endpoint_id,
            "config_xml": config_xml,
            "confirmed_timeout_seconds": self.confirmed_timeout.value(),
            "write_mode": self.netconf_write_mode.currentData(),
        }
        self._start(
            "NETCONF 쓰기 사전 확인",
            lambda: self.client.request(
                "POST", "/v1/netconf/write-preflight", payload=payload, mutation=True
            ),
            self._preflight_ready,
            self.preflight_button,
        )

    def _preflight_ready(self, response: CliApiResponse) -> None:
        self.preflight = dict(response.body.get("preflight", {}))
        sequence = " → ".join(self.preflight.get("operation_sequence", []))
        expiry = self.preflight.get("approval_expires_at", "-")
        mode = (
            "안전 잠금"
            if self.preflight.get("write_mode") == "locked"
            else "Nokia Global 공유"
        )
        self.preflight_label.setText(
            f"사전 확인 통과 · {mode} · 승인 만료 {expiry}\n{sequence}"
        )
        self.response_text.setPlainText(json.dumps(self.preflight, ensure_ascii=False, indent=2))
        self.netconf_result_tabs.setCurrentIndex(2)
        self._update_write_enabled()

    def _execute_write(self) -> None:
        if self.preflight is None or not self.lab_opt_in.isChecked():
            self._show_error("APPROVAL_REQUIRED", "사전 확인과 Lab 대상 승인이 필요합니다.")
            return
        payload = {
            "endpoint_id": self.target_combo.currentData(),
            "config_xml": self.config_xml.toPlainText().strip(),
            "confirmed_timeout_seconds": self.confirmed_timeout.value(),
            "approval_binding_hash": self.preflight.get("approval_binding_hash"),
            "approval_expires_at": self.preflight.get("approval_expires_at"),
            "lab_opt_in": True,
            "write_mode": self.netconf_write_mode.currentData(),
            "global_shared_opt_in": self.global_shared_opt_in.isChecked(),
        }
        self._start(
            "NETCONF confirmed-commit 쓰기",
            lambda: self.client.request(
                "POST", "/v1/netconf/write", payload=payload, mutation=True
            ),
            lambda response: self._show_receipt(response.body.get("receipt", {})),
            self.write_button,
        )

    def _show_receipt(self, receipt: object) -> None:
        if not isinstance(receipt, dict):
            self._show_error("RESPONSE_INVALID", "NETCONF 실행 결과 형식이 올바르지 않습니다.")
            return
        self._render_netconf_response(receipt.get("response_xml"))
        execution_info = {
            key: value for key, value in receipt.items() if key != "response_xml"
        }
        self.response_text.setPlainText(
            json.dumps(execution_info, ensure_ascii=False, indent=2)
        )
        status = str(receipt.get("status", "완료"))
        if status != "PASSED":
            self.netconf_result_tabs.setCurrentIndex(2)
        ended = _timestamp_ns(receipt.get("ended_at_ns"))
        duration = receipt.get("duration_ms")
        duration_label = f"{duration} ms" if isinstance(duration, int | float) else "시간 미상"
        state = "성공" if status == "PASSED" else "실패"
        self.netconf_response_state_label.setText(
            f"{state} | 완료 {ended} | {duration_label}"
        )
        marker = "●" if status == "PASSED" else "!"
        detail = str(receipt.get("error_code") or status)
        self.status_label.setText(f"{marker} NETCONF {state}: {detail}")
        self._clear_preflight()
        self._load_receipts()

    def _load_receipts(self, *, announce: bool = False) -> None:
        if not hasattr(self, "results_project"):
            return
        project_id = self.results_project.currentData()
        if not project_id:
            self.receipts = []
            self.receipt_count.setText("0개")
            self.results_table.setRowCount(0)
            return
        encoded = quote(str(project_id), safe="")

        def operation() -> tuple[
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
        ]:
            netconf_response = self.client.request(
                "GET", f"/v1/netconf/receipts?project_id={encoded}"
            )
            _require_ok(netconf_response)
            cli_response = self.client.request("GET", f"/v1/cli/receipts?project_id={encoded}")
            _require_ok(cli_response)
            snmp_response = self.client.request("GET", f"/v1/snmp/receipts?project_id={encoded}")
            _require_ok(snmp_response)
            syslog_response = self.client.request(
                "GET", f"/v1/syslog/receipts?project_id={encoded}"
            )
            _require_ok(syslog_response)
            file_response = self.client.request(
                "GET", f"/v1/file-transfer/receipts?project_id={encoded}"
            )
            _require_ok(file_response)
            flow_response = self.client.request("GET", f"/v1/flow/receipts?project_id={encoded}")
            _require_ok(flow_response)
            ntp_response = self.client.request("GET", f"/v1/ntp/receipts?project_id={encoded}")
            _require_ok(ntp_response)
            radius_response = self.client.request(
                "GET", f"/v1/radius/receipts?project_id={encoded}"
            )
            _require_ok(radius_response)
            tacacs_response = self.client.request(
                "GET", f"/v1/tacacs/receipts?project_id={encoded}"
            )
            _require_ok(tacacs_response)
            return (
                netconf_response,
                cli_response,
                snmp_response,
                syslog_response,
                file_response,
                flow_response,
                ntp_response,
                radius_response,
                tacacs_response,
            )

        def loaded(responses: Any) -> None:
            self._receipts_loaded(responses)
            if announce:
                self.status_label.setText(
                    f"● 실행 기록 {len(self.receipts)}개 불러오기 완료"
                )

        self._start(
            "실행 기록 불러오기",
            operation,
            loaded,
            announce=announce,
        )

    def _receipts_loaded(
        self,
        responses: tuple[
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
            CliApiResponse,
        ],
    ) -> None:
        (
            netconf_response,
            cli_response,
            snmp_response,
            syslog_response,
            file_response,
            flow_response,
            ntp_response,
            radius_response,
            tacacs_response,
        ) = responses
        _require_ok(netconf_response)
        _require_ok(cli_response)
        _require_ok(snmp_response)
        _require_ok(syslog_response)
        _require_ok(file_response)
        _require_ok(flow_response)
        _require_ok(ntp_response)
        _require_ok(radius_response)
        _require_ok(tacacs_response)
        netconf_receipts = [
            {**item, "protocol": "netconf", "_evidence_protocol": "netconf"}
            for item in netconf_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        cli_receipts = [
            {**item, "_evidence_protocol": "cli"}
            for item in cli_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        snmp_receipts = [
            {**item, "protocol": "snmp", "_evidence_protocol": "snmp"}
            for item in snmp_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        syslog_receipts = [
            {**item, "protocol": "syslog", "_evidence_protocol": "syslog"}
            for item in syslog_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        file_receipts = [
            {**item, "_evidence_protocol": "file-transfer"}
            for item in file_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        flow_receipts = [
            {**item, "_evidence_protocol": "flow"}
            for item in flow_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        ntp_receipts = [
            {**item, "protocol": "ntp", "_evidence_protocol": "ntp"}
            for item in ntp_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        radius_receipts = [
            {**item, "protocol": "radius", "_evidence_protocol": "radius"}
            for item in radius_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        tacacs_receipts = [
            {**item, "protocol": "tacacs", "_evidence_protocol": "tacacs"}
            for item in tacacs_response.body.get("items", [])
            if isinstance(item, dict)
        ]
        self.receipts = sorted(
            netconf_receipts
            + cli_receipts
            + snmp_receipts
            + syslog_receipts
            + file_receipts
            + flow_receipts
            + ntp_receipts
            + radius_receipts
            + tacacs_receipts,
            key=lambda item: int(item.get("ended_at_ns", 0)),
            reverse=True,
        )
        self.receipt_count.setText(f"{len(self.receipts)}개")
        self.results_table.setRowCount(len(self.receipts))
        for row, receipt in enumerate(self.receipts):
            ended = int(receipt.get("ended_at_ns", 0))
            timestamp = (
                datetime.fromtimestamp(ended / 1_000_000_000)
                .astimezone()
                .isoformat(timespec="seconds")
                if ended
                else "-"
            )
            values = (
                receipt.get("status"),
                str(receipt.get("protocol", "-")).upper(),
                receipt.get("operation"),
                receipt.get("device_name"),
                receipt.get("endpoint"),
                receipt.get("duration_ms"),
                timestamp,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value or "-"))
                item.setData(Qt.ItemDataRole.UserRole, receipt.get("receipt_id"))
                self.results_table.setItem(row, column, item)

    def _open_evidence(self) -> None:
        row = self.results_table.currentRow()
        if row < 0 or not self.receipts:
            self._show_error("SELECTION_REQUIRED", "실행 기록을 선택하세요.")
            return
        receipt_id = self.receipts[row].get("receipt_id")
        protocol = self.receipts[row].get("_evidence_protocol", "netconf")
        self._start(
            "보호 증적 복호화",
            lambda: self.client.request("GET", f"/v1/{protocol}/receipts/{receipt_id}/evidence"),
            self._show_evidence_dialog,
        )

    def _show_evidence_dialog(self, response: CliApiResponse) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("보호된 프로토콜 증적")
        dialog.resize(900, 640)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(
            json.dumps(response.body.get("evidence", {}), ensure_ascii=False, indent=2)
        )
        _monospace(text)
        layout.addWidget(text)
        close = QPushButton("닫기")
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def _clear_preflight(self, *_: object) -> None:
        self.preflight = None
        if hasattr(self, "preflight_label"):
            self.preflight_label.setText("사전 확인을 실행해야 쓰기를 승인할 수 있습니다.")
            self._update_write_enabled()

    def _netconf_write_mode_changed(self, *_: object) -> None:
        shared = self.netconf_write_mode.currentData() == "global-shared"
        self.global_shared_opt_in.setVisible(shared)
        if not shared:
            self.global_shared_opt_in.setChecked(False)
            self.netconf_write_mode_note.setText(
                "candidate를 잠근 뒤 validate와 confirmed-commit을 실행합니다. "
                "Nokia MD-CLI에서 복사한 rpc/edit-config 전체 XML도 입력할 수 있습니다."
            )
            self.write_button.setText("안전 잠금 쓰기 실행")
        else:
            self.netconf_write_mode_note.setText(
                "candidate 잠금 없이 Global 공유 모드로 validate와 confirmed-commit을 실행합니다. "
                "동시에 들어온 다른 사용자의 candidate 변경이 함께 commit될 수 있으며, "
                "실패 시 공유 candidate 전체를 discard하지 않습니다."
            )
            self.write_button.setText("Global 공유 쓰기 실행")
        self._clear_preflight()

    def _clear_snmp_preflight(self, *_: object) -> None:
        self.snmp_preflight = None
        if hasattr(self, "snmp_preflight_label"):
            self.snmp_preflight_label.setText("사전 확인을 실행해야 SET을 승인할 수 있습니다.")
            self._update_snmp_set_enabled()

    def _update_snmp_set_enabled(self, *_: object) -> None:
        self.snmp_set_button.setEnabled(
            self.snmp_preflight is not None and self.snmp_lab_opt_in.isChecked()
        )

    def _update_write_enabled(self, *_: object) -> None:
        shared_ready = (
            self.netconf_write_mode.currentData() != "global-shared"
            or self.global_shared_opt_in.isChecked()
        )
        self.write_button.setEnabled(
            self.preflight is not None
            and self.lab_opt_in.isChecked()
            and shared_ready
        )

    def _start(
        self,
        label: str,
        operation: Callable[[], object],
        succeeded: Callable[[Any], None],
        button: QPushButton | None = None,
        *,
        announce: bool = True,
        failure: Callable[[str, str], None] | None = None,
    ) -> None:
        if announce:
            self.status_label.setText(f"◌ {label} 중")
        if button is not None:
            button.setEnabled(False)
        task = _ApiTask(operation)
        self._tasks.add(task)

        def done(value: object) -> None:
            self._tasks.discard(task)
            if button is not None:
                button.setEnabled(True)
            succeeded(value)

        def failed(code: str, message: str) -> None:
            self._tasks.discard(task)
            if button is not None:
                button.setEnabled(True)
            if failure is None:
                self._show_error(code, message)
            else:
                failure(code, message)

        task.signals.succeeded.connect(done)
        task.signals.failed.connect(failed)
        self.thread_pool.start(task)

    def _show_error(self, code: str, message: str) -> None:
        self.status_label.setText(f"! {code}: {message}")
        QMessageBox.warning(self, "작업을 완료하지 못했습니다", f"{message}\n\n오류 코드: {code}")

    def resizeEvent(self, event: QResizeEvent) -> None:
        compact = self.width() < self.tokens.number("breakpoint", "compact_navigation")
        self.navigation.setVisible(not compact)
        self.compact_navigation.setVisible(compact)
        self.data_path_label.setVisible(not compact)
        if hasattr(self, "netconf_quick_target_button"):
            quick_label = "대상 추가" if compact else "빠른 대상 추가"
            for button in (
                self.cli_quick_target_button,
                self.snmp_quick_target_button,
                self.netconf_quick_target_button,
            ):
                button.setText(quick_label)
            self.snmp_security_label.setVisible(not compact)
        vertical = self.width() < self.tokens.number("breakpoint", "hide_inspector")
        if hasattr(self, "scenario_page_title"):
            for widget in (
                self.scenario_page_title,
                self.scenario_project_label,
                self.scenario_actor_label,
                self.scenario_seed_label,
                self.scenario_version_label,
                self.scenario_versions,
            ):
                widget.setVisible(not compact)
            self.scenario_project.setMaximumWidth(110 if compact else 240)
            self.scenario_actor.setMaximumWidth(90 if compact else 150)
            self.scenario_preflight_button.setText(
                "사전확인" if compact else "사전 확인 및 버전 저장"
            )
            self.scenario_approve_button.setText("승인" if compact else "안전 승인")
        if hasattr(self, "run_page_title"):
            self.run_page_title.setVisible(not compact)
            self.run_project_label.setVisible(not compact)
            self.run_project.setMaximumWidth(150 if compact else 240)
            self.run_refresh_button.setText("갱신" if compact else "새로 고침")
            self.run_auto_refresh.setText("자동" if compact else "자동 갱신")
            self.run_last_refresh.setVisible(not compact)
            self.run_action_label.setVisible(not compact)
            self.run_verify_button.setText("검증" if compact else "증적 검증")
            self.run_export_button.setText("저장" if compact else "번들 저장")
            self.run_cancel_button.setText("취소" if compact else "선택 실행 취소")
        if hasattr(self, "analytics_page_title"):
            self.analytics_page_title.setVisible(not compact)
            self.analytics_project_label.setVisible(not compact)
            self.analytics_project.setMaximumWidth(150 if compact else 240)
            self.analytics_retention_button.setText(
                "Retention" if compact else "Retention 관리"
            )
            self.analytics_backup_button.setText(
                "백업" if compact else "Closed backup"
            )
            self.portability_button.setText(
                "이동" if compact else "Workspace 이동"
            )
            self.analytics_import_button.setText(
                "JSONL" if compact else "JSONL 가져오기" if vertical else "Canonical JSONL 가져오기"
            )
            self.analytics_sync_button.setText(
                "동기화" if compact else "수집 동기화" if vertical else "SQLite 수집 동기화"
            )
            self.analytics_next_button.setText("다음" if vertical else "다음 페이지")
            self.analytics_export_button.setText("저장" if vertical else "현재 페이지 저장")
        if hasattr(self, "netconf_splitter"):
            self.netconf_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "netconf_yang_query_button"):
            self.netconf_yang_query_button.setText("조회" if vertical else "인벤토리 조회")
            self.netconf_yang_filter_label.setVisible(not vertical)
            self.netconf_yang_summary.setVisible(not vertical)
        if hasattr(self, "cli_splitter"):
            self.cli_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "snmp_splitter"):
            self.snmp_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "syslog_splitter"):
            self.syslog_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "file_splitter"):
            self.file_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "file_sftp_tree"):
            self.file_sftp_tree.setColumnHidden(1, compact)
            self.file_sftp_tree.setColumnHidden(2, compact)
            self.file_sftp_tree.setColumnHidden(3, vertical)
            self.file_sftp_tree.setColumnHidden(4, vertical)
            self.file_sftp_add_target.setText("추가" if compact else "대상 추가")
            self.file_sftp_refresh.setText("갱신" if compact else "새로 고침")
            self.file_sftp_upload.setText("업로드" if compact else "파일 선택 업로드")
            self.file_sftp_download.setText("다운로드" if compact else "선택 다운로드")
        if hasattr(self, "file_ftp_browser_tree"):
            self.file_ftp_browser_tree.setColumnHidden(1, compact)
            self.file_ftp_browser_tree.setColumnHidden(2, compact)
            self.file_ftp_browser_tree.setColumnHidden(3, vertical)
            self.file_ftp_browser_tree.setColumnHidden(4, vertical)
            self.file_ftp_browser_refresh.setText("갱신" if compact else "새로 고침")
            self.file_ftp_browser_upload.setText(
                "업로드" if compact else "파일 선택 업로드"
            )
            self.file_ftp_browser_download.setText(
                "다운로드" if compact else "선택 다운로드"
            )
            self.file_ftp_browser_host.setCursorPosition(0)
            self.file_ftp_browser_lab.setText(
                "Lab 장비 파일 전송 동의"
                if compact
                else "입력한 Lab 장비에서 FTP/FTPS 파일을 읽거나 쓰는 데 동의합니다."
            )
        if hasattr(self, "flow_splitter"):
            self.flow_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "ntp_splitter"):
            self.ntp_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "radius_splitter"):
            self.radius_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "tacacs_splitter"):
            self.tacacs_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "nms_splitters"):
            for splitter in self.nms_splitters:
                splitter.setOrientation(
                    Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
                )
        if hasattr(self, "inventory_import_splitter"):
            self.inventory_import_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "scenario_splitter"):
            self.scenario_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "run_detail_splitter"):
            self.run_detail_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "analytics_splitter"):
            self.analytics_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
        if hasattr(self, "windows_preflight_splitter"):
            self.windows_preflight_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
            self.windows_preflight_result.setColumnHidden(2, vertical)
            self.windows_preflight_result.header().setSectionResizeMode(
                0, QHeaderView.ResizeMode.ResizeToContents
            )
            self.windows_preflight_result.header().setSectionResizeMode(
                1, QHeaderView.ResizeMode.ResizeToContents
            )
            if not vertical:
                self.windows_preflight_result.header().setSectionResizeMode(
                    2, QHeaderView.ResizeMode.ResizeToContents
                )
            self.windows_preflight_result.header().setSectionResizeMode(
                3, QHeaderView.ResizeMode.Stretch
            )
        if hasattr(self, "performance_splitter"):
            self.performance_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
            self.performance_profile_table.setColumnHidden(3, compact)
            self.performance_result_tree.setColumnHidden(2, vertical)
            self.performance_result_tree.setColumnHidden(3, vertical)
            self.performance_refresh_button.setText(
                "갱신" if compact else "프로필 새로 고침"
            )
            self.performance_open_plan_button.setText(
                "계획" if compact else "계획 JSON 열기"
            )
            self.performance_open_observations_button.setText(
                "측정" if compact else "측정 JSON 열기"
            )
            self.performance_evaluate_button.setText(
                "판정" if compact else "측정 증거 판정"
            )
            self.performance_save_button.setText(
                "저장" if compact else "판정 JSON 저장"
            )
        if hasattr(self, "vault_splitter"):
            self.vault_splitter.setOrientation(
                Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal
            )
            self.vault_table.setColumnHidden(2, vertical)
            self.vault_table.setColumnHidden(4, compact)
            self.vault_table.setColumnHidden(5, vertical)
            self.vault_audit_table.setColumnHidden(2, compact)
            self.vault_audit_table.setColumnHidden(3, compact)
            self.vault_refresh_button.setText(
                "갱신" if compact else "Vault 새로 고침"
            )
            self.vault_save_button.setText(
                "교체" if compact and self.vault_selected_credential is not None
                else "저장" if compact
                else "선택 자격 증명 교체"
                if self.vault_selected_credential is not None
                else "새 자격 증명 저장"
            )
            self.vault_delete_button.setText(
                "폐기" if compact else "선택 항목 폐기"
            )
            self.vault_delete_confirm.setText(
                "폐기 영향 확인"
                if vertical
                else "선택 자격 증명을 폐기하면 기존 참조가 실패할 수 있음을 확인합니다."
            )
        super().resizeEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._tasks:
            QMessageBox.information(
                self,
                "작업 진행 중",
                "프로토콜 실행 또는 저장 작업이 끝난 뒤 프로그램을 닫아 주세요.",
            )
            event.ignore()
            return
        if self.analytics_backup_active:
            QMessageBox.information(
                self,
                "Closed backup 진행 중",
                "백업과 검증이 완료될 때까지 기다린 뒤 프로그램을 종료하세요.",
            )
            event.ignore()
            return
        if self.portability_active:
            QMessageBox.information(
                self,
                "Workspace 이동 진행 중",
                "패키지 검사 또는 가져오기가 완료될 때까지 기다린 뒤 프로그램을 종료하세요.",
            )
            event.ignore()
            return
        monitored = next(
            (
                run
                for run in self.scenario_runs
                if str(run.get("id", "")) == self._monitored_run_id
            ),
            None,
        )
        terminal = {
            "PASSED", "FAILED", "INCONCLUSIVE", "ERROR", "CANCELLED", "ABORTED",
            "ABORTED_ENGINE_CRASH",
        }
        if self._monitored_run_id and (
            monitored is None or str(monitored.get("state", "")) not in terminal
        ):
            QMessageBox.information(
                self,
                "시나리오 실행 중",
                "실행을 취소하거나 완료될 때까지 기다린 뒤 프로그램을 종료하세요.",
            )
            event.ignore()
            return
        self.run_refresh_timer.stop()
        self.analytics_backup_timer.stop()
        self.portability_timer.stop()
        if self.close_runtime:
            self.runtime.close()
        event.accept()


def _comma_values(value: str) -> tuple[str, ...]:
    values = tuple(item.strip() for item in value.split(",") if item.strip())
    if len(set(values)) != len(values):
        raise ValueError("필터 값은 중복될 수 없습니다.")
    return values


def _format_file_size(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return "-"
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


def _optional_non_negative_int(value: str, label: str) -> int | None:
    text = value.strip()
    if not text:
        return None
    try:
        result = int(text)
    except ValueError as cause:
        raise ValueError(f"{label} 값은 정수여야 합니다.") from cause
    if result < 0:
        raise ValueError(f"{label} 값은 0 이상이어야 합니다.")
    return result


def _atomic_write_selected_file(destination: Path, content: bytes) -> None:
    if not destination.parent.is_dir():
        raise ValueError("선택한 저장 디렉터리가 존재하지 않습니다.")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def _page_title(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("PageTitle")
    label.setWordWrap(True)
    label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    return label


def _default_scenario_yaml() -> str:
    return """schema_version: \"1.0\"
id: local-smoke-test
name: Local smoke test
run_timeout: 30s
safety:
  classes: [READ_ONLY]
setup:
  - id: prepare
    action: core.pass
    with:
      phase: setup
steps:
  - id: verify-input
    action: assert.equals
    with:
      actual: \"${params.expected}\"
      expected: ready
assertions:
  - id: confirm
    action: assert.contains
    with:
      container: verification-ready
      expected: ready
cleanup:
  - id: cleanup
    action: core.pass
    with:
      phase: cleanup
"""


_FLOW_FIELD_LABELS = {
    "received_at_ns": "수신 시각",
    "wire_protocol": "프로토콜",
    "exporter_address": "Exporter 주소",
    "exporter_port": "Exporter 포트",
    "exporter_scope": "Exporter 범위",
    "sequence": "Sequence 분석",
    "header": "프로토콜 Header",
    "records": "Flow Records",
    "record_count": "Record 개수",
    "template_events": "Template Events",
    "quarantine_events": "격리 Events",
    "raw_sha256": "원본 SHA-256",
    "version": "Version",
    "count": "Count",
    "sys_uptime_ms": "System Uptime (ms)",
    "unix_seconds": "Export UNIX Seconds",
    "sequence_number": "Sequence Number",
    "source_id": "Source ID",
    "template_id": "Template ID",
    "observation_domain_id": "Observation Domain ID",
    "source_address": "Source Address",
    "destination_address": "Destination Address",
    "source_port": "Source Port",
    "destination_port": "Destination Port",
    "protocol": "IP Protocol",
    "packet_count": "Packets",
    "octet_count": "Bytes",
    "input_interface": "Input Interface",
    "output_interface": "Output Interface",
    "start_time": "Flow Start",
    "end_time": "Flow End",
    "name": "필드 이름",
    "value": "값",
    "length": "길이",
    "hex": "Hex",
}


def _populate_flow_packet_tree(tree: QTreeWidget, observation: Mapping[str, Any]) -> None:
    tree.clear()
    raw_hex = str(observation.get("raw_hex", ""))
    try:
        wire_length = len(bytes.fromhex(raw_hex))
    except ValueError:
        wire_length = 0
    frame = QTreeWidgetItem(tree, ["Frame", f"{wire_length} bytes on wire"])
    _add_flow_tree_value(frame, "수신 시각", _timestamp_ns(observation.get("received_at_ns")))
    _add_flow_tree_value(frame, "원본 SHA-256", observation.get("raw_sha256", "-"))
    exporter = QTreeWidgetItem(
        tree,
        [
            "Exporter",
            f"{observation.get('exporter_address', '-')}:{observation.get('exporter_port', '-')}",
        ],
    )
    _add_flow_tree_value(exporter, "exporter_scope", observation.get("exporter_scope", {}))
    protocol = str(observation.get("wire_protocol", "Flow")).upper()
    protocol_item = QTreeWidgetItem(tree, [protocol, "Decoded packet"])
    records = observation.get("records", [])
    if isinstance(records, list) and records:
        conversation = QTreeWidgetItem(tree, ["통신 요약", f"{len(records)} records"])
        for index, record in enumerate(records, 1):
            if isinstance(record, Mapping):
                _add_flow_conversation(conversation, index, record)
        conversation.setExpanded(True)
    _add_flow_tree_value(protocol_item, "header", observation.get("header", {}))
    _add_flow_tree_value(protocol_item, "sequence", observation.get("sequence", {}))
    _add_flow_tree_value(
        protocol_item, "template_events", observation.get("template_events", [])
    )
    _add_flow_tree_value(protocol_item, "records", observation.get("records", []))
    quarantines = observation.get("quarantine_events", [])
    if quarantines:
        _add_flow_tree_value(protocol_item, "quarantine_events", quarantines)
    for item in (frame, exporter, protocol_item):
        item.setExpanded(True)


def _add_flow_conversation(parent: QTreeWidgetItem, index: int, record: Mapping[str, Any]) -> None:
    values = _flow_record_values(record)
    source_ip = _flow_value(values, "sourceaddress", "sourceipv4address", "sourceipv6address")
    destination_ip = _flow_value(
        values, "destinationaddress", "destinationipv4address", "destinationipv6address"
    )
    source_port = _flow_value(values, "sourceport", "sourcetransportport")
    destination_port = _flow_value(values, "destinationport", "destinationtransportport")
    source_mac = _flow_value(values, "sourcemac", "sourcemacaddress")
    destination_mac = _flow_value(values, "destinationmac", "destinationmacaddress")
    protocol = _flow_value(values, "protocol", "protocolidentifier", "ipprotocol")
    protocol_text = _flow_protocol_text(protocol)
    source = _flow_endpoint_text(source_ip, source_port)
    destination = _flow_endpoint_text(destination_ip, destination_port)
    summary = QTreeWidgetItem(parent, [f"Flow {index}", f"{source}  →  {destination}"])
    source_item = QTreeWidgetItem(summary, ["출발지 (SRC)", source])
    QTreeWidgetItem(source_item, ["MAC", str(source_mac or "-")])
    QTreeWidgetItem(source_item, ["IP", str(source_ip or "-")])
    QTreeWidgetItem(source_item, ["포트", str(source_port or "-")])
    destination_item = QTreeWidgetItem(summary, ["목적지 (DST)", destination])
    QTreeWidgetItem(destination_item, ["MAC", str(destination_mac or "-")])
    QTreeWidgetItem(destination_item, ["IP", str(destination_ip or "-")])
    QTreeWidgetItem(destination_item, ["포트", str(destination_port or "-")])
    QTreeWidgetItem(summary, ["프로토콜", protocol_text])
    summary.setExpanded(True)
    source_item.setExpanded(True)
    destination_item.setExpanded(True)


def _flow_record_values(record: Mapping[str, Any]) -> dict[str, object]:
    values = {
        "".join(character for character in str(key).lower() if character.isalnum()): value
        for key, value in record.items()
        if key != "fields"
    }
    fields = record.get("fields", [])
    if isinstance(fields, list):
        for field in fields:
            if not isinstance(field, Mapping):
                continue
            name = "".join(
                character
                for character in str(field.get("name", "")).lower()
                if character.isalnum()
            )
            if name:
                values[name] = field.get("value")
    return values


def _flow_value(values: Mapping[str, object], *names: str) -> object | None:
    for name in names:
        value = values.get(name)
        if value is not None and value != "":
            return value
    return None


def _flow_endpoint_text(address: object | None, port: object | None) -> str:
    host = str(address or "-")
    return f"{host}:{port}" if port not in {None, ""} else host


def _flow_protocol_text(value: object | None) -> str:
    names = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}
    try:
        number = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(value or "-")
    name = names.get(number)
    return f"{name} ({number})" if name else str(number)


def _add_flow_tree_value(parent: QTreeWidgetItem, key: str, value: object) -> None:
    label = _FLOW_FIELD_LABELS.get(key, key.replace("_", " "))
    if isinstance(value, Mapping):
        item = QTreeWidgetItem(parent, [label, f"{len(value)} fields"])
        for child_key, child_value in value.items():
            if child_key == "raw_hex":
                continue
            _add_flow_tree_value(item, str(child_key), child_value)
        return
    if isinstance(value, list | tuple):
        item = QTreeWidgetItem(parent, [label, f"{len(value)} items"])
        for index, child_value in enumerate(value, 1):
            _add_flow_tree_value(item, f"Record {index}", child_value)
        return
    if isinstance(value, bool):
        display = "Yes" if value else "No"
    elif value is None:
        display = "-"
    else:
        display = str(value)
    QTreeWidgetItem(parent, [label, display])


def _flow_hex_dump(raw_hex: str) -> str:
    try:
        payload = bytes.fromhex(raw_hex)
    except ValueError:
        return "원본 패킷 Hex 데이터가 올바르지 않습니다."
    if not payload:
        return "원본 패킷 바이트가 없습니다."
    lines = ["Offset    Hex bytes                                         ASCII"]
    for offset in range(0, len(payload), 16):
        chunk = payload[offset : offset + 16]
        hexadecimal = " ".join(f"{byte:02X}" for byte in chunk)
        ascii_text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        lines.append(f"{offset:08X}  {hexadecimal:<47}  {ascii_text}")
    return "\n".join(lines)


def _monospace(widget: QWidget) -> None:
    font = QFont("Cascadia Mono")
    font.setFamilies(["Cascadia Mono", "Consolas", "D2Coding"])
    font.setPixelSize(13)
    widget.setFont(font)


def _require_ok(response: CliApiResponse) -> None:
    if response.status < 400:
        return
    error = response.body.get("error", {})
    if isinstance(error, dict):
        raise RuntimeError(f"{error.get('code', 'API_ERROR')}: {error.get('message', '')}")
    raise RuntimeError("Local API request failed")


def _api_error_code(response: CliApiResponse) -> str:
    error = response.body.get("error", {})
    return str(error.get("code", "")) if isinstance(error, dict) else ""


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _snmp_oid_label(oid: str) -> str:
    exact = _SNMP_OID_LABELS.get(oid)
    if exact is not None:
        return exact
    for root, label in _SNMP_OID_LABELS.items():
        if root.endswith(".0"):
            continue
        if oid.startswith(f"{root}."):
            index = oid[len(root) + 1 :]
            return f"{label}[{index}]"
    return "미해석 OID"


def _timestamp_ns(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        return "-"
    return (
        datetime.fromtimestamp(value / 1_000_000_000)
        .astimezone()
        .isoformat(timespec="seconds")
    )


def _xml_local_name(tag: object) -> str:
    value = str(tag)
    if value.startswith("{") and "}" in value:
        return value.split("}", 1)[1]
    return value


def _ns_to_ms(value: object) -> str:
    if value is None or isinstance(value, bool) or not isinstance(value, int | float):
        return "-"
    if abs(value) < 500:
        value = 0
    return f"{value / 1_000_000:.3f}"


def _format_ns(value: object) -> str:
    milliseconds = _ns_to_ms(value)
    return "-" if milliseconds == "-" else f"{milliseconds} ms"


def _duration_label(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        return "-"
    seconds = value / 1_000_000_000
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds / 3600:g}시간"
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds / 60:g}분"
    return f"{seconds:g}초"
