"""Embedded local runtime used by the interactive desktop workbench."""

from __future__ import annotations

import json
import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path

from netverify.api import BootstrapCredential, BootstrapTokenAuthority, LocalApiServer
from netverify.api.runtime import RepositoryApiRuntime
from netverify.cli.client import LocalApiClient
from netverify.engine import (
    InventoryImportService,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
)
from netverify.evidence import RepositoryEvidenceService
from netverify.security import (
    CurrentUserProjectDataKeyVault,
    EvidenceProtectionService,
    FilesystemEvidenceProtectionStore,
    InteractiveCredentialVault,
)
from netverify.storage import SqliteRepository, WorkspaceExportResult, WorkspacePortabilityService

from .api import WorkbenchApiApplication
from .analytics_service import AnalyticsWorkbenchService
from .cli_service import CliWorkbenchService
from .credential_service import CredentialWorkbenchService
from .file_transfer_service import FileTransferWorkbenchService
from .flow_service import FlowWorkbenchService
from .netconf_service import NetconfWorkbenchService
from .nms_service import NmsWorkbenchService
from .ntp_service import NtpWorkbenchService
from .performance_service import PerformanceWorkbenchService
from .radius_service import RadiusWorkbenchService
from .scenario_service import ScenarioWorkbenchService
from .snmp_service import SnmpWorkbenchService
from .syslog_service import SyslogWorkbenchService
from .tacacs_service import TacacsWorkbenchService
from .windows_preflight_service import WindowsPreflightWorkbenchService


@dataclass(frozen=True, slots=True)
class WorkbenchRuntimeConfig:
    data_root: Path
    manifest_path: Path

    @classmethod
    def default(cls) -> WorkbenchRuntimeConfig:
        override = os.environ.get("NVS_DATA_DIR")
        if override:
            root = Path(override).resolve()
        else:
            local_app_data = os.environ.get("LOCALAPPDATA")
            if not local_app_data:
                raise RuntimeError("LOCALAPPDATA is required for the desktop runtime")
            root = (Path(local_app_data) / "NetVerifyStudio").resolve()
        return cls(root, _manifest_path())


class WorkbenchRuntime:
    """Own database, encrypted stores, API authentication, and loopback server."""

    def __init__(self, config: WorkbenchRuntimeConfig | None = None) -> None:
        self.config = WorkbenchRuntimeConfig.default() if config is None else config
        self.config.data_root.mkdir(parents=True, exist_ok=True)
        self._repository = SqliteRepository(self.config.data_root / "netverify.sqlite3")
        self._syslog_repository = SqliteRepository(self.config.data_root / "netverify.sqlite3")
        self._flow_repository = SqliteRepository(self.config.data_root / "netverify.sqlite3")
        inventory = RepositoryProjectDeviceService(self._repository)
        inventory_imports = InventoryImportService(inventory, self._repository)
        runs = RepositoryRunStateService(self._repository)
        evidence = RepositoryEvidenceService(self._repository, self._repository)
        api_runtime = RepositoryApiRuntime(self._repository)
        vault = InteractiveCredentialVault(self.config.data_root / "vault")
        self._credentials = CredentialWorkbenchService(vault)
        evidence_store = FilesystemEvidenceProtectionStore(
            self.config.data_root / "protected-evidence"
        )
        key_vault = CurrentUserProjectDataKeyVault(self.config.data_root / "project-keys")
        protection = EvidenceProtectionService(evidence_store, key_vault, evidence_store)
        self._analytics = AnalyticsWorkbenchService(
            inventory,
            self._repository,
            self.config.data_root / "analytics",
        )
        netconf = NetconfWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "receipts",
        )
        self._netconf = netconf
        cli = CliWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "cli-receipts",
        )
        snmp = SnmpWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "snmp-receipts",
            self._repository,
        )
        self._snmp = snmp
        self._file_transfer = FileTransferWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "file-transfer-receipts",
        )
        self._flow = FlowWorkbenchService(
            inventory,
            self._flow_repository,
            protection,
            self.config.data_root / "flow-receipts",
        )
        self._ntp = NtpWorkbenchService(
            inventory,
            protection,
            self.config.data_root / "ntp-receipts",
        )
        self._radius = RadiusWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "radius-receipts",
        )
        self._tacacs = TacacsWorkbenchService(
            inventory,
            vault,
            protection,
            self.config.data_root / "tacacs-receipts",
        )
        self._syslog = SyslogWorkbenchService(
            inventory,
            self._syslog_repository,
            protection,
            self.config.data_root / "syslog-receipts",
        )
        self._windows_preflight = WindowsPreflightWorkbenchService()
        self._performance = PerformanceWorkbenchService()
        self._nms = NmsWorkbenchService(
            inventory,
            self.config.manifest_path.read_bytes(),
            self._syslog,
            {
                "netconf": netconf.list_receipts,
                "cli": cli.list_receipts,
                "snmp": snmp.list_receipts,
                "file-transfer": self._file_transfer.list_receipts,
                "flow": self._flow.list_receipts,
                "ntp": self._ntp.list_receipts,
                "radius": self._radius.list_receipts,
                "tacacs": self._tacacs.list_receipts,
                "syslog": self._syslog.list_receipts,
            },
        )
        scenario = ScenarioWorkbenchService(
            inventory,
            runs,
            evidence,
            self._repository,
            cli=cli,
            snmp=snmp,
            netconf=netconf,
            syslog=self._syslog,
            file_transfer=self._file_transfer,
            flow=self._flow,
            ntp=self._ntp,
            radius=self._radius,
            tacacs=self._tacacs,
        )
        self._scenario = scenario
        self._authority = BootstrapTokenAuthority()
        self.credential: BootstrapCredential = self._authority.issue(
            process_id=os.getpid(),
            ttl_seconds=24 * 60 * 60,
        )
        application = WorkbenchApiApplication(
            auth=self._authority,
            analytics=self._analytics,
            inventory=inventory,
            inventory_imports=inventory_imports,
            runs=runs,
            evidence=evidence,
            runtime=api_runtime,
            cursor_secret=_load_or_create_secret(self.config.data_root / "cursor-secret.bin"),
            cli=cli,
            credentials=self._credentials,
            file_transfer=self._file_transfer,
            flow=self._flow,
            netconf=netconf,
            ntp=self._ntp,
            performance=self._performance,
            radius=self._radius,
            scenario=scenario,
            tacacs=self._tacacs,
            nms=self._nms,
            snmp=snmp,
            syslog=self._syslog,
            windows_preflight=self._windows_preflight,
            nms_inventory=self._nms.inventory,
            nms_status=self._nms.status,
            nms_alarms=self._nms.alarms,
            nms_timeline=self._nms.timeline,
            capability_manifest=_load_manifest(self.config.manifest_path),
        )
        self._server = LocalApiServer(application).start()
        self._closed = False

    @property
    def base_url(self) -> str:
        return self._server.base_url

    def client(self, *, timeout_seconds: float = 30.0) -> LocalApiClient:
        return LocalApiClient(
            self.base_url,
            self.credential.token,
            process_id=self.credential.process_id,
            timeout_seconds=timeout_seconds,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._server.close()
        self._scenario.close()
        self._netconf.close()
        self._snmp.close()
        self._file_transfer.close()
        self._flow.close()
        self._ntp.close()
        self._radius.close()
        self._tacacs.close()
        self._syslog.close()
        self._analytics.close()
        self._flow_repository.close()
        self._syslog_repository.close()
        self._repository.close()
        self._closed = True

    def export_closed_workspace(self, package_path: Path | str) -> WorkspaceExportResult:
        """Export only after every runtime writer and listener has been closed."""

        if not self._closed:
            raise RuntimeError("runtime must be closed before workspace export")
        return WorkspacePortabilityService(repository_path="netverify.sqlite3").export_workspace(
            self.config.data_root,
            package_path,
        )

    def __enter__(self) -> WorkbenchRuntime:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _load_or_create_secret(path: Path) -> bytes:
    if path.is_file():
        secret = path.read_bytes()
        if len(secret) >= 32:
            return secret
        raise RuntimeError("Local API cursor secret is invalid")
    secret = secrets.token_bytes(32)
    try:
        with path.open("xb") as stream:
            stream.write(secret)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        return _load_or_create_secret(path)
    return secret


def _load_manifest(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {"schema_version": "unavailable", "status": "unavailable"}
    return payload if isinstance(payload, dict) else {"status": "unavailable"}


def _manifest_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "data/build-capability-manifest.json"
    return Path(__file__).resolve().parents[3] / "docs/requirements/build-capability-manifest.json"
