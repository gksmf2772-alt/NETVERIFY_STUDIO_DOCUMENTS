"""Product-facing SNMP reads, approved writes, and local Agent workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.engine import ProjectDeviceService
from netverify.security import (
    CredentialKind,
    EvidenceProtectionService,
    InteractiveCredentialVault,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
    VaultAccessPurpose,
)
from netverify.snmp import (
    MibRegistry,
    MibRegistryError,
    SnmpAgentMibImporter,
    SnmpAgentMibImportError,
    SnmpAgentMibImportResult,
    SnmpAgentMibValue,
    SnmpAgentError,
    SnmpAgentPolicyError,
    SnmpExchange,
    SnmpOidFixture,
    SnmpV1V2Agent,
    SnmpManager,
    SnmpManagerError,
    SnmpNotificationOriginator,
    SnmpNotificationPlan,
    SnmpNotificationReceiver,
    SnmpSetApproval,
    SnmpSetExecutionError,
    SnmpSetExecutor,
    SnmpSetPlan,
    SnmpSetRule,
    SnmpTarget,
    SnmpValue,
    SnmpV3Exchange,
    SnmpV3AgentStateError,
    SnmpV3Error,
    SnmpV3MockAgent,
    SnmpV3Manager,
    SnmpV3Target,
    SnmpVarBind,
    SnmpVersion,
    SnmpVacmPolicy,
    SqliteSnmpV3EngineStore,
    SqliteUsmSaltStore,
    TcpSnmpTransport,
    UdpSnmpTransport,
    UsmCredentials,
    UsmEngineState,
    integer_value,
    octet_string_value,
    oid_value,
    parse_oid,
    sign_agent_legacy_policy,
    sign_legacy_policy,
    sign_mib_import_approval,
    sign_notification_legacy_policy,
    snmp_value_fingerprint,
    unsigned_value,
)
from netverify.storage import BulkObservationStore, DeviceRecord, EndpointRecord, new_uuid7

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "netverify-snmp-operation-receipt/v1"
_EVIDENCE_SCHEMA = "netverify-snmp-operation-evidence/v1"
_MAX_RECEIPTS = 500
_APPROVAL_TTL_NS = 5 * 60 * 1_000_000_000
_MAX_OIDS = 100
_MAX_WALK_VARBINDS = 1000
_MAX_NOTIFICATION_EVENTS = 200
_MAX_NOTIFICATION_COUNT = 100
_MAX_NOTIFICATION_RATE = 100.0
_MAX_NOTIFICATION_DURATION_SECONDS = 30.0
_NOTIFICATION_POLICY_TTL_NS = 60 * 1_000_000_000
_MAX_AGENT_FIXTURE_BYTES = 64 * 1024
_MAX_AGENT_ENTRIES = 500
_MAX_ACTIVE_AGENTS = 4
_MAX_AGENT_HISTORY = 20
_MAX_MIB_IMPORT_BYTES = 4 * 1024 * 1024
_MAX_MIB_IMPORT_INSTANCES = 10_000
_MAX_MIB_IMPORTS = 20


@dataclass(frozen=True, slots=True)
class _Target:
    project_id: str
    device: DeviceRecord
    endpoint: EndpointRecord
    settings: dict[str, Any]


@dataclass(slots=True)
class _NotificationReceiver:
    receiver_id: str
    project_id: str
    endpoint_id: str
    host: str
    port: int
    started_at_ns: int
    expires_at_ns: int
    receiver: SnmpNotificationReceiver
    community: SecretValue
    expiry_task: asyncio.Task[None] | None = None


@dataclass(slots=True)
class _AgentRecord:
    agent_id: str
    project_id: str
    endpoint_id: str
    version: str
    host: str
    port: int
    started_at_ns: int
    expires_at_ns: int
    entry_count: int
    writable_count: int
    fixture_count: int
    restart_state_policy: str
    mib_import_id: str | None
    mib_import: SnmpAgentMibImportResult | None
    agent: SnmpV1V2Agent | SnmpV3MockAgent | None
    secrets: tuple[SecretValue, ...]
    salt_store: SqliteUsmSaltStore | None = None
    engine_store: SqliteSnmpV3EngineStore | None = None
    state: str = "RUNNING"
    stopped_at_ns: int | None = None
    stats: dict[str, object] | None = None
    evidence: dict[str, object] | None = None
    expiry_task: asyncio.Task[None] | None = None


@dataclass(frozen=True, slots=True)
class _MibImportRecord:
    import_id: str
    project_id: str
    endpoint_id: str
    imported_at_ns: int
    receipt_id: str
    result: SnmpAgentMibImportResult


@dataclass(frozen=True, slots=True)
class _MibImportMaterial:
    manifest_raw: bytes
    source_raw: bytes
    instances_raw: bytes
    instances: tuple[SnmpAgentMibValue, ...]
    module: str
    revision: str
    manifest_sha256: str
    source_sha256: str
    instances_sha256: str


class _AsyncRuntime:
    """Keep SNMP notification sockets on one long-lived event loop."""

    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-snmp-notification-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("SNMP notification runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("SNMP notification runtime is not running")
        future: Future[Any] = asyncio.run_coroutine_threadsafe(operation, loop)
        return future.result(timeout=timeout)

    def close(self) -> None:
        loop = self._loop
        if loop is None:
            return
        loop.call_soon_threadsafe(loop.stop)
        self._thread.join(timeout=5)
        self._loop = None

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()


class _SnmpReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _required_text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        try:
            payload = json.loads(self._path(receipt_id).read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "SNMP_RECEIPT_NOT_FOUND", "요청한 SNMP 실행 기록을 찾을 수 없습니다.", status=404
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "SNMP_RECEIPT_INVALID", "SNMP 실행 기록을 읽을 수 없습니다.", status=500
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "SNMP_RECEIPT_INVALID", "SNMP 실행 기록 형식이 올바르지 않습니다.", status=500
            )
        return payload

    def list(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        records: list[dict[str, Any]] = []
        for path in self._root.glob("*.json"):
            if len(records) >= _MAX_RECEIPTS:
                break
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
                continue
            if project_id is None or payload.get("project_id") == project_id:
                records.append(payload)
        records.sort(key=lambda item: int(item.get("ended_at_ns", 0)), reverse=True)
        return tuple(records[:_MAX_RECEIPTS])

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(ch not in "0123456789abcdef-" for ch in receipt_id):
            raise WorkbenchServiceError(
                "SNMP_RECEIPT_ID_INVALID", "SNMP 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "SNMP_RECEIPT_ID_INVALID", "SNMP 실행 기록 경로가 올바르지 않습니다."
            )
        return path


class SnmpWorkbenchService:
    """Expose SNMP reads and explicitly approved mutations to the workbench."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        vault: InteractiveCredentialVault,
        protection: EvidenceProtectionService,
        receipts_root: Path,
        observation_store: BulkObservationStore,
    ) -> None:
        if not isinstance(vault, InteractiveCredentialVault):
            raise TypeError("vault must be InteractiveCredentialVault")
        if not isinstance(protection, EvidenceProtectionService):
            raise TypeError("protection must be EvidenceProtectionService")
        if not isinstance(observation_store, BulkObservationStore):
            raise TypeError("observation_store must implement BulkObservationStore")
        self._inventory = inventory
        self._vault = vault
        self._protection = protection
        self._observation_store = observation_store
        self._receipts = _SnmpReceiptStore(receipts_root)
        self._usm_salt_path = (receipts_root.parent / "snmp-usm-salts.sqlite3").resolve()
        self._agent_state_root = (receipts_root.parent / "snmp-agent-state").resolve()
        self._agent_state_root.mkdir(parents=True, exist_ok=True)
        self._legacy_signer = Ed25519PrivateKey.generate()
        self._notification_async = _AsyncRuntime()
        self._notification_receivers: dict[str, _NotificationReceiver] = {}
        self._agents: dict[str, _AgentRecord] = {}
        self._mib_importers: dict[str, SnmpAgentMibImporter] = {}
        self._mib_imports: dict[str, _MibImportRecord] = {}
        self._closed = False

    def create_community_credential(self, *, label: str, community: str) -> dict[str, object]:
        label = _required_text(label, "label")
        community = _required_text(community, "community")
        if len(community.encode("utf-8")) > 255:
            raise WorkbenchServiceError("SNMP_COMMUNITY_INVALID", "SNMP community가 너무 깁니다.")
        credential_id = new_uuid7()
        secret = SecretValue(community)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.SNMP_COMMUNITY,
                label=label,
                public_fields={},
                secret_fields={"community": secret},
            )
        finally:
            secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "version": metadata.version,
        }

    def create_usm_credential(
        self,
        *,
        label: str,
        user_name: str,
        auth_passphrase: str,
        privacy_passphrase: str,
    ) -> dict[str, object]:
        label = _required_text(label, "label")
        user_name = _required_text(user_name, "user_name")
        auth_passphrase = _required_text(auth_passphrase, "auth_passphrase")
        privacy_passphrase = _required_text(privacy_passphrase, "privacy_passphrase")
        if not 1 <= len(user_name.encode("utf-8")) <= 32:
            raise WorkbenchServiceError(
                "SNMP_USM_USER_INVALID", "SNMPv3 USM 사용자 이름은 UTF-8 기준 1~32바이트여야 합니다."
            )
        for name, value in (("인증", auth_passphrase), ("암호화", privacy_passphrase)):
            if not 8 <= len(value.encode("utf-8")) <= 255:
                raise WorkbenchServiceError(
                    "SNMP_USM_PASSPHRASE_INVALID",
                    f"SNMPv3 {name} 암호는 UTF-8 기준 8~255바이트여야 합니다.",
                )
        credential_id = new_uuid7()
        auth_secret = SecretValue(auth_passphrase)
        privacy_secret = SecretValue(privacy_passphrase)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.SNMP_USM,
                label=label,
                public_fields={
                    "user_name": user_name,
                    "security_level": "authPriv",
                    "auth_protocol": "HMAC-SHA-256-192",
                    "privacy_protocol": "AES-128-CFB",
                },
                secret_fields={
                    "auth_passphrase": auth_secret,
                    "privacy_passphrase": privacy_secret,
                },
            )
        finally:
            auth_secret.clear()
            privacy_secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "version": metadata.version,
        }

    def list_targets(self, project_id: str) -> tuple[dict[str, object], ...]:
        project_id = _required_text(project_id, "project_id")
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        return tuple(
            _target_json(item.device, endpoint)
            for item in inventory.devices
            for endpoint in item.endpoints
            if endpoint.protocol.casefold() == "snmp"
        )

    def preflight_mib_import(
        self,
        *,
        endpoint_id: str,
        manifest_json: str,
        mib_source: str,
        instances_json: str,
    ) -> dict[str, object]:
        self._require_open()
        target = self._target(endpoint_id)
        self._require_loopback_target(target, "MIB import")
        material = _mib_import_material(manifest_json, mib_source, instances_json)
        now = time.time_ns()
        expires_at_ns = now + _APPROVAL_TTL_NS
        preview_approval = sign_mib_import_approval(
            approval_id=f"preview-{new_uuid7()}",
            module=material.module,
            revision=material.revision,
            manifest_sha256=material.manifest_sha256,
            mib_source_sha256=material.source_sha256,
            issued_at_ns=now,
            expires_at_ns=expires_at_ns,
            private_key=self._legacy_signer,
        )
        try:
            preview = SnmpAgentMibImporter().import_module(
                material.manifest_raw,
                material.source_raw,
                material.instances,
                approval=preview_approval,
                approval_public_key=self._legacy_signer.public_key(),
                now_ns=now,
            )
        except SnmpAgentMibImportError as cause:
            raise WorkbenchServiceError(cause.code, str(cause)) from cause
        return {
            "endpoint_id": target.endpoint.id,
            "project_id": target.project_id,
            "approval_binding_hash": _mib_import_binding(target.endpoint.id, material),
            "approval_expires_at_ns": expires_at_ns,
            "module": preview.module,
            "revision": preview.revision,
            "source": preview.source,
            "license": preview.license,
            "manifest_sha256": preview.manifest_sha256,
            "mib_source_sha256": preview.mib_source_sha256,
            "instances_sha256": material.instances_sha256,
            "fixture_sha256": preview.fixture_sha256,
            "instance_count": len(preview.instances),
            "writable_count": len(preview.writable_oids),
        }

    def import_mib(
        self,
        *,
        endpoint_id: str,
        manifest_json: str,
        mib_source: str,
        instances_json: str,
        approval_binding_hash: str,
        approval_expires_at_ns: int,
        approval_confirmed: bool,
    ) -> dict[str, object]:
        self._require_open()
        if approval_confirmed is not True:
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_APPROVAL_REQUIRED",
                "MIB manifest, source와 instance 값을 확인하고 import를 승인하세요.",
            )
        target = self._target(endpoint_id)
        self._require_loopback_target(target, "MIB import")
        material = _mib_import_material(manifest_json, mib_source, instances_json)
        expected_binding = _mib_import_binding(target.endpoint.id, material)
        if approval_binding_hash != expected_binding:
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_APPROVAL_MISMATCH",
                "MIB import 입력이 사전 확인 후 변경되었습니다.",
            )
        now = time.time_ns()
        if approval_expires_at_ns <= now or approval_expires_at_ns > now + _APPROVAL_TTL_NS:
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_APPROVAL_EXPIRED", "MIB import 사전 승인이 만료되었습니다."
            )
        project_imports = [
            item for item in self._mib_imports.values() if item.project_id == target.project_id
        ]
        if len(project_imports) >= _MAX_MIB_IMPORTS:
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_LIMIT_REACHED",
                f"프로젝트별 MIB import는 최대 {_MAX_MIB_IMPORTS}개입니다.",
            )
        approval = sign_mib_import_approval(
            approval_id=new_uuid7(),
            module=material.module,
            revision=material.revision,
            manifest_sha256=material.manifest_sha256,
            mib_source_sha256=material.source_sha256,
            issued_at_ns=now,
            expires_at_ns=approval_expires_at_ns,
            private_key=self._legacy_signer,
        )
        importer = self._mib_importers.setdefault(target.project_id, SnmpAgentMibImporter())
        try:
            result = importer.import_module(
                material.manifest_raw,
                material.source_raw,
                material.instances,
                approval=approval,
                approval_public_key=self._legacy_signer.public_key(),
                now_ns=now,
            )
        except SnmpAgentMibImportError as cause:
            raise WorkbenchServiceError(cause.code, str(cause)) from cause
        imported_at_ns = time.time_ns()
        receipt = self._finalize(
            target,
            operation="MIB_IMPORT",
            status="PASSED",
            started_at_ns=now,
            ended_at_ns=imported_at_ns,
            varbinds=(),
            error_code=None,
            error_message=None,
            request={
                "approval_binding_hash": expected_binding,
                "instances_sha256": material.instances_sha256,
                "manifest_sha256": material.manifest_sha256,
                "mib_source_sha256": material.source_sha256,
            },
            protocol_evidence={
                "mib_import": _mib_import_result_json(result, include_instances=True)
            },
        )
        record = _MibImportRecord(
            import_id=new_uuid7(),
            project_id=target.project_id,
            endpoint_id=target.endpoint.id,
            imported_at_ns=imported_at_ns,
            receipt_id=str(receipt["receipt_id"]),
            result=result,
        )
        self._mib_imports[record.import_id] = record
        return _mib_import_json(record)

    def list_mib_imports(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        project_id = _required_text(project_id, "project_id")
        if self._inventory.get_project(project_id) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        return tuple(
            _mib_import_json(item)
            for item in sorted(
                self._mib_imports.values(),
                key=lambda value: value.imported_at_ns,
                reverse=True,
            )
            if item.project_id == project_id
        )

    def start_agent(
        self,
        *,
        endpoint_id: str,
        fixture_json: str,
        mib_import_id: str,
        restart_state_policy: str,
        lease_seconds: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "SNMP_AGENT_LAB_OPT_IN_REQUIRED",
                "로컬 SNMP Agent listener 시작에는 Lab 대상 동의가 필요합니다.",
            )
        if not 10 <= lease_seconds <= 3600:
            raise WorkbenchServiceError(
                "SNMP_AGENT_LEASE_INVALID", "SNMP Agent lease는 10~3600초여야 합니다."
            )
        if restart_state_policy not in {"reset", "persist"}:
            raise WorkbenchServiceError(
                "SNMP_AGENT_RESTART_POLICY_INVALID",
                "restart 상태 정책은 reset 또는 persist여야 합니다.",
            )
        target = self._target(endpoint_id)
        if target.endpoint.transport.casefold() != "udp":
            raise WorkbenchServiceError(
                "SNMP_AGENT_TRANSPORT_INVALID", "로컬 SNMP Agent는 UDP endpoint가 필요합니다."
            )
        has_fixture = bool(fixture_json.strip())
        has_mib_import = bool(mib_import_id.strip())
        if has_fixture == has_mib_import:
            raise WorkbenchServiceError(
                "SNMP_AGENT_INPUT_INVALID",
                "Agent 입력으로 fixture JSON 또는 승인된 MIB import 하나만 선택하세요.",
            )
        mib_import: SnmpAgentMibImportResult | None = None
        selected_mib_import_id: str | None = None
        if has_mib_import:
            record = self._mib_imports.get(mib_import_id)
            if record is None:
                raise WorkbenchServiceError(
                    "SNMP_MIB_IMPORT_NOT_FOUND", "승인된 MIB import 결과를 찾을 수 없습니다."
                )
            if record.project_id != target.project_id:
                raise WorkbenchServiceError(
                    "SNMP_MIB_IMPORT_PROJECT_MISMATCH",
                    "MIB import 결과와 Agent endpoint의 프로젝트가 다릅니다.",
                )
            mib_import = record.result
            selected_mib_import_id = record.import_id
            entries = mib_import.agent_entries()
            writable = mib_import.writable_oids
            fixtures: dict[tuple[int, ...], SnmpOidFixture] = {}
            fixture_payload: dict[str, object] = {
                "mib_import_id": record.import_id,
                "import_sha256": mib_import.import_sha256,
            }
        else:
            entries, writable, fixtures, fixture_payload = _agent_fixture(fixture_json)
        if str(target.settings.get("version", "v2c")).casefold() == "v3" and fixtures:
            raise WorkbenchServiceError(
                "SNMP_V3_AGENT_FIXTURE_UNSUPPORTED",
                "v3 Agent는 값·쓰기·VACM·replay fixture만 지원하며 legacy fault fixture는 지원하지 않습니다.",
            )
        started_at_ns = time.time_ns()
        try:
            result = self._notification_async.submit(
                self._start_agent_async(
                    target=target,
                    entries=entries,
                    writable=writable,
                    fixtures=fixtures,
                    mib_import_id=selected_mib_import_id,
                    mib_import=mib_import,
                    restart_state_policy=restart_state_policy,
                    lease_seconds=lease_seconds,
                )
            )
            receipt = self._finalize(
                target,
                operation="AGENT_START",
                status="PASSED",
                started_at_ns=started_at_ns,
                ended_at_ns=time.time_ns(),
                varbinds=(),
                error_code=None,
                error_message=None,
                request={
                    "fixture": fixture_payload,
                    "restart_state_policy": restart_state_policy,
                    "lease_seconds": lease_seconds,
                },
                protocol_evidence={"agent": result},
            )
            return {**result, "receipt_id": receipt["receipt_id"]}
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_agents(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        project_id = _required_text(project_id, "project_id")
        if self._inventory.get_project(project_id) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        return self._notification_async.submit(self._list_agents_async(project_id))

    def stop_agent(self, agent_id: str) -> dict[str, object]:
        self._require_open()
        started_at_ns = time.time_ns()
        try:
            result = self._notification_async.submit(
                self._stop_agent_async(_required_text(agent_id, "agent_id"), state="STOPPED")
            )
            target = self._target(str(result["endpoint_id"]))
            receipt = self._finalize(
                target,
                operation="AGENT_STOP",
                status="PASSED",
                started_at_ns=started_at_ns,
                ended_at_ns=time.time_ns(),
                varbinds=(),
                error_code=None,
                error_message=None,
                request={"agent_id": agent_id},
                protocol_evidence={"agent": result},
            )
            return {**result, "receipt_id": receipt["receipt_id"]}
        except Exception as cause:
            code, message = _safe_error(cause)
            status = cause.status if isinstance(cause, WorkbenchServiceError) else 502
            raise WorkbenchServiceError(code, message, status=status) from cause

    def start_notification_receiver(
        self,
        *,
        endpoint_id: str,
        port: int,
        lease_seconds: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_LAB_OPT_IN_REQUIRED",
                "SNMP 알림 수신기 시작에는 Lab 대상 동의가 필요합니다.",
            )
        if not 0 <= port <= 65535:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_PORT_INVALID", "수신 포트는 0~65535여야 합니다."
            )
        if not 10 <= lease_seconds <= 3600:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_LEASE_INVALID", "수신 lease는 10~3600초여야 합니다."
            )
        target = self._target(endpoint_id)
        self._require_notification_udp(target)
        try:
            return self._notification_async.submit(
                self._start_notification_receiver_async(
                    target=target,
                    port=port,
                    lease_seconds=lease_seconds,
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_notification_receivers(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        project_id = _required_text(project_id, "project_id")
        if self._inventory.get_project(project_id) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        return self._notification_async.submit(
            self._list_notification_receivers_async(project_id)
        )

    def stop_notification_receiver(self, receiver_id: str) -> dict[str, object]:
        self._require_open()
        try:
            return self._notification_async.submit(
                self._stop_notification_receiver_async(
                    _required_text(receiver_id, "receiver_id")
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def send_notification(
        self,
        *,
        endpoint_id: str,
        receiver_id: str,
        version: str,
        kind: str,
        notification_oid: str,
        varbind_oid: str,
        varbind_type: str,
        varbind_value: str,
        count: int,
        rate_per_second: float,
        retry_count: int,
        timeout_seconds: float,
        seed: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_LAB_OPT_IN_REQUIRED",
                "SNMP Trap/Inform 전송은 Lab 대상 동의가 필요합니다.",
            )
        if not 1 <= count <= _MAX_NOTIFICATION_COUNT:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_COUNT_INVALID",
                f"전송 개수는 1~{_MAX_NOTIFICATION_COUNT}여야 합니다.",
            )
        if rate_per_second <= 0 or rate_per_second > _MAX_NOTIFICATION_RATE:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_RATE_INVALID",
                f"전송률은 0 초과 {_MAX_NOTIFICATION_RATE:g} 이하이어야 합니다.",
            )
        if count > 1 and (count - 1) / rate_per_second > _MAX_NOTIFICATION_DURATION_SECONDS:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_DURATION_EXCEEDED",
                f"계획된 전송 시간은 {_MAX_NOTIFICATION_DURATION_SECONDS:g}초를 넘을 수 없습니다.",
            )
        if not 0 <= retry_count <= 3 or not 0.05 <= timeout_seconds <= 10:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_RETRY_INVALID",
                "재시도는 0~3회, 응답 제한은 0.05~10초여야 합니다.",
            )
        target = self._target(endpoint_id)
        self._require_notification_udp(target)
        selected_version = _required_text(version, "version").casefold()
        selected_kind = _required_text(kind, "kind").casefold()
        if selected_version not in {"v1", "v2c"}:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_VERSION_INVALID", "Workbench 알림은 SNMP v1/v2c만 지원합니다."
            )
        if selected_kind not in {"trap", "inform"} or (
            selected_version == "v1" and selected_kind != "trap"
        ):
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_KIND_INVALID", "SNMP v1은 Trap만 전송할 수 있습니다."
            )
        try:
            parsed_notification_oid = parse_oid(
                _required_text(notification_oid, "notification_oid")
            )
            varbinds = (
                ()
                if not varbind_oid.strip()
                else (_change(varbind_oid, varbind_type, varbind_value),)
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_OID_INVALID", "알림 OID 형식이 올바르지 않습니다."
            ) from cause
        started_at_ns = time.time_ns()
        try:
            result = self._notification_async.submit(
                self._send_notification_async(
                    target=target,
                    receiver_id=_required_text(receiver_id, "receiver_id"),
                    version=selected_version,
                    kind=selected_kind,
                    notification_oid=parsed_notification_oid,
                    varbinds=varbinds,
                    count=count,
                    rate_per_second=rate_per_second,
                    retry_count=retry_count,
                    timeout_seconds=timeout_seconds,
                    seed=seed,
                ),
                timeout=_MAX_NOTIFICATION_DURATION_SECONDS + (retry_count + 1) * timeout_seconds + 15,
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause
        status = "FAILED" if any(item["timed_out"] for item in result) else "PASSED"
        ended_at_ns = time.time_ns()
        return self._finalize(
            target,
            operation=f"NOTIFICATION_{selected_kind.upper()}",
            status=status,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
            varbinds=(),
            error_code=("SNMP_NOTIFICATION_TIMEOUT" if status == "FAILED" else None),
            error_message=("하나 이상의 Inform 응답이 시간 내 도착하지 않았습니다." if status == "FAILED" else None),
            request={
                "receiver_id": receiver_id,
                "version": selected_version,
                "kind": selected_kind,
                "notification_oid": ".".join(str(arc) for arc in parsed_notification_oid),
                "count": count,
                "rate_per_second": rate_per_second,
                "retry_count": retry_count,
                "seed": seed,
            },
            protocol_evidence={"notification_results": result},
        )

    def list_notifications(
        self, *, project_id: str, limit: int = 100
    ) -> tuple[dict[str, object], ...]:
        self._require_open()
        project_id = _required_text(project_id, "project_id")
        if not 1 <= limit <= _MAX_NOTIFICATION_EVENTS:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_LIMIT_INVALID",
                f"알림 조회 제한은 1~{_MAX_NOTIFICATION_EVENTS}여야 합니다.",
            )
        observations = self._observation_store.list_observations(
            project_id, protocol="snmp", limit=limit
        )
        events: list[dict[str, object]] = []
        for observation in reversed(observations):
            try:
                payload = json.loads(observation.payload_json)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict) or payload.get("operation") not in {
                "notification_receive",
                "notification_send",
            }:
                continue
            events.append(
                {
                    "event_id": observation.id,
                    "received_at_ns": observation.received_at_ns,
                    **payload,
                }
            )
        return tuple(events)

    def execute_read(
        self,
        *,
        endpoint_id: str,
        operation: str,
        oids: str,
        max_repetitions: int,
    ) -> dict[str, object]:
        target = self._target(endpoint_id)
        operation = _operation(operation)
        parsed_oids = _oids(oids)
        if operation == "WALK" and len(parsed_oids) != 1:
            raise WorkbenchServiceError(
                "SNMP_WALK_ROOT_REQUIRED", "WALK은 루트 OID 하나만 입력해야 합니다."
            )
        if max_repetitions < 1 or max_repetitions > 100:
            raise WorkbenchServiceError(
                "SNMP_REPETITIONS_INVALID", "반복 횟수는 1~100이어야 합니다."
            )
        started = time.time_ns()
        try:
            varbinds, protocol = asyncio.run(
                self._read_async(target, operation, parsed_oids, max_repetitions)
            )
            return self._finalize(
                target,
                operation=operation,
                status="PASSED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                varbinds=varbinds,
                error_code=None,
                error_message=None,
                request={"oids": list(parsed_oids), "max_repetitions": max_repetitions},
                protocol_evidence=protocol,
            )
        except Exception as cause:
            code, message = _safe_error(cause)
            self._finalize(
                target,
                operation=operation,
                status="FAILED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                varbinds=(),
                error_code=code,
                error_message=message,
                request={"oids": list(parsed_oids), "max_repetitions": max_repetitions},
                protocol_evidence={},
            )
            raise WorkbenchServiceError(code, message, status=502) from cause

    def preflight_set(
        self, *, endpoint_id: str, oid: str, value_type: str, value: str
    ) -> dict[str, object]:
        target = self._target(endpoint_id)
        change = _change(oid, value_type, value)
        plan = self._set_plan(target, change)
        now = time.time_ns()
        return {
            "endpoint_id": target.endpoint.id,
            "plan_hash": plan.plan_hash,
            "approval_binding_hash": plan.plan_hash,
            "approval_expires_at_ns": now + _APPROVAL_TTL_NS,
            "change": change.to_payload(),
            "impact_plan": plan.impact_plan,
            "recovery_plan": plan.recovery_plan,
            "safety": ["single SET attempt", "GET readback", "exact before-state rollback"],
        }

    def execute_set(
        self,
        *,
        endpoint_id: str,
        oid: str,
        value_type: str,
        value: str,
        approval_binding_hash: str,
        approval_expires_at_ns: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "SNMP_SET_LAB_OPT_IN_REQUIRED", "SNMP SET Lab 대상 승인이 필요합니다."
            )
        target = self._target(endpoint_id)
        change = _change(oid, value_type, value)
        plan = self._set_plan(target, change)
        if approval_binding_hash != plan.plan_hash:
            raise WorkbenchServiceError(
                "SNMP_SET_APPROVAL_MISMATCH", "입력값이 사전 확인 이후 변경되었습니다."
            )
        now = time.time_ns()
        if approval_expires_at_ns <= now or approval_expires_at_ns > now + _APPROVAL_TTL_NS:
            raise WorkbenchServiceError(
                "SNMP_SET_APPROVAL_EXPIRED", "SNMP SET 사전 승인이 만료되었습니다."
            )
        approval = SnmpSetApproval(
            approval_id=new_uuid7(),
            plan_hash=plan.plan_hash,
            approver="interactive-lab-user",
            issued_at_ns=now,
            expires_at_ns=approval_expires_at_ns,
            rollback_approved=True,
            no_auto_retry=True,
        )
        version = str(target.settings.get("version", "v2c")).casefold()
        policy = None
        if version != "v3":
            policy = sign_legacy_policy(
                policy_id=new_uuid7(),
                allowed_target_cidr=_exact_target_cidr(target.endpoint.host),
                allowed_versions=("v1", "v2c"),
                secret_policy_id=target.endpoint.credential_ref_id,
                warning_acknowledged=True,
                issued_at_ns=now,
                expires_at_ns=approval_expires_at_ns,
                private_key=self._legacy_signer,
            )
        started = time.time_ns()
        try:
            result, manager_protocol = asyncio.run(
                self._set_async(target, plan, approval, policy)
            )
            varbinds = result.after
            protocol = {
                "plan_hash": result.plan_hash,
                "outcome": result.outcome,
                "before": [_varbind_json(item) for item in result.before],
                "after": [_varbind_json(item) for item in result.after],
                "primary_set_attempts": result.primary_set_attempts,
                "rollback_attempts": result.rollback_attempts,
                "rollback_verified": result.rollback_verified,
                "response_lost": result.response_lost,
                **manager_protocol,
            }
            return self._finalize(
                target,
                operation="SET",
                status="PASSED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                varbinds=varbinds,
                error_code=None,
                error_message=None,
                request={"change": change.to_payload(), "plan_hash": plan.plan_hash},
                protocol_evidence=protocol,
            )
        except Exception as cause:
            code, message = _safe_error(cause)
            result = cause.result if isinstance(cause, SnmpSetExecutionError) else None
            protocol: dict[str, object] = {}
            varbinds: tuple[SnmpVarBind, ...] = ()
            if result is not None:
                varbinds = result.after
                protocol = {
                    "plan_hash": result.plan_hash,
                    "outcome": result.outcome,
                    "before": [_varbind_json(item) for item in result.before],
                    "after": [_varbind_json(item) for item in result.after],
                    "rollback_attempts": result.rollback_attempts,
                    "rollback_verified": result.rollback_verified,
                }
            self._finalize(
                target,
                operation="SET",
                status="FAILED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                varbinds=varbinds,
                error_code=code,
                error_message=message,
                request={"change": change.to_payload(), "plan_hash": plan.plan_hash},
                protocol_evidence=protocol,
            )
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "SNMP_EVIDENCE_UNAVAILABLE", "보호된 SNMP 증적이 없습니다.", status=404
            )
        now = time.time_ns()
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            SecretAccessGrant(
                grant_id=new_uuid7(),
                artifact_id=artifact_id,
                actor="interactive-workbench",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=now,
                expires_at_ns=now + 60_000_000_000,
            ),
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "SNMP_EVIDENCE_INVALID", "보호된 SNMP 증적 형식이 올바르지 않습니다.", status=500
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "SNMP_EVIDENCE_INVALID", "보호된 SNMP 증적 형식이 올바르지 않습니다.", status=500
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._notification_async.submit(self._close_async_resources())
        finally:
            self._notification_async.close()
            self._closed = True

    async def _start_agent_async(
        self,
        *,
        target: _Target,
        entries: dict[tuple[int, ...], Any],
        writable: tuple[tuple[int, ...], ...],
        fixtures: dict[tuple[int, ...], SnmpOidFixture],
        mib_import_id: str | None,
        mib_import: SnmpAgentMibImportResult | None,
        restart_state_policy: str,
        lease_seconds: int,
    ) -> dict[str, object]:
        active = [item for item in self._agents.values() if item.state == "RUNNING"]
        if len(active) >= _MAX_ACTIVE_AGENTS:
            raise WorkbenchServiceError(
                "SNMP_AGENT_LIMIT_REACHED",
                f"동시에 실행할 수 있는 SNMP Agent는 최대 {_MAX_ACTIVE_AGENTS}개입니다.",
            )
        if any(item.endpoint_id == target.endpoint.id for item in active):
            raise WorkbenchServiceError(
                "SNMP_AGENT_ALREADY_RUNNING", "선택한 endpoint의 Agent가 이미 실행 중입니다."
            )
        version = str(target.settings.get("version", "v2c")).casefold()
        agent_id = new_uuid7()
        now = time.time_ns()
        expires_at_ns = now + lease_seconds * 1_000_000_000
        secrets: tuple[SecretValue, ...] = ()
        salt_store: SqliteUsmSaltStore | None = None
        engine_store: SqliteSnmpV3EngineStore | None = None
        agent: SnmpV1V2Agent | SnmpV3MockAgent | None = None
        try:
            if version == "v3":
                resolved = self._vault.resolve(
                    target.endpoint.credential_ref_id,
                    purpose=VaultAccessPurpose.SNMP_AUTH,
                )
                auth_secret: SecretValue | None = None
                privacy_secret: SecretValue | None = None
                try:
                    if resolved.metadata.kind is not CredentialKind.SNMP_USM:
                        raise WorkbenchServiceError(
                            "SNMP_CREDENTIAL_KIND_INVALID", "SNMPv3 USM 자격증명이 아닙니다."
                        )
                    user_name = resolved.metadata.public_fields["user_name"].encode("utf-8")
                    auth_secret = resolved.take_secret("auth_passphrase")
                    privacy_secret = resolved.take_secret("privacy_passphrase")
                except Exception:
                    if auth_secret is not None:
                        auth_secret.clear()
                    if privacy_secret is not None:
                        privacy_secret.clear()
                    raise
                finally:
                    resolved.clear()
                if auth_secret is None or privacy_secret is None:
                    raise WorkbenchServiceError(
                        "SNMP_CREDENTIAL_INVALID", "SNMPv3 USM 암호를 읽을 수 없습니다."
                    )
                secrets = (auth_secret, privacy_secret)
                credentials = UsmCredentials(user_name, auth_secret, privacy_secret)
                state_key = hashlib.sha256(target.endpoint.id.encode()).hexdigest()
                salt_store = SqliteUsmSaltStore(
                    self._agent_state_root / f"{state_key}-v3-salts.sqlite3"
                )
                engine_store = SqliteSnmpV3EngineStore(
                    self._agent_state_root / f"{state_key}-v3-engine.sqlite3"
                )
                context_name = str(target.settings.get("context_name", "")).encode("utf-8")
                vacm = SnmpVacmPolicy(
                    policy_id=f"workbench-vacm-{agent_id}",
                    user_name=user_name,
                    context_name=context_name,
                    read_subtrees=tuple(sorted(entries)),
                    write_subtrees=tuple(sorted(writable)),
                )
                engine_id = b"\x80\x00\x13\x70\x03" + hashlib.sha256(
                    target.endpoint.id.encode()
                ).digest()[:8]
                agent = await SnmpV3MockAgent.start(
                    entries,
                    credentials=credentials,
                    engine=UsmEngineState(engine_id, 1, 0),
                    salt_store=salt_store,
                    writable_oids=writable,
                    host=target.endpoint.host,
                    port=target.endpoint.port,
                    engine_store=engine_store,
                    vacm_policy=vacm,
                )
                selected_restart_policy = "persist"
            else:
                community = self._take_community(target)
                secrets = (community,)
                policy = sign_agent_legacy_policy(
                    policy_id=f"workbench-agent-policy-{agent_id}",
                    listener_host=target.endpoint.host,
                    listener_port=target.endpoint.port,
                    client_cidr="0.0.0.0/0",
                    allowed_versions=("v1", "v2c"),
                    secret_policy_id=target.endpoint.credential_ref_id,
                    max_rate_per_second=100.0,
                    max_response_bytes=65507,
                    lease_id=agent_id,
                    issued_at_ns=now - 1_000_000_000,
                    expires_at_ns=expires_at_ns,
                    private_key=self._legacy_signer,
                )
                state_key = hashlib.sha256(target.endpoint.id.encode()).hexdigest()
                state_path = self._agent_state_root / f"{state_key}-v1v2-state.json"
                agent = await SnmpV1V2Agent.start(
                    entries,
                    community=community,
                    secret_policy_id=target.endpoint.credential_ref_id,
                    policy=policy,
                    policy_public_key=self._legacy_signer.public_key(),
                    writable_oids=writable,
                    fixtures=fixtures,
                    mib_import=mib_import,
                    restart_state_policy=restart_state_policy,
                    state_path=state_path if restart_state_policy == "persist" else None,
                    host=target.endpoint.host,
                    port=target.endpoint.port,
                )
                selected_restart_policy = restart_state_policy
            record = _AgentRecord(
                agent_id=agent_id,
                project_id=target.project_id,
                endpoint_id=target.endpoint.id,
                version=("v3" if version == "v3" else "v1/v2c"),
                host=target.endpoint.host,
                port=target.endpoint.port,
                started_at_ns=now,
                expires_at_ns=expires_at_ns,
                entry_count=len(entries),
                writable_count=len(writable),
                fixture_count=len(fixtures),
                restart_state_policy=selected_restart_policy,
                mib_import_id=mib_import_id,
                mib_import=mib_import,
                agent=agent,
                secrets=secrets,
                salt_store=salt_store,
                engine_store=engine_store,
            )
            self._agents[agent_id] = record
            record.expiry_task = asyncio.create_task(
                self._expire_agent(agent_id, lease_seconds),
                name=f"snmp-agent-expiry-{agent_id}",
            )
            self._prune_agent_history()
            return _agent_json(record)
        except Exception:
            if agent is not None:
                await agent.close()
            for secret in secrets:
                secret.clear()
            if salt_store is not None:
                salt_store.close()
            if engine_store is not None:
                engine_store.close()
            raise

    async def _list_agents_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _agent_json(item)
            for item in sorted(
                self._agents.values(), key=lambda value: value.started_at_ns, reverse=True
            )
            if item.project_id == project_id
        )

    async def _stop_agent_async(self, agent_id: str, *, state: str) -> dict[str, object]:
        record = self._agents.get(agent_id)
        if record is None:
            raise WorkbenchServiceError(
                "SNMP_AGENT_NOT_FOUND", "SNMP Agent 실행 기록을 찾을 수 없습니다.", status=404
            )
        if record.state != "RUNNING" or record.agent is None:
            raise WorkbenchServiceError(
                "SNMP_AGENT_NOT_RUNNING", "SNMP Agent가 실행 중이 아닙니다."
            )
        current_task = asyncio.current_task()
        if record.expiry_task is not None and record.expiry_task is not current_task:
            record.expiry_task.cancel()
        record.stats = asdict(record.agent.stats)
        await record.agent.close()
        record.evidence = asdict(record.agent.evidence)
        record.agent = None
        for secret in record.secrets:
            secret.clear()
        record.secrets = ()
        if record.salt_store is not None:
            record.salt_store.close()
            record.salt_store = None
        if record.engine_store is not None:
            record.engine_store.close()
            record.engine_store = None
        record.state = state
        record.stopped_at_ns = time.time_ns()
        record.expiry_task = None
        self._prune_agent_history()
        return _agent_json(record)

    async def _expire_agent(self, agent_id: str, lease_seconds: int) -> None:
        await asyncio.sleep(lease_seconds)
        record = self._agents.get(agent_id)
        if record is not None and record.state == "RUNNING":
            await self._stop_agent_async(agent_id, state="EXPIRED")

    def _prune_agent_history(self) -> None:
        stopped = sorted(
            (item for item in self._agents.values() if item.state != "RUNNING"),
            key=lambda item: item.stopped_at_ns or item.started_at_ns,
            reverse=True,
        )
        for item in stopped[_MAX_AGENT_HISTORY:]:
            self._agents.pop(item.agent_id, None)

    async def _start_notification_receiver_async(
        self, *, target: _Target, port: int, lease_seconds: int
    ) -> dict[str, object]:
        receiver_id = new_uuid7()
        now = time.time_ns()
        expires_at_ns = now + lease_seconds * 1_000_000_000
        community = self._take_community(target)
        secret_policy_id = f"workbench-snmp-notify-{target.endpoint.credential_ref_id}"
        policy = sign_notification_legacy_policy(
            policy_id=new_uuid7(),
            direction="receiver",
            allowed_cidr="0.0.0.0/0",
            allowed_versions=("v1", "v2c"),
            secret_policy_id=secret_policy_id,
            max_count=_MAX_NOTIFICATION_COUNT,
            max_rate_per_second=_MAX_NOTIFICATION_RATE,
            lease_id=receiver_id,
            issued_at_ns=now - 1_000_000_000,
            expires_at_ns=expires_at_ns,
            private_key=self._legacy_signer,
        )
        try:
            receiver = await SnmpNotificationReceiver.start(
                project_id=target.project_id,
                store=self._observation_store,
                community=community,
                secret_policy_id=secret_policy_id,
                legacy_policy=policy,
                legacy_public_key=self._legacy_signer.public_key(),
                host="0.0.0.0",
                port=port,
            )
        except Exception:
            community.clear()
            raise
        host, bound_port = receiver.local_address
        record = _NotificationReceiver(
            receiver_id,
            target.project_id,
            target.endpoint.id,
            host,
            bound_port,
            now,
            expires_at_ns,
            receiver,
            community,
        )
        self._notification_receivers[receiver_id] = record
        record.expiry_task = asyncio.create_task(
            self._expire_notification_receiver(receiver_id, lease_seconds),
            name=f"snmp-notification-expiry-{receiver_id}",
        )
        return _notification_receiver_json(record)

    async def _expire_notification_receiver(
        self, receiver_id: str, lease_seconds: int
    ) -> None:
        await asyncio.sleep(lease_seconds)
        record = self._notification_receivers.pop(receiver_id, None)
        if record is None:
            return
        await record.receiver.close()
        record.community.clear()

    async def _list_notification_receivers_async(
        self, project_id: str
    ) -> tuple[dict[str, object], ...]:
        return tuple(
            _notification_receiver_json(item)
            for item in self._notification_receivers.values()
            if item.project_id == project_id
        )

    async def _stop_notification_receiver_async(
        self, receiver_id: str
    ) -> dict[str, object]:
        try:
            record = self._notification_receivers.pop(receiver_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_RECEIVER_NOT_FOUND",
                "실행 중인 SNMP 알림 수신기를 찾을 수 없습니다.",
                status=404,
            ) from cause
        if record.expiry_task is not None:
            record.expiry_task.cancel()
        await record.receiver.close()
        record.community.clear()
        return {**_notification_receiver_json(record), "state": "STOPPED"}

    async def _send_notification_async(
        self,
        *,
        target: _Target,
        receiver_id: str,
        version: str,
        kind: str,
        notification_oid: tuple[int, ...],
        varbinds: tuple[SnmpVarBind, ...],
        count: int,
        rate_per_second: float,
        retry_count: int,
        timeout_seconds: float,
        seed: int,
    ) -> list[dict[str, object]]:
        try:
            receiver = self._notification_receivers[receiver_id]
        except KeyError as cause:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_RECEIVER_NOT_FOUND",
                "실행 중인 SNMP 알림 수신기를 찾을 수 없습니다.",
                status=404,
            ) from cause
        if receiver.project_id != target.project_id:
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_PROJECT_MISMATCH",
                "알림 수신기와 Community 대상의 프로젝트가 다릅니다.",
            )
        community = self._take_community(target)
        now = time.time_ns()
        secret_policy_id = f"workbench-snmp-notify-{target.endpoint.credential_ref_id}"
        policy = sign_notification_legacy_policy(
            policy_id=new_uuid7(),
            direction="originator",
            allowed_cidr="127.0.0.0/8",
            allowed_versions=("v1", "v2c"),
            secret_policy_id=secret_policy_id,
            max_count=_MAX_NOTIFICATION_COUNT,
            max_rate_per_second=_MAX_NOTIFICATION_RATE,
            lease_id=receiver_id,
            issued_at_ns=now - 1_000_000_000,
            expires_at_ns=min(receiver.expires_at_ns, now + _NOTIFICATION_POLICY_TTL_NS),
            private_key=self._legacy_signer,
        )
        try:
            originator = SnmpNotificationOriginator(
                project_id=target.project_id,
                store=self._observation_store,
                community=community,
                secret_policy_id=secret_policy_id,
                legacy_policy=policy,
                legacy_public_key=self._legacy_signer.public_key(),
            )
            results = await originator.send(
                SnmpNotificationPlan(
                    version=version,
                    kind=kind,
                    target_host=(
                        "127.0.0.1" if receiver.host == "0.0.0.0" else receiver.host
                    ),
                    target_port=receiver.port,
                    notification_oid=notification_oid,
                    varbinds=varbinds,
                    count=count,
                    rate_per_second=rate_per_second,
                    seed=seed,
                    retry_count=retry_count,
                    timeout_seconds=timeout_seconds,
                    uptime_ticks=500,
                    enterprise_oid=(1, 3, 6, 1, 4, 1, 55555),
                    agent_address="127.0.0.1",
                    generic_trap=6,
                    specific_trap=42,
                )
            )
        finally:
            community.clear()
        await asyncio.sleep(0)
        return [
            {
                "sequence": item.sequence,
                "version": item.version,
                "kind": item.kind,
                "request_id": item.request_id,
                "attempts": item.attempts,
                "acknowledged": item.acknowledged,
                "rtt_ns": item.rtt_ns,
                "timed_out": item.timed_out,
                "wire_sha256": item.wire_sha256,
                "event_id": item.observation.id,
            }
            for item in results
        ]

    async def _close_notification_receivers_async(self) -> None:
        records = tuple(self._notification_receivers.values())
        self._notification_receivers.clear()
        for record in records:
            if record.expiry_task is not None:
                record.expiry_task.cancel()
            await record.receiver.close()
            record.community.clear()

    async def _close_async_resources(self) -> None:
        await self._close_notification_receivers_async()
        running = tuple(
            item.agent_id for item in self._agents.values() if item.state == "RUNNING"
        )
        for agent_id in running:
            await self._stop_agent_async(agent_id, state="STOPPED")

    def _take_community(self, target: _Target) -> SecretValue:
        resolved = self._vault.resolve(
            target.endpoint.credential_ref_id, purpose=VaultAccessPurpose.SNMP_AUTH
        )
        try:
            if resolved.metadata.kind is not CredentialKind.SNMP_COMMUNITY:
                raise WorkbenchServiceError(
                    "SNMP_CREDENTIAL_KIND_INVALID", "SNMP community 자격 증명이 아닙니다."
                )
            return resolved.take_secret("community")
        finally:
            resolved.clear()

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "SNMP_WORKBENCH_CLOSED", "SNMP Workbench가 이미 종료되었습니다.", status=503
            )

    @staticmethod
    def _require_notification_udp(target: _Target) -> None:
        if target.endpoint.transport.casefold() != "udp":
            raise WorkbenchServiceError(
                "SNMP_NOTIFICATION_TRANSPORT_INVALID",
                "SNMP Trap/Inform은 UDP endpoint에서만 사용할 수 있습니다.",
            )

    async def _read_async(
        self, target: _Target, operation: str, oids: tuple[str, ...], max_repetitions: int
    ) -> tuple[tuple[SnmpVarBind, ...], dict[str, object]]:
        manager, salt_store = self._manager(target, allow_non_loopback=True)
        try:
            if operation == "GET":
                exchange = await manager.get(oids)
            elif operation == "GETNEXT":
                exchange = await manager.get_next(oids)
            elif operation == "GETBULK":
                exchange = await manager.get_bulk(oids, max_repetitions=max_repetitions)
            else:
                values = await manager.walk(
                    oids[0], max_repetitions=max_repetitions, max_varbinds=_MAX_WALK_VARBINDS
                )
                return values, _manager_protocol(
                    manager,
                    operation="WALK",
                    transport=target.endpoint.transport,
                )
            if isinstance(exchange, SnmpV3Exchange):
                return exchange.response.pdu.varbinds, _v3_exchange_json(
                    exchange, transport=target.endpoint.transport
                )
            return exchange.response.varbinds, _exchange_json(
                exchange, transport=target.endpoint.transport
            )
        finally:
            _close_manager_credentials(manager, salt_store)

    async def _set_async(
        self, target: _Target, plan: SnmpSetPlan, approval: SnmpSetApproval, policy: object | None
    ):
        manager, salt_store = self._manager(target, allow_non_loopback=True)
        try:
            executor = SnmpSetExecutor(legacy_policy_public_key=self._legacy_signer.public_key())
            result = await executor.execute(plan, approval, manager, legacy_policy=policy)
            return result, _manager_protocol(
                manager,
                operation="SET",
                transport=target.endpoint.transport,
            )
        finally:
            _close_manager_credentials(manager, salt_store)

    def _manager(
        self, target: _Target, *, allow_non_loopback: bool = False
    ) -> tuple[SnmpManager | SnmpV3Manager, SqliteUsmSaltStore | None]:
        auth_secret: SecretValue | None = None
        privacy_secret: SecretValue | None = None
        resolved = self._vault.resolve(
            target.endpoint.credential_ref_id, purpose=VaultAccessPurpose.SNMP_AUTH
        )
        version = str(target.settings.get("version", "v2c")).casefold()
        transport = _manager_transport(target.endpoint.transport)
        try:
            if version == "v3":
                if resolved.metadata.kind is not CredentialKind.SNMP_USM:
                    raise WorkbenchServiceError(
                        "SNMP_CREDENTIAL_KIND_INVALID", "SNMPv3 USM 자격증명이 아닙니다."
                    )
                user_name = resolved.metadata.public_fields["user_name"].encode("utf-8")
                auth_secret = resolved.take_secret("auth_passphrase")
                privacy_secret = resolved.take_secret("privacy_passphrase")
            elif resolved.metadata.kind is not CredentialKind.SNMP_COMMUNITY:
                raise WorkbenchServiceError(
                    "SNMP_CREDENTIAL_KIND_INVALID", "SNMP community 자격 증명이 아닙니다."
                )
            else:
                secret = resolved.take_secret("community")
                community = secret.reveal_bytes()
                secret.clear()
        except Exception:
            if auth_secret is not None:
                auth_secret.clear()
            if privacy_secret is not None:
                privacy_secret.clear()
            raise
        finally:
            resolved.clear()
        if version == "v3":
            if auth_secret is None or privacy_secret is None:
                raise WorkbenchServiceError(
                    "SNMP_CREDENTIAL_INVALID", "SNMPv3 USM 암호를 읽을 수 없습니다."
                )
            salt_store: SqliteUsmSaltStore | None = None
            try:
                credentials = UsmCredentials(user_name, auth_secret, privacy_secret)
                salt_store = SqliteUsmSaltStore(self._usm_salt_path)
                manager = SnmpV3Manager(
                    SnmpV3Target(
                        target.endpoint.host,
                        target.endpoint.port,
                        credentials,
                        timeout_seconds=target.endpoint.timeout_ms / 1000,
                        context_name=str(target.settings.get("context_name", "")).encode("utf-8"),
                        allow_non_loopback=allow_non_loopback,
                    ),
                    transport,
                    salt_store,
                    project_id=target.project_id,
                    store=self._observation_store,
                )
                return manager, salt_store
            except Exception:
                auth_secret.clear()
                privacy_secret.clear()
                if salt_store is not None:
                    salt_store.close()
                raise
        snmp_version = SnmpVersion.V1 if version == "v1" else SnmpVersion.V2C
        return SnmpManager(
            SnmpTarget(
                target.endpoint.host,
                target.endpoint.port,
                snmp_version,
                community,
                timeout_seconds=target.endpoint.timeout_ms / 1000,
                allow_non_loopback=allow_non_loopback,
            ),
            transport,
        ), None

    def _target(self, endpoint_id: str) -> _Target:
        endpoint = self._inventory.get_endpoint(_required_text(endpoint_id, "endpoint_id"))
        if endpoint is None:
            raise WorkbenchServiceError(
                "ENDPOINT_NOT_FOUND", "SNMP endpoint를 찾을 수 없습니다.", status=404
            )
        if endpoint.protocol.casefold() != "snmp":
            raise WorkbenchServiceError(
                "SNMP_TARGET_INVALID", "선택한 Endpoint는 SNMP 대상이 아닙니다."
            )
        device = self._inventory.get_device(endpoint.device_id)
        if device is None:
            raise WorkbenchServiceError(
                "DEVICE_NOT_FOUND", "SNMP 대상 장비를 찾을 수 없습니다.", status=404
            )
        try:
            settings = json.loads(endpoint.trust_policy_json)
        except json.JSONDecodeError as cause:
            raise WorkbenchServiceError(
                "SNMP_SETTINGS_INVALID", "SNMP 대상 설정을 읽을 수 없습니다."
            ) from cause
        if not isinstance(settings, dict) or settings.get("version", "v2c") not in {
            "v1",
            "v2c",
            "v3",
        }:
            raise WorkbenchServiceError(
                "SNMP_SETTINGS_INVALID", "SNMP 버전 설정이 올바르지 않습니다."
            )
        if endpoint.transport.casefold() not in {"udp", "tcp"}:
            raise WorkbenchServiceError(
                "SNMP_SETTINGS_INVALID", "SNMP 전송 방식은 UDP 또는 TCP여야 합니다."
            )
        return _Target(device.project_id, device, endpoint, settings)

    @staticmethod
    def _require_loopback_target(target: _Target, feature: str) -> None:
        try:
            is_loopback = ipaddress.ip_address(target.endpoint.host).is_loopback
        except ValueError:
            is_loopback = False
        if not is_loopback:
            raise WorkbenchServiceError(
                "SNMP_LOOPBACK_REQUIRED",
                f"{feature} 기능은 안전을 위해 로컬 루프백 SNMP Endpoint에서만 사용할 수 있습니다.",
            )

    def _set_plan(self, target: _Target, change: SnmpVarBind) -> SnmpSetPlan:
        return SnmpSetPlan(
            action_id=f"workbench-snmp-set-{target.endpoint.id}-{change.oid_text}",
            target_host=target.endpoint.host,
            target_port=target.endpoint.port,
            changes=(change,),
            rules=(
                SnmpSetRule(change.oid, change.value.tag, (snmp_value_fingerprint(change.value),)),
            ),
            impact_plan="Change exactly one explicitly entered Lab device OID.",
            recovery_plan="Write the exact before-state once and verify it with GET.",
        )

    def _finalize(
        self,
        target: _Target,
        *,
        operation: str,
        status: str,
        started_at_ns: int,
        ended_at_ns: int,
        varbinds: tuple[SnmpVarBind, ...],
        error_code: str | None,
        error_message: str | None,
        request: dict[str, object],
        protocol_evidence: dict[str, object],
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        values = [_varbind_json(item) for item in varbinds]
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": target.project_id,
            "device_id": target.device.id,
            "device_name": target.device.name,
            "endpoint_id": target.endpoint.id,
            "endpoint": f"{target.endpoint.host}:{target.endpoint.port}",
            "protocol": "snmp",
            "transport": target.endpoint.transport.casefold(),
            "operation": operation,
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "varbind_count": len(values),
            "result_sha256": hashlib.sha256(_canonical_json(values)).hexdigest(),
            "error_code": error_code,
            "error_message": error_message,
        }
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json(
                    {
                        "receipt": metadata,
                        "request": request,
                        "varbinds": values,
                        "protocol_evidence": protocol_evidence,
                    }
                ),
                project_id=target.project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            if metadata["status"] == "PASSED":
                metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "SNMP_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "SNMP 실행은 끝났지만 보호된 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "varbinds": values, "protocol_evidence": protocol_evidence}


def _exact_target_cidr(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "SNMP_TARGET_INVALID",
            "SNMP SET 대상은 단일 IPv4 또는 IPv6 주소여야 합니다.",
        ) from cause
    if address.is_unspecified or address.is_multicast:
        raise WorkbenchServiceError(
            "SNMP_TARGET_INVALID",
            "SNMP SET 대상은 단일 unicast Lab 장비 주소여야 합니다.",
        )
    prefix = 32 if address.version == 4 else 128
    return f"{address}/{prefix}"


def _target_json(device: DeviceRecord, endpoint: EndpointRecord) -> dict[str, object]:
    try:
        settings = json.loads(endpoint.trust_policy_json)
    except json.JSONDecodeError:
        settings = {}
    return {
        "device_id": device.id,
        "device_name": device.name,
        "endpoint_id": endpoint.id,
        "protocol": "snmp",
        "host": endpoint.host,
        "port": endpoint.port,
        "transport": endpoint.transport.casefold(),
        "timeout_ms": endpoint.timeout_ms,
        "settings": settings,
    }


def _notification_receiver_json(record: _NotificationReceiver) -> dict[str, object]:
    stats = record.receiver.stats
    return {
        "receiver_id": record.receiver_id,
        "project_id": record.project_id,
        "endpoint_id": record.endpoint_id,
        "host": record.host,
        "port": record.port,
        "started_at_ns": record.started_at_ns,
        "expires_at_ns": record.expires_at_ns,
        "state": "RUNNING",
        "stats": {
            "datagrams_received": stats.datagrams_received,
            "accepted": stats.accepted,
            "traps": stats.traps,
            "informs": stats.informs,
            "responses_sent": stats.responses_sent,
            "response_failures": stats.response_failures,
            "duplicates": stats.duplicates,
            "auth_failures": stats.auth_failures,
            "engine_failures": stats.engine_failures,
            "policy_failures": stats.policy_failures,
            "malformed": stats.malformed,
        },
    }


def _exchange_json(exchange: SnmpExchange, *, transport: str) -> dict[str, object]:
    return {
        "transport": transport.casefold(),
        "version": _version_text(exchange.response.version),
        "operation": exchange.operation,
        "request_id": exchange.request_id,
        "duration_ms": round(exchange.duration_ns / 1_000_000, 3),
        "response_sha256": exchange.response.raw_sha256,
    }


def _v3_exchange_json(exchange: SnmpV3Exchange, *, transport: str) -> dict[str, object]:
    response = exchange.response
    return {
        "transport": transport.casefold(),
        "version": "v3",
        "security_level": "authPriv",
        "auth_protocol": "HMAC-SHA-256-192",
        "privacy_protocol": "AES-128-CFB",
        "operation": exchange.operation,
        "request_id": exchange.request_id,
        "message_id": exchange.message_id,
        "duration_ms": round(exchange.duration_ns / 1_000_000, 3),
        "response_sha256": response.raw_sha256,
        "engine_id_sha256": hashlib.sha256(response.engine_id).hexdigest(),
        "engine_boots": response.engine_boots,
        "engine_time": response.engine_time,
        "observation_id": exchange.observation.id if exchange.observation is not None else None,
    }


def _manager_protocol(
    manager: SnmpManager | SnmpV3Manager, *, operation: str, transport: str
) -> dict[str, object]:
    if isinstance(manager, SnmpV3Manager):
        engine = manager.engine
        return {
            "transport": transport.casefold(),
            "version": "v3",
            "security_level": "authPriv",
            "auth_protocol": "HMAC-SHA-256-192",
            "privacy_protocol": "AES-128-CFB",
            "operation": operation,
            "engine_id_sha256": (
                hashlib.sha256(engine.engine_id).hexdigest() if engine is not None else None
            ),
            "engine_boots": engine.engine_boots if engine is not None else None,
            "engine_time": engine.engine_time if engine is not None else None,
        }
    return {
        "transport": transport.casefold(),
        "version": _version_text(manager.target.version),
    }


def _manager_transport(value: str) -> UdpSnmpTransport | TcpSnmpTransport:
    return TcpSnmpTransport() if value.casefold() == "tcp" else UdpSnmpTransport()


def _close_manager_credentials(
    manager: SnmpManager | SnmpV3Manager, salt_store: SqliteUsmSaltStore | None
) -> None:
    if isinstance(manager, SnmpV3Manager):
        manager.target.credentials.auth_passphrase.clear()
        manager.target.credentials.privacy_passphrase.clear()
    if salt_store is not None:
        salt_store.close()


def _mib_import_material(
    manifest_json: str, mib_source: str, instances_json: str
) -> _MibImportMaterial:
    manifest_raw = _bounded_mib_text(manifest_json, "manifest")
    source_raw = _bounded_mib_text(mib_source, "source")
    instances_raw = _bounded_mib_text(instances_json, "instances")
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    source_sha256 = hashlib.sha256(source_raw).hexdigest()
    instances_sha256 = hashlib.sha256(instances_raw).hexdigest()
    try:
        module = MibRegistry().import_manifest(
            manifest_raw, expected_sha256=manifest_sha256
        )
    except MibRegistryError as cause:
        raise WorkbenchServiceError(cause.code, str(cause)) from cause
    if module.mib_source_sha256 != source_sha256:
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_SOURCE_HASH_MISMATCH",
            "MIB manifest의 source hash와 입력한 MIB source가 일치하지 않습니다.",
        )
    instances = _mib_import_instances(instances_json)
    return _MibImportMaterial(
        manifest_raw=manifest_raw,
        source_raw=source_raw,
        instances_raw=instances_raw,
        instances=instances,
        module=module.name,
        revision=module.revision,
        manifest_sha256=manifest_sha256,
        source_sha256=source_sha256,
        instances_sha256=instances_sha256,
    )


def _bounded_mib_text(value: str, label: str) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_INPUT_REQUIRED", f"MIB {label} 입력이 필요합니다."
        )
    encoded = value.encode("utf-8")
    if len(encoded) > _MAX_MIB_IMPORT_BYTES:
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_INPUT_TOO_LARGE",
            f"MIB {label} 입력은 {_MAX_MIB_IMPORT_BYTES}바이트 이하여야 합니다.",
        )
    return encoded


def _mib_import_instances(value: str) -> tuple[SnmpAgentMibValue, ...]:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError as cause:
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_INSTANCES_INVALID", "MIB instance JSON 형식이 올바르지 않습니다."
        ) from cause
    if not isinstance(payload, dict) or set(payload) != {"instances"}:
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_INSTANCES_INVALID",
            "MIB instance 최상위에는 instances 배열만 있어야 합니다.",
        )
    raw_instances = payload["instances"]
    if (
        not isinstance(raw_instances, list)
        or not raw_instances
        or len(raw_instances) > _MAX_MIB_IMPORT_INSTANCES
    ):
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_INSTANCES_INVALID",
            f"MIB instances는 1~{_MAX_MIB_IMPORT_INSTANCES}개여야 합니다.",
        )
    instances: list[SnmpAgentMibValue] = []
    for raw in raw_instances:
        if not isinstance(raw, dict) or set(raw) - {"symbol", "type", "value", "indexes"}:
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_INSTANCES_INVALID",
                "MIB instance에는 symbol, type, value와 선택적인 indexes만 사용할 수 있습니다.",
            )
        if not {"symbol", "type", "value"}.issubset(raw):
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_INSTANCES_INVALID",
                "MIB instance의 symbol, type, value가 필요합니다.",
            )
        symbol = _required_text(raw.get("symbol"), "symbol")
        value_type = _required_text(raw.get("type"), "type")
        instance_value = _typed_agent_value(value_type, raw.get("value"))
        raw_indexes = raw.get("indexes", [])
        if not isinstance(raw_indexes, list):
            raise WorkbenchServiceError(
                "SNMP_MIB_IMPORT_INSTANCES_INVALID", "MIB indexes는 배열이어야 합니다."
            )
        indexes: list[tuple[str, object]] = []
        for index in raw_indexes:
            if not isinstance(index, dict) or set(index) != {"name", "value"}:
                raise WorkbenchServiceError(
                    "SNMP_MIB_IMPORT_INSTANCES_INVALID",
                    "각 MIB index는 name과 value를 가져야 합니다.",
                )
            indexes.append(
                (_required_text(index.get("name"), "index name"), index.get("value"))
            )
        instances.append(
            SnmpAgentMibValue(symbol, instance_value, indexes=tuple(indexes))
        )
    return tuple(instances)


def _mib_import_binding(endpoint_id: str, material: _MibImportMaterial) -> str:
    return hashlib.sha256(
        _canonical_json(
            {
                "endpoint_id": endpoint_id,
                "instances_sha256": material.instances_sha256,
                "manifest_sha256": material.manifest_sha256,
                "mib_source_sha256": material.source_sha256,
                "module": material.module,
                "revision": material.revision,
            }
        )
    ).hexdigest()


def _mib_import_result_json(
    result: SnmpAgentMibImportResult, *, include_instances: bool = False
) -> dict[str, object]:
    payload: dict[str, object] = {
        **result.provenance_payload(),
        "instance_count": len(result.instances),
        "writable_count": len(result.writable_oids),
    }
    if include_instances:
        payload["instances"] = [item.to_payload() for item in result.instances]
    return payload


def _mib_import_json(record: _MibImportRecord) -> dict[str, object]:
    return {
        "import_id": record.import_id,
        "project_id": record.project_id,
        "endpoint_id": record.endpoint_id,
        "imported_at_ns": record.imported_at_ns,
        "receipt_id": record.receipt_id,
        **_mib_import_result_json(record.result, include_instances=True),
    }


def _agent_fixture(
    value: str,
) -> tuple[
    dict[tuple[int, ...], Any],
    tuple[tuple[int, ...], ...],
    dict[tuple[int, ...], SnmpOidFixture],
    dict[str, object],
]:
    if not isinstance(value, str) or not value.strip():
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_REQUIRED", "SNMP Agent fixture JSON을 입력하세요."
        )
    if len(value.encode("utf-8")) > _MAX_AGENT_FIXTURE_BYTES:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_TOO_LARGE",
            f"SNMP Agent fixture는 {_MAX_AGENT_FIXTURE_BYTES}바이트 이하여야 합니다.",
        )
    try:
        payload = json.loads(value)
    except json.JSONDecodeError as cause:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "SNMP Agent fixture JSON 형식이 올바르지 않습니다."
        ) from cause
    if not isinstance(payload, dict) or set(payload) != {"entries"}:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "fixture 최상위에는 entries 객체만 있어야 합니다."
        )
    raw_entries = payload["entries"]
    if (
        not isinstance(raw_entries, dict)
        or not raw_entries
        or len(raw_entries) > _MAX_AGENT_ENTRIES
    ):
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID",
            f"fixture entries는 1~{_MAX_AGENT_ENTRIES}개의 OID 객체여야 합니다.",
        )
    entries: dict[tuple[int, ...], Any] = {}
    writable: list[tuple[int, ...]] = []
    fixtures: dict[tuple[int, ...], SnmpOidFixture] = {}
    for oid_text, definition in raw_entries.items():
        if not isinstance(oid_text, str) or not isinstance(definition, dict):
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID", "각 fixture entry는 OID와 설정 객체여야 합니다."
            )
        unknown = set(definition) - {"type", "value", "writable", "fixture"}
        if unknown or "type" not in definition or "value" not in definition:
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID",
                "entry에는 type, value와 선택적인 writable, fixture만 사용할 수 있습니다.",
            )
        if "writable" in definition and not isinstance(definition["writable"], bool):
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID", "entry writable은 boolean이어야 합니다."
            )
        try:
            oid = parse_oid(oid_text)
            entry_value = _agent_value(oid_text, definition)
            fixture = _agent_oid_fixture(oid_text, definition.get("fixture"))
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID", f"fixture OID {oid_text} 설정이 올바르지 않습니다."
            ) from cause
        entries[oid] = entry_value
        if definition.get("writable") is True:
            writable.append(oid)
        if fixture is not None:
            fixtures[oid] = fixture
    return entries, tuple(sorted(writable)), fixtures, payload


def _agent_value(oid_text: str, definition: dict[str, object]):
    value_type = definition.get("type")
    if not isinstance(value_type, str):
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "entry type은 문자열이어야 합니다."
        )
    try:
        return _typed_agent_value(value_type, definition.get("value"))
    except WorkbenchServiceError as cause:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", f"fixture OID {oid_text} 값이 올바르지 않습니다."
        ) from cause


def _typed_agent_value(value_type: str, value: object) -> SnmpValue:
    try:
        kind = _required_text(value_type, "type").upper()
        if value is None:
            raise ValueError("value is required")
        text = str(value)
        if kind == "INTEGER":
            return integer_value(int(text, 10))
        if kind == "OCTET_STRING":
            return octet_string_value(text.encode("utf-8"))
        if kind == "OBJECT_IDENTIFIER":
            return oid_value(text)
        if kind == "IP_ADDRESS":
            address = ipaddress.IPv4Address(text)
            return SnmpValue("IP_ADDRESS", 0x40, str(address), address.packed, str(address))
        if kind in {"COUNTER32", "GAUGE32", "TIME_TICKS", "COUNTER64"}:
            return unsigned_value(kind, int(text, 10))
        raise ValueError("unsupported type")
    except (TypeError, ValueError) as cause:
        raise WorkbenchServiceError(
            "SNMP_MIB_IMPORT_VALUE_INVALID", "MIB instance 값 형식 또는 값이 올바르지 않습니다."
        ) from cause


def _agent_oid_fixture(
    oid_text: str, raw: object
) -> SnmpOidFixture | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "entry fixture는 객체여야 합니다."
        )
    allowed = {
        "error_status",
        "delay_seconds",
        "drop",
        "wrong_type",
        "counter_increment",
        "counter_modulus",
        "sequence",
    }
    if set(raw) - allowed:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "entry fixture에 알 수 없는 필드가 있습니다."
        )
    wrong_type = raw.get("wrong_type")
    wrong_value = None
    if wrong_type is not None:
        if not isinstance(wrong_type, dict) or set(wrong_type) != {"type", "value"}:
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID", "wrong_type은 type/value 객체여야 합니다."
            )
        wrong_value = _agent_value(oid_text, wrong_type)
    raw_sequence = raw.get("sequence", [])
    if not isinstance(raw_sequence, list) or len(raw_sequence) > 100:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "fixture sequence는 최대 100개의 배열이어야 합니다."
        )
    sequence = []
    for item in raw_sequence:
        if not isinstance(item, dict) or set(item) != {"type", "value"}:
            raise WorkbenchServiceError(
                "SNMP_AGENT_FIXTURE_INVALID", "sequence 항목은 type/value 객체여야 합니다."
            )
        sequence.append(_agent_value(oid_text, item))
    try:
        return SnmpOidFixture(
            error_status=_optional_fixture_int(raw.get("error_status")),
            delay_seconds=float(raw.get("delay_seconds", 0)),
            drop=raw.get("drop", False),
            wrong_type=wrong_value,
            counter_increment=_optional_fixture_int(raw.get("counter_increment")),
            counter_modulus=_optional_fixture_int(raw.get("counter_modulus")),
            sequence=tuple(sequence),
        )
    except (TypeError, ValueError) as cause:
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", f"fixture OID {oid_text} fault 설정이 올바르지 않습니다."
        ) from cause


def _optional_fixture_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkbenchServiceError(
            "SNMP_AGENT_FIXTURE_INVALID", "fixture 정수 필드가 올바르지 않습니다."
        )
    return value


def _agent_json(record: _AgentRecord) -> dict[str, object]:
    stats = record.stats
    evidence = record.evidence
    if record.agent is not None:
        stats = asdict(record.agent.stats)
        evidence = asdict(record.agent.evidence)
    return {
        "agent_id": record.agent_id,
        "project_id": record.project_id,
        "endpoint_id": record.endpoint_id,
        "version": record.version,
        "transport": "udp",
        "host": record.host,
        "port": record.port,
        "state": record.state,
        "started_at_ns": record.started_at_ns,
        "expires_at_ns": record.expires_at_ns,
        "stopped_at_ns": record.stopped_at_ns,
        "entry_count": record.entry_count,
        "writable_count": record.writable_count,
        "fixture_count": record.fixture_count,
        "restart_state_policy": record.restart_state_policy,
        "mib_import_id": record.mib_import_id,
        "mib_import": (
            _mib_import_result_json(record.mib_import)
            if record.mib_import is not None
            else None
        ),
        "stats": stats or {},
        "evidence": evidence or {},
    }


def _varbind_json(varbind: SnmpVarBind) -> dict[str, object]:
    return varbind.to_payload()


def _operation(value: str) -> str:
    operation = _required_text(value, "operation").upper()
    if operation not in {"GET", "GETNEXT", "GETBULK", "WALK"}:
        raise WorkbenchServiceError("SNMP_OPERATION_INVALID", "지원하지 않는 SNMP 조회 작업입니다.")
    return operation


def _oids(value: str) -> tuple[str, ...]:
    parts = tuple(
        item.strip()
        for line in _required_text(value, "oids").splitlines()
        for item in line.split(",")
        if item.strip()
    )
    if not parts or len(parts) > _MAX_OIDS:
        raise WorkbenchServiceError("SNMP_OIDS_INVALID", f"OID는 1~{_MAX_OIDS}개여야 합니다.")
    try:
        return tuple(".".join(str(arc) for arc in parse_oid(item)) for item in parts)
    except Exception as cause:
        raise WorkbenchServiceError("SNMP_OID_INVALID", "OID 형식이 올바르지 않습니다.") from cause


def _change(oid: str, value_type: str, value: str) -> SnmpVarBind:
    try:
        parsed = parse_oid(_required_text(oid, "oid"))
        kind = _required_text(value_type, "value_type").upper()
        text = value
        if kind == "INTEGER":
            encoded = integer_value(int(text, 10))
        elif kind == "OCTET_STRING":
            encoded = octet_string_value(text.encode("utf-8"))
        elif kind == "OBJECT_IDENTIFIER":
            encoded = oid_value(text)
        elif kind in {"COUNTER32", "GAUGE32", "TIME_TICKS", "COUNTER64"}:
            encoded = unsigned_value(kind, int(text, 10))
        else:
            raise ValueError("unsupported type")
        return SnmpVarBind(parsed, encoded)
    except (TypeError, ValueError) as cause:
        raise WorkbenchServiceError(
            "SNMP_SET_VALUE_INVALID", "SET OID, 값 형식 또는 값이 올바르지 않습니다."
        ) from cause


def _version_text(value: SnmpVersion) -> str:
    return "v1" if value is SnmpVersion.V1 else "v2c"


def _safe_error(cause: Exception) -> tuple[str, str]:
    if isinstance(cause, WorkbenchServiceError):
        return cause.code, str(cause)
    if isinstance(
        cause,
        SnmpManagerError
        | SnmpSetExecutionError
        | SnmpAgentError
        | SnmpAgentPolicyError
        | SnmpAgentMibImportError
        | MibRegistryError
        | SnmpV3AgentStateError
        | SnmpV3Error,
    ):
        return cause.code, str(cause)
    return "SNMP_OPERATION_FAILED", "SNMP 작업을 완료하지 못했습니다."


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("SNMP_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
