"""Product-facing NETCONF target, read, write, and protected evidence workflow."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Coroutine, Mapping
from concurrent.futures import Future
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from netverify.engine import ProjectDeviceService
from netverify.netconf import (
    DEFAULT_NETCONF_SSH_ALGORITHM_POLICY,
    AsyncSshNetconfTransport,
    InteractiveVaultNetconfCredentialResolver,
    NetconfCandidateWriteExecutor,
    NetconfDatastore,
    NetconfHostKeyTrust,
    NetconfHostKeyTrustMode,
    NetconfLimits,
    NetconfNotificationFilterKind,
    NetconfNotificationRecord,
    NetconfNotificationRequestBuilder,
    NetconfNotificationStreamInventory,
    NetconfRfc5277Subscriber,
    NetconfReadRequestBuilder,
    NetconfSession,
    NetconfSessionConfig,
    NetconfSshEndpoint,
    NetconfSubtreeFilter,
    NetconfSubscriptionPhase,
    NetconfYangLibraryInventory,
    NetconfXPathFilter,
    NetconfWriteCheckResult,
    NetconfWriteExecutionError,
    NetconfWriteExecutionStatus,
    NetconfWritePath,
    NetconfWriteRejected,
    NetconfWriteRequest,
    build_write_plan,
    calculate_write_context_hash,
    derive_netconf_write_capabilities,
    parse_rfc5277_streams,
    parse_yang_library_reply,
    YANG_LIBRARY_NAMESPACE,
)
from netverify.security import (
    CredentialKind,
    EvidenceProtectionService,
    InteractiveCredentialVault,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
)
from netverify.storage import DeviceRecord, EndpointRecord, new_uuid7

_LOCAL_HELLO = (
    b'<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>'
    b"<capability>urn:ietf:params:netconf:base:1.0</capability>"
    b"<capability>urn:ietf:params:netconf:base:1.1</capability>"
    b"</capabilities></hello>"
)
_RECEIPT_SCHEMA = "netverify-netconf-operation-receipt/v1"
_EVIDENCE_SCHEMA = "netverify-netconf-operation-evidence/v1"
_MAX_XML_BYTES = 512 * 1024
_MAX_RECEIPTS = 500
_MAX_SUBSCRIPTIONS = 20
_MAX_ACTIVE_SUBSCRIPTIONS = 4
_MAX_SUBSCRIPTION_NOTIFICATIONS = 200
_NETCONF_XML_NAMESPACE = "urn:ietf:params:xml:ns:netconf:base:1.0"
_WORKBENCH_NETCONF_LIMITS = NetconfLimits(
    max_message_bytes=32 * 1024 * 1024,
    max_chunk_bytes=4 * 1024 * 1024,
    max_buffer_bytes=40 * 1024 * 1024,
    max_nodes=500_000,
    max_text_bytes=16 * 1024 * 1024,
)


class _AsyncRuntime:
    """Keep long-lived RFC 5277 sessions on one event loop."""

    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-netconf-notification-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("NETCONF notification runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("NETCONF notification runtime is not running")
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


class WorkbenchServiceError(RuntimeError):
    """Safe product workflow failure suitable for a Local API response."""

    def __init__(self, code: str, message: str, *, status: int = 400) -> None:
        self.code = code
        self.status = status
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class _Target:
    project_id: str
    device: DeviceRecord
    endpoint: EndpointRecord


@dataclass(frozen=True, slots=True)
class _OpenedSession:
    session: NetconfSession
    capabilities: tuple[str, ...]
    negotiation: dict[str, object]


@dataclass(slots=True)
class _Subscription:
    subscription_id: str
    target: _Target
    opened: _OpenedSession
    subscriber: NetconfRfc5277Subscriber
    inventory: NetconfNotificationStreamInventory
    stream: str
    filter_kind: str
    started_at_ns: int
    phase: str
    notifications: list[dict[str, object]]
    drain_task: asyncio.Task[None] | None = None
    ended_at_ns: int | None = None
    error_code: str | None = None
    error_message: str | None = None


class _ReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _required_text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        encoded = _canonical_json(receipt)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(encoded)
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        path = self._path(receipt_id)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "NETCONF_RECEIPT_NOT_FOUND",
                "요청한 NETCONF 실행 기록을 찾을 수 없습니다.",
                status=404,
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "NETCONF_RECEIPT_INVALID",
                "NETCONF 실행 기록을 읽을 수 없습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "NETCONF_RECEIPT_INVALID",
                "NETCONF 실행 기록 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    def list(self, *, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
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
        if not receipt_id or any(character not in "0123456789abcdef-" for character in receipt_id):
            raise WorkbenchServiceError(
                "NETCONF_RECEIPT_ID_INVALID",
                "NETCONF 실행 기록 식별자가 올바르지 않습니다.",
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "NETCONF_RECEIPT_ID_INVALID",
                "NETCONF 실행 기록 경로가 올바르지 않습니다.",
            )
        return path


class NetconfWorkbenchService:
    """Connect implemented NETCONF primitives into one interactive workflow."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        vault: InteractiveCredentialVault,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(vault, InteractiveCredentialVault):
            raise TypeError("vault must be InteractiveCredentialVault")
        if not isinstance(protection, EvidenceProtectionService):
            raise TypeError("protection must be EvidenceProtectionService")
        self._inventory = inventory
        self._vault = vault
        self._protection = protection
        self._receipts = _ReceiptStore(receipts_root)
        self._notification_async = _AsyncRuntime()
        self._subscriptions: dict[str, _Subscription] = {}
        self._closed = False

    def discover_streams(self, *, endpoint_id: str) -> dict[str, object]:
        self._require_open()
        target = self._target(endpoint_id)
        try:
            return self._notification_async.submit(self._discover_streams_async(target))
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def start_subscription(
        self,
        *,
        endpoint_id: str,
        stream: str,
        filter_kind: str,
        filter_value: str,
        xpath_namespaces: Mapping[str, str] | None,
        start_time: str,
        stop_time: str,
    ) -> dict[str, object]:
        self._require_open()
        target = self._target(endpoint_id)
        try:
            return self._notification_async.submit(
                self._start_subscription_async(
                    target=target,
                    stream=stream,
                    filter_kind=filter_kind,
                    filter_value=filter_value,
                    xpath_namespaces=xpath_namespaces,
                    start_time=start_time,
                    stop_time=stop_time,
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_subscriptions(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        return self._notification_async.submit(
            self._list_subscriptions_async(_required_text(project_id, "project_id"))
        )

    def stop_subscription(self, subscription_id: str) -> dict[str, object]:
        self._require_open()
        return self._notification_async.submit(
            self._stop_subscription_async(_required_text(subscription_id, "subscription_id"))
        )

    def list_notifications(
        self, *, project_id: str, limit: int = 200
    ) -> tuple[dict[str, object], ...]:
        self._require_open()
        if isinstance(limit, bool) or not 1 <= limit <= _MAX_SUBSCRIPTION_NOTIFICATIONS:
            raise WorkbenchServiceError(
                "NETCONF_NOTIFICATION_LIMIT_INVALID",
                f"NETCONF 알림 조회 제한은 1~{_MAX_SUBSCRIPTION_NOTIFICATIONS}여야 합니다.",
            )
        return self._notification_async.submit(
            self._list_notifications_async(_required_text(project_id, "project_id"), limit)
        )

    def notification_evidence(self, notification_id: str) -> dict[str, Any]:
        self._require_open()
        metadata = self._notification_async.submit(
            self._notification_async_evidence(
                _required_text(notification_id, "notification_id")
            )
        )
        artifact_id = metadata.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "NETCONF_NOTIFICATION_EVIDENCE_UNAVAILABLE",
                "요청한 NETCONF 알림 증적을 찾을 수 없습니다.",
                status=404,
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
                "NETCONF_NOTIFICATION_EVIDENCE_INVALID",
                "보호된 NETCONF 알림 증적을 읽을 수 없습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "NETCONF_NOTIFICATION_EVIDENCE_INVALID",
                "보호된 NETCONF 알림 증적 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._notification_async.submit(self._close_subscriptions_async())
        finally:
            self._notification_async.close()
            self._closed = True

    async def _close_subscriptions_async(self) -> None:
        for subscription_id in tuple(self._subscriptions):
            await self._stop_subscription_async(subscription_id)

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "NETCONF_RUNTIME_CLOSED",
                "NETCONF 런타임이 종료되었습니다.",
                status=503,
            )

    def create_password_credential(
        self,
        *,
        label: str,
        username: str,
        password: str,
    ) -> dict[str, object]:
        label = _required_text(label, "label")
        username = _required_text(username, "username")
        password = _required_text(password, "password")
        credential_id = new_uuid7()
        secret = SecretValue(password)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.NETCONF_PASSWORD,
                label=label,
                public_fields={"username": username},
                secret_fields={"password": secret},
            )
        finally:
            secret.clear()
        return _credential_json(metadata)

    def list_credentials(self) -> tuple[dict[str, object], ...]:
        return tuple(_credential_json(item) for item in self._vault.list_metadata())

    def list_targets(self, project_id: str) -> tuple[dict[str, object], ...]:
        project_id = _required_text(project_id, "project_id")
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND",
                "프로젝트를 찾을 수 없습니다.",
                status=404,
            )
        targets: list[dict[str, object]] = []
        for item in inventory.devices:
            for endpoint in item.endpoints:
                if endpoint.protocol.casefold() == "netconf":
                    targets.append(_target_json(item.device, endpoint))
        return tuple(targets)

    def execute_read(
        self,
        *,
        endpoint_id: str,
        operation: str,
        datastore: str,
        subtree_filter: str,
    ) -> dict[str, object]:
        target = self._target(endpoint_id)
        selected_operation = operation.strip().casefold()
        if selected_operation not in {"get", "get-config"}:
            raise WorkbenchServiceError(
                "NETCONF_READ_OPERATION_INVALID",
                "읽기 작업은 get 또는 get-config여야 합니다.",
            )
        if len(subtree_filter.encode("utf-8")) > _MAX_XML_BYTES:
            raise WorkbenchServiceError(
                "NETCONF_FILTER_TOO_LARGE",
                "NETCONF subtree filter가 허용 크기를 초과했습니다.",
            )
        return asyncio.run(
            self._execute_read_async(
                target,
                operation=selected_operation,
                datastore=datastore,
                subtree_filter=subtree_filter,
            )
        )

    def execute_yang_library(self, *, endpoint_id: str) -> dict[str, object]:
        """Read and normalize one RFC 8525 inventory from the selected target."""

        self._require_open()
        return asyncio.run(self._execute_yang_library_async(self._target(endpoint_id)))

    def preflight_write(
        self,
        *,
        endpoint_id: str,
        config_xml: str,
        confirmed_timeout_seconds: int,
        write_mode: str = "locked",
    ) -> dict[str, object]:
        target = self._target(endpoint_id)
        config = _config_bytes(config_xml)
        timeout = _confirmed_timeout(confirmed_timeout_seconds)
        lock_candidate = _write_mode_lock_candidate(write_mode)
        return asyncio.run(
            self._preflight_write_async(target, config, timeout, lock_candidate)
        )

    def execute_write(
        self,
        *,
        endpoint_id: str,
        config_xml: str,
        confirmed_timeout_seconds: int,
        approval_binding_hash: str,
        approval_expires_at: str,
        lab_opt_in: bool,
        write_mode: str = "locked",
        global_shared_opt_in: bool = False,
    ) -> dict[str, object]:
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "NETCONF_LAB_OPT_IN_REQUIRED",
                "NETCONF 쓰기는 Lab 대상 확인이 필요합니다.",
            )
        target = self._target(endpoint_id)
        lock_candidate = _write_mode_lock_candidate(write_mode)
        if not lock_candidate and global_shared_opt_in is not True:
            raise WorkbenchServiceError(
                "NETCONF_GLOBAL_SHARED_OPT_IN_REQUIRED",
                "Global 공유 쓰기는 동시 변경 포함 위험에 대한 별도 승인이 필요합니다.",
            )
        config = _config_bytes(config_xml)
        timeout = _confirmed_timeout(confirmed_timeout_seconds)
        binding = _sha256(approval_binding_hash, "approval_binding_hash")
        try:
            expires_at = datetime.fromisoformat(approval_expires_at)
        except ValueError as cause:
            raise WorkbenchServiceError(
                "NETCONF_APPROVAL_EXPIRY_INVALID",
                "승인 만료 시각 형식이 올바르지 않습니다.",
            ) from cause
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise WorkbenchServiceError(
                "NETCONF_APPROVAL_EXPIRY_INVALID",
                "승인 만료 시각에는 시간대가 필요합니다.",
            )
        return asyncio.run(
            self._execute_write_async(
                target,
                config,
                timeout,
                binding,
                expires_at,
                lock_candidate,
            )
        )

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id=project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "NETCONF_EVIDENCE_UNAVAILABLE",
                "이 실행 기록에는 복호화할 증적이 없습니다.",
                status=404,
            )
        now = time.time_ns()
        grant = SecretAccessGrant(
            grant_id=new_uuid7(),
            artifact_id=artifact_id,
            actor="interactive-workbench",
            purpose=SecretAccessPurpose.VIEW,
            issued_at_ns=now,
            expires_at_ns=now + 60_000_000_000,
        )
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            grant,
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "NETCONF_EVIDENCE_INVALID",
                "보호된 NETCONF 증적 형식이 올바르지 않습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "NETCONF_EVIDENCE_INVALID",
                "보호된 NETCONF 증적 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    async def _discover_streams_async(self, target: _Target) -> dict[str, object]:
        opened: _OpenedSession | None = None
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfNotificationRequestBuilder.from_hello(
                opened.session.peer_hello
            )
            request = builder.create_stream_discovery(f"streams-{new_uuid7()}")
            inventory = parse_rfc5277_streams(await opened.session.rpc(request))
            return {
                "project_id": target.project_id,
                "device_id": target.device.id,
                "endpoint_id": target.endpoint.id,
                "endpoint": f"{target.endpoint.host}:{target.endpoint.port}",
                "reply_sha256": inventory.reply_sha256,
                "capabilities": asdict(builder.capabilities),
                "streams": [_stream_json(item) for item in inventory.streams],
            }
        finally:
            if opened is not None:
                await opened.session.close()

    async def _start_subscription_async(
        self,
        *,
        target: _Target,
        stream: str,
        filter_kind: str,
        filter_value: str,
        xpath_namespaces: Mapping[str, str] | None,
        start_time: str,
        stop_time: str,
    ) -> dict[str, object]:
        active_count = sum(
            item.phase
            in {
                NetconfSubscriptionPhase.REPLAYING.value,
                NetconfSubscriptionPhase.LIVE.value,
                NetconfSubscriptionPhase.REPLAY_COMPLETE.value,
            }
            for item in self._subscriptions.values()
        )
        if active_count >= _MAX_ACTIVE_SUBSCRIPTIONS:
            raise WorkbenchServiceError(
                "NETCONF_SUBSCRIPTION_LIMIT_REACHED",
                f"동시에 유지할 수 있는 NETCONF 구독은 {_MAX_ACTIVE_SUBSCRIPTIONS}개입니다.",
                status=409,
            )
        self._prune_subscriptions()
        opened: _OpenedSession | None = None
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfNotificationRequestBuilder.from_hello(
                opened.session.peer_hello
            )
            discovery_request = builder.create_stream_discovery(
                f"streams-{new_uuid7()}"
            )
            inventory = parse_rfc5277_streams(
                await opened.session.rpc(discovery_request)
            )
            selected_kind = _notification_filter_kind(filter_kind)
            request_filter = None
            if selected_kind is NetconfNotificationFilterKind.SUBTREE:
                request_filter = NetconfSubtreeFilter(
                    _required_text(filter_value, "filter_value")
                )
            elif selected_kind is NetconfNotificationFilterKind.XPATH:
                request_filter = NetconfXPathFilter(
                    _required_text(filter_value, "filter_value"),
                    xpath_namespaces,
                )
            request = builder.create_subscription(
                f"subscribe-{new_uuid7()}",
                stream=_required_text(stream, "stream"),
                request_filter=request_filter,
                start_time=_optional_datetime(start_time, "start_time"),
                stop_time=_optional_datetime(stop_time, "stop_time"),
                stream_inventory=inventory,
            )
            subscriber = NetconfRfc5277Subscriber(opened.session)
            await subscriber.subscribe(request)
            subscription_id = new_uuid7()
            record = _Subscription(
                subscription_id=subscription_id,
                target=target,
                opened=opened,
                subscriber=subscriber,
                inventory=inventory,
                stream=request.stream,
                filter_kind=request.filter_kind.value,
                started_at_ns=time.time_ns(),
                phase=subscriber.phase.value,
                notifications=[],
            )
            self._subscriptions[subscription_id] = record
            record.drain_task = asyncio.create_task(
                self._drain_subscription(record),
                name=f"netconf-subscription-{subscription_id}",
            )
            opened = None
            return _subscription_json(record)
        finally:
            if opened is not None:
                await opened.session.close()

    async def _drain_subscription(self, record: _Subscription) -> None:
        try:
            while record.subscriber.phase in {
                NetconfSubscriptionPhase.REPLAYING,
                NetconfSubscriptionPhase.LIVE,
                NetconfSubscriptionPhase.REPLAY_COMPLETE,
            }:
                try:
                    notification = await record.subscriber.receive(timeout_seconds=0.5)
                except TimeoutError:
                    continue
                metadata = self._protect_notification(record, notification)
                record.notifications.append(metadata)
                if len(record.notifications) > _MAX_SUBSCRIPTION_NOTIFICATIONS:
                    del record.notifications[0]
                record.phase = record.subscriber.phase.value
            if record.subscriber.phase is NetconfSubscriptionPhase.COMPLETED:
                record.phase = NetconfSubscriptionPhase.COMPLETED.value
                record.ended_at_ns = time.time_ns()
                await record.subscriber.close()
        except asyncio.CancelledError:
            raise
        except Exception as cause:
            record.error_code, record.error_message = _safe_error(cause)
            record.phase = NetconfSubscriptionPhase.FAILED.value
            record.ended_at_ns = time.time_ns()
            try:
                await record.subscriber.close()
            except Exception:
                pass

    async def _list_subscriptions_async(
        self, project_id: str
    ) -> tuple[dict[str, object], ...]:
        records = [
            _subscription_json(item)
            for item in self._subscriptions.values()
            if item.target.project_id == project_id
        ]
        records.sort(key=lambda item: int(item["started_at_ns"]), reverse=True)
        return tuple(records)

    async def _stop_subscription_async(self, subscription_id: str) -> dict[str, object]:
        record = self._subscriptions.get(subscription_id)
        if record is None:
            raise WorkbenchServiceError(
                "NETCONF_SUBSCRIPTION_NOT_FOUND",
                "요청한 NETCONF 구독을 찾을 수 없습니다.",
                status=404,
            )
        if record.drain_task is not None and not record.drain_task.done():
            record.drain_task.cancel()
            await asyncio.gather(record.drain_task, return_exceptions=True)
        if record.phase not in {
            NetconfSubscriptionPhase.COMPLETED.value,
            NetconfSubscriptionPhase.TERMINATED.value,
            NetconfSubscriptionPhase.FAILED.value,
        }:
            await record.subscriber.close()
            record.phase = NetconfSubscriptionPhase.TERMINATED.value
            record.ended_at_ns = time.time_ns()
        return _subscription_json(record)

    async def _list_notifications_async(
        self, project_id: str, limit: int
    ) -> tuple[dict[str, object], ...]:
        records = [
            item
            for subscription in self._subscriptions.values()
            if subscription.target.project_id == project_id
            for item in subscription.notifications
        ]
        records.sort(key=lambda item: int(item["received_at_ns"]), reverse=True)
        return tuple(records[:limit])

    async def _notification_async_evidence(
        self, notification_id: str
    ) -> dict[str, object]:
        for subscription in self._subscriptions.values():
            for notification in subscription.notifications:
                if notification.get("notification_id") == notification_id:
                    return notification
        raise WorkbenchServiceError(
            "NETCONF_NOTIFICATION_NOT_FOUND",
            "요청한 NETCONF 알림을 현재 Workbench 세션에서 찾을 수 없습니다.",
            status=404,
        )

    def _protect_notification(
        self, record: _Subscription, notification: NetconfNotificationRecord
    ) -> dict[str, object]:
        notification_id = new_uuid7()
        received_at_ns = time.time_ns()
        metadata: dict[str, object] = {
            "notification_id": notification_id,
            "subscription_id": record.subscription_id,
            "project_id": record.target.project_id,
            "device_id": record.target.device.id,
            "device_name": record.target.device.name,
            "endpoint_id": record.target.endpoint.id,
            "stream": record.stream,
            "kind": notification.kind.value,
            "event_time": notification.event_time,
            "received_at_ns": received_at_ns,
            "content_qnames": list(notification.content_qnames),
            "payload_sha256": notification.payload_sha256,
            "phase_after": (
                notification.phase_after.value
                if notification.phase_after is not None
                else record.subscriber.phase.value
            ),
        }
        artifact_id = new_uuid7()
        evidence = {
            "schema_version": "netverify-netconf-notification-evidence/v1",
            "notification": metadata,
            "raw_xml": _xml_text(notification.raw_xml),
        }
        self._protection.protect(
            _canonical_json(evidence),
            project_id=record.target.project_id,
            artifact_id=artifact_id,
            schema_version="netverify-netconf-notification-evidence/v1",
            provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
        )
        metadata["artifact_id"] = artifact_id
        return metadata

    def _prune_subscriptions(self) -> None:
        if len(self._subscriptions) < _MAX_SUBSCRIPTIONS:
            return
        inactive = sorted(
            (
                item
                for item in self._subscriptions.values()
                if item.phase
                in {
                    NetconfSubscriptionPhase.COMPLETED.value,
                    NetconfSubscriptionPhase.TERMINATED.value,
                    NetconfSubscriptionPhase.FAILED.value,
                }
            ),
            key=lambda item: item.started_at_ns,
        )
        if not inactive:
            raise WorkbenchServiceError(
                "NETCONF_SUBSCRIPTION_HISTORY_LIMIT_REACHED",
                "NETCONF 구독 이력 한도에 도달했습니다. 활성 구독을 먼저 종료하세요.",
                status=409,
            )
        self._subscriptions.pop(inactive[0].subscription_id, None)

    async def _execute_read_async(
        self,
        target: _Target,
        *,
        operation: str,
        datastore: str,
        subtree_filter: str,
    ) -> dict[str, object]:
        started = time.time_ns()
        request_xml = b""
        response_xml = b""
        opened: _OpenedSession | None = None
        status = "ERROR"
        error_code: str | None = None
        error_message: str | None = None
        rpc_errors: list[dict[str, object]] = []
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfReadRequestBuilder.from_hello(opened.session.peer_hello)
            request_filter = NetconfSubtreeFilter(subtree_filter) if subtree_filter else None
            message_id = f"read-{new_uuid7()}"
            if operation == "get":
                request_xml = builder.get(message_id, request_filter=request_filter)
            else:
                try:
                    selected_datastore = NetconfDatastore(datastore.strip().casefold())
                except ValueError as cause:
                    raise WorkbenchServiceError(
                        "NETCONF_DATASTORE_INVALID",
                        "get-config datastore가 올바르지 않습니다.",
                    ) from cause
                request_xml = builder.get_config(
                    message_id,
                    source=selected_datastore,
                    request_filter=request_filter,
                )
            reply = await opened.session.rpc(request_xml)
            response_xml = reply.message.payload
            rpc_errors = [_rpc_error_json(item) for item in reply.errors]
            status = "PASSED" if reply.successful else "FAILED"
            if reply.errors:
                error_code = reply.errors[0].error_tag or "NETCONF_RPC_ERROR"
                error_message = (
                    reply.errors[0].error_message or "NETCONF RPC가 오류를 반환했습니다."
                )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            error_code, error_message = _safe_error(cause)
        finally:
            if opened is not None:
                await opened.session.close()
        ended = time.time_ns()
        return self._finalize(
            target,
            operation=operation,
            status=status,
            started_at_ns=started,
            ended_at_ns=ended,
            request_xml=request_xml,
            response_xml=response_xml,
            error_code=error_code,
            error_message=error_message,
            rpc_errors=rpc_errors,
            capabilities=() if opened is None else opened.capabilities,
            negotiation={} if opened is None else opened.negotiation,
        )

    async def _execute_yang_library_async(self, target: _Target) -> dict[str, object]:
        started = time.time_ns()
        request_xml = b""
        response_xml = b""
        opened: _OpenedSession | None = None
        inventory_json: dict[str, object] | None = None
        status = "ERROR"
        error_code: str | None = None
        error_message: str | None = None
        rpc_errors: list[dict[str, object]] = []
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfReadRequestBuilder.from_hello(opened.session.peer_hello)
            request_xml = builder.get(
                f"yang-library-{new_uuid7()}",
                request_filter=NetconfSubtreeFilter(
                    f'<yang-library xmlns="{YANG_LIBRARY_NAMESPACE}"/>'
                ),
            )
            reply = await opened.session.rpc(request_xml)
            response_xml = reply.message.payload
            rpc_errors = [_rpc_error_json(item) for item in reply.errors]
            inventory = parse_yang_library_reply(reply)
            inventory_json = _yang_inventory_json(inventory)
            status = "PASSED"
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            error_code, error_message = _safe_error(cause)
            status = "FAILED"
        finally:
            if opened is not None:
                await opened.session.close()
        ended = time.time_ns()
        receipt = self._finalize(
            target,
            operation="yang-library-inventory",
            status=status,
            started_at_ns=started,
            ended_at_ns=ended,
            request_xml=request_xml,
            response_xml=response_xml,
            error_code=error_code,
            error_message=error_message,
            rpc_errors=rpc_errors,
            capabilities=() if opened is None else opened.capabilities,
            negotiation={} if opened is None else opened.negotiation,
            extra_secret=(
                None if inventory_json is None else {"yang_inventory": inventory_json}
            ),
        )
        return {**receipt, "inventory": inventory_json}

    async def _preflight_write_async(
        self,
        target: _Target,
        config: bytes,
        timeout: int,
        lock_candidate: bool,
    ) -> dict[str, object]:
        started = time.time_ns()
        opened: _OpenedSession | None = None
        before_xml = b""
        request_xml = b""
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfReadRequestBuilder.from_hello(opened.session.peer_hello)
            request_xml = builder.get_config(
                f"preflight-{new_uuid7()}",
                source=NetconfDatastore.CANDIDATE,
            )
            reply = await opened.session.rpc(request_xml)
            if not reply.successful:
                raise WorkbenchServiceError(
                    "NETCONF_BEFORE_SNAPSHOT_FAILED",
                    "candidate datastore 사전 스냅샷을 가져오지 못했습니다.",
                    status=422,
                )
            before_xml = reply.message.payload
            now = datetime.now(UTC)
            expires_at = now + timedelta(minutes=10)
            request = self._write_request(
                target,
                config=config,
                before_xml=before_xml,
                capabilities=opened.capabilities,
                timeout=timeout,
                approval_binding_hash=None,
                approval_expires_at=expires_at,
                lock_candidate=lock_candidate,
            )
            binding = calculate_write_context_hash(request)
            request = replace(request, approval_binding_hash=binding)
            plan = build_write_plan(
                request,
                derive_netconf_write_capabilities(opened.session.peer_hello),
                now=now,
            )
            ended = time.time_ns()
            receipt = self._finalize(
                target,
                operation="candidate-preflight",
                status="PASSED",
                started_at_ns=started,
                ended_at_ns=ended,
                request_xml=request_xml,
                response_xml=before_xml,
                error_code=None,
                error_message=None,
                rpc_errors=[],
                capabilities=opened.capabilities,
                negotiation=opened.negotiation,
            )
            return {
                **receipt,
                "approval_binding_hash": binding,
                "approval_expires_at": expires_at.isoformat(),
                "before_snapshot_hash": _snapshot_hash(before_xml),
                "config_sha256": hashlib.sha256(config).hexdigest(),
                "confirmed_timeout_seconds": timeout,
                "operation_sequence": list(plan.operation_sequence),
                "write_mode": "locked" if lock_candidate else "global-shared",
                "lock_candidate": lock_candidate,
            }
        except NetconfWriteRejected as cause:
            raise WorkbenchServiceError(
                cause.issues[0].code,
                cause.issues[0].message,
                status=422,
            ) from cause
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=422) from cause
        finally:
            if opened is not None:
                await opened.session.close()

    async def _execute_write_async(
        self,
        target: _Target,
        config: bytes,
        timeout: int,
        binding: str,
        expires_at: datetime,
        lock_candidate: bool,
    ) -> dict[str, object]:
        started = time.time_ns()
        opened: _OpenedSession | None = None
        before_xml = b""
        after_xml = b""
        error_code: str | None = None
        error_message: str | None = None
        execution: dict[str, object] = {}
        status = "ERROR"
        try:
            opened = await self._open(target.endpoint)
            builder = NetconfReadRequestBuilder.from_hello(opened.session.peer_hello)
            before_request = builder.get_config(
                f"write-before-{new_uuid7()}",
                source=NetconfDatastore.CANDIDATE,
            )
            before_reply = await opened.session.rpc(before_request)
            if not before_reply.successful:
                raise WorkbenchServiceError(
                    "NETCONF_BEFORE_SNAPSHOT_FAILED",
                    "candidate datastore 사전 스냅샷을 가져오지 못했습니다.",
                    status=422,
                )
            before_xml = before_reply.message.payload
            request = self._write_request(
                target,
                config=config,
                before_xml=before_xml,
                capabilities=opened.capabilities,
                timeout=timeout,
                approval_binding_hash=binding,
                approval_expires_at=expires_at,
                lock_candidate=lock_candidate,
            )
            now = datetime.now(UTC)
            capabilities = derive_netconf_write_capabilities(opened.session.peer_hello)
            plan = build_write_plan(request, capabilities, now=now)
            executor = NetconfCandidateWriteExecutor(opened.session)

            async def post_check() -> NetconfWriteCheckResult:
                nonlocal after_xml
                post_builder = NetconfReadRequestBuilder.from_hello(opened.session.peer_hello)
                post_request = post_builder.get_config(
                    f"write-after-{new_uuid7()}",
                    source=NetconfDatastore.CANDIDATE,
                )
                post_reply = await opened.session.rpc(post_request)
                after_xml = post_reply.message.payload
                return NetconfWriteCheckResult(
                    passed=post_reply.successful,
                    evidence_hash=hashlib.sha256(after_xml).hexdigest(),
                )

            result = await executor.execute(plan, config, post_check=post_check)
            execution = _write_result_json(result)
            status = (
                "PASSED"
                if result.status is NetconfWriteExecutionStatus.CONFIRMED
                else "FAILED"
            )
            error_code = result.failure_code
        except NetconfWriteRejected as cause:
            error_code = cause.issues[0].code
            error_message = cause.issues[0].message
            status = "FAILED"
        except NetconfWriteExecutionError as cause:
            error_code = cause.code
            error_message = str(cause)
            execution = {} if cause.result is None else _write_result_json(cause.result)
            status = "FAILED"
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            error_code, error_message = _safe_error(cause)
        finally:
            if opened is not None:
                await opened.session.close()
        ended = time.time_ns()
        receipt = self._finalize(
            target,
            operation=(
                "candidate-confirmed-write"
                if lock_candidate
                else "candidate-confirmed-global-shared-write"
            ),
            status=status,
            started_at_ns=started,
            ended_at_ns=ended,
            request_xml=config,
            response_xml=after_xml,
            error_code=error_code,
            error_message=error_message,
            rpc_errors=[],
            capabilities=() if opened is None else opened.capabilities,
            negotiation={} if opened is None else opened.negotiation,
            extra_secret={
                "before_xml": _xml_text(before_xml),
                "execution": execution,
                "write_mode": "locked" if lock_candidate else "global-shared",
            },
        )
        return {
            **receipt,
            "execution": execution,
            "write_mode": "locked" if lock_candidate else "global-shared",
        }

    async def _open(self, endpoint: EndpointRecord) -> _OpenedSession:
        trust = _trust_from_endpoint(endpoint)
        timeout_seconds = max(1.0, endpoint.timeout_ms / 1000)
        ssh_endpoint = NetconfSshEndpoint(
            endpoint_id=endpoint.id,
            remote_host=endpoint.host,
            remote_port=endpoint.port,
            credential_ref=_required_text(endpoint.credential_ref_id, "credential_ref_id"),
            trust=trust,
            connect_timeout_seconds=timeout_seconds,
            login_timeout_seconds=timeout_seconds,
        )
        resolver = InteractiveVaultNetconfCredentialResolver(self._vault)
        transport = await AsyncSshNetconfTransport.connect(ssh_endpoint, resolver)
        session = NetconfSession(
            transport,
            _LOCAL_HELLO,
            codec_limits=_WORKBENCH_NETCONF_LIMITS,
            config=NetconfSessionConfig(
                hello_timeout_seconds=timeout_seconds,
                default_rpc_timeout_seconds=timeout_seconds,
                close_timeout_seconds=min(timeout_seconds, 10.0),
            ),
        )
        try:
            hello = await session.start()
        except Exception:
            await session.close()
            raise
        negotiation = asdict(transport.negotiation)
        negotiation["trust_mode"] = transport.negotiation.trust_mode.value
        return _OpenedSession(session, tuple(hello.capabilities), negotiation)

    def _target(self, endpoint_id: str) -> _Target:
        endpoint_id = _required_text(endpoint_id, "endpoint_id")
        endpoint = self._inventory.get_endpoint(endpoint_id)
        if endpoint is None:
            raise WorkbenchServiceError(
                "ENDPOINT_NOT_FOUND",
                "NETCONF endpoint를 찾을 수 없습니다.",
                status=404,
            )
        if endpoint.protocol.casefold() != "netconf":
            raise WorkbenchServiceError(
                "ENDPOINT_PROTOCOL_INVALID",
                "선택한 endpoint는 NETCONF가 아닙니다.",
            )
        device = self._inventory.get_device(endpoint.device_id)
        if device is None:
            raise WorkbenchServiceError(
                "DEVICE_NOT_FOUND",
                "NETCONF 대상 장비를 찾을 수 없습니다.",
                status=404,
            )
        return _Target(device.project_id, device, endpoint)

    def _write_request(
        self,
        target: _Target,
        *,
        config: bytes,
        before_xml: bytes,
        capabilities: tuple[str, ...],
        timeout: int,
        approval_binding_hash: str | None,
        approval_expires_at: datetime,
        lock_candidate: bool,
    ) -> NetconfWriteRequest:
        fixture_hash = hashlib.sha256(config).hexdigest()
        inventory_hash = hashlib.sha256(
            _canonical_json(
                {
                    "device": asdict(target.device),
                    "endpoint": asdict(target.endpoint),
                }
            )
        ).hexdigest()
        parameter_hash = hashlib.sha256(
            _canonical_json(
                {
                    "confirmed_timeout_seconds": timeout,
                    "fixture_hash": fixture_hash,
                    "lock_candidate": lock_candidate,
                }
            )
        ).hexdigest()
        scenario = (
            b"interactive-netconf-candidate-confirmed-locked/v1"
            if lock_candidate
            else b"interactive-netconf-candidate-confirmed-global-shared/v1"
        )
        scenario_hash = hashlib.sha256(scenario).hexdigest()
        return NetconfWriteRequest(
            path=NetconfWritePath.CANDIDATE_CONFIRMED,
            # The executor verifies the live SSH transport by EndpointRecord.id.
            # Device identity remains bound through inventory_hash and the receipt.
            target_device_id=target.endpoint.id,
            target_allowed=True,
            lab_opt_in=True,
            schema_hash=hashlib.sha256(_canonical_json(sorted(capabilities))).hexdigest(),
            fixture_hash=fixture_hash,
            before_snapshot_hash=_snapshot_hash(before_xml),
            scenario_hash=scenario_hash,
            parameter_hash=parameter_hash,
            inventory_hash=inventory_hash,
            policy_hash=DEFAULT_NETCONF_SSH_ALGORITHM_POLICY.sha256,
            approval_binding_hash=approval_binding_hash,
            approval_expires_at=approval_expires_at,
            confirmed_timeout_seconds=timeout,
            lock_candidate=lock_candidate,
        )

    def _finalize(
        self,
        target: _Target,
        *,
        operation: str,
        status: str,
        started_at_ns: int,
        ended_at_ns: int,
        request_xml: bytes,
        response_xml: bytes,
        error_code: str | None,
        error_message: str | None,
        rpc_errors: list[dict[str, object]],
        capabilities: tuple[str, ...],
        negotiation: dict[str, object],
        extra_secret: dict[str, object] | None = None,
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": target.project_id,
            "device_id": target.device.id,
            "device_name": target.device.name,
            "endpoint_id": target.endpoint.id,
            "endpoint": f"{target.endpoint.host}:{target.endpoint.port}",
            "operation": operation,
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "request_sha256": hashlib.sha256(request_xml).hexdigest() if request_xml else None,
            "response_sha256": hashlib.sha256(response_xml).hexdigest() if response_xml else None,
            "error_code": error_code,
            "error_message": error_message,
            "rpc_errors": rpc_errors,
            "server_capability_count": len(capabilities),
        }
        secret_payload: dict[str, object] = {
            "receipt": metadata,
            "request_xml": _xml_text(request_xml),
            "response_xml": _xml_text(response_xml),
            "server_capabilities": list(capabilities),
            "ssh_negotiation": negotiation,
        }
        if extra_secret:
            secret_payload.update(extra_secret)
        provenance_hash = hashlib.sha256(_canonical_json(metadata)).hexdigest()
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json(secret_payload),
                project_id=target.project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=provenance_hash,
            )
        except Exception:
            artifact_id = ""
            if metadata["status"] == "PASSED":
                metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "NETCONF_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "NETCONF 실행은 끝났지만 보호된 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {
            **metadata,
            "response_xml": _preview_xml(response_xml),
            "server_capabilities": list(capabilities),
            "ssh_negotiation": negotiation,
        }


def _target_json(device: DeviceRecord, endpoint: EndpointRecord) -> dict[str, object]:
    return {
        "device_id": device.id,
        "device_name": device.name,
        "endpoint_id": endpoint.id,
        "host": endpoint.host,
        "port": endpoint.port,
        "timeout_ms": endpoint.timeout_ms,
        "credential_ref_id": endpoint.credential_ref_id,
        "trust_policy": json.loads(endpoint.trust_policy_json),
    }


def _stream_json(stream: object) -> dict[str, object]:
    return {
        "name": stream.name,  # type: ignore[attr-defined]
        "description": stream.description,  # type: ignore[attr-defined]
        "replay_support": stream.replay_support,  # type: ignore[attr-defined]
        "replay_log_creation_time": stream.replay_log_creation_time,  # type: ignore[attr-defined]
        "replay_log_aged_time": stream.replay_log_aged_time,  # type: ignore[attr-defined]
    }


def _subscription_json(record: _Subscription) -> dict[str, object]:
    return {
        "subscription_id": record.subscription_id,
        "project_id": record.target.project_id,
        "device_id": record.target.device.id,
        "device_name": record.target.device.name,
        "endpoint_id": record.target.endpoint.id,
        "endpoint": f"{record.target.endpoint.host}:{record.target.endpoint.port}",
        "stream": record.stream,
        "filter_kind": record.filter_kind,
        "phase": record.phase,
        "notification_count": len(record.notifications),
        "started_at_ns": record.started_at_ns,
        "ended_at_ns": record.ended_at_ns,
        "error_code": record.error_code,
        "error_message": record.error_message,
        "stream_inventory_sha256": record.inventory.reply_sha256,
        "streams": [_stream_json(item) for item in record.inventory.streams],
    }


def _yang_inventory_json(inventory: NetconfYangLibraryInventory) -> dict[str, object]:
    module_sets: list[dict[str, object]] = []
    module_count = 0
    submodule_count = 0
    feature_count = 0
    deviation_count = 0
    for module_set in inventory.module_sets:
        modules: list[dict[str, object]] = []
        for module in module_set.modules:
            module_count += 1
            submodule_count += len(module.submodules)
            feature_count += len(module.features)
            deviation_count += len(module.deviations)
            modules.append(
                {
                    "module_set": module_set.name,
                    "name": module.name,
                    "revision": module.revision,
                    "namespace": module.namespace,
                    "conformance": module.conformance.value,
                    "locations": list(module.locations),
                    "features": list(module.features),
                    "deviations": list(module.deviations),
                    "submodules": [
                        {
                            "name": item.name,
                            "revision": item.revision,
                            "locations": list(item.locations),
                        }
                        for item in module.submodules
                    ],
                }
            )
        module_sets.append({"name": module_set.name, "modules": modules})
    return {
        "content_id": inventory.content_id,
        "inventory_hash": inventory.inventory_hash,
        "raw_reply_sha256": inventory.raw_reply_sha256,
        "raw_library_sha256": inventory.raw_library_sha256,
        "summary": {
            "module_set_count": len(inventory.module_sets),
            "module_count": module_count,
            "submodule_count": submodule_count,
            "feature_count": feature_count,
            "deviation_count": deviation_count,
            "schema_count": len(inventory.schemas),
            "datastore_count": len(inventory.datastores),
            "unknown_xml_count": len(inventory.unknown_xml),
        },
        "module_sets": module_sets,
        "schemas": [
            {"name": item.name, "module_sets": list(item.module_sets)}
            for item in inventory.schemas
        ],
        "datastores": [
            {"name": item.name, "schema": item.schema}
            for item in inventory.datastores
        ],
        "unknown_xml": [
            {
                "namespace": item.namespace,
                "local_name": item.local_name,
                "path": list(item.path),
                "sha256": item.sha256,
                "byte_count": len(item.raw_xml),
            }
            for item in inventory.unknown_xml
        ],
    }


def _credential_json(metadata: object) -> dict[str, object]:
    return {
        "credential_id": metadata.credential_id,  # type: ignore[attr-defined]
        "kind": metadata.kind.value,  # type: ignore[attr-defined]
        "label": metadata.label,  # type: ignore[attr-defined]
        "username": metadata.public_fields.get("username", ""),  # type: ignore[attr-defined]
        "version": metadata.version,  # type: ignore[attr-defined]
    }


def _trust_from_endpoint(endpoint: EndpointRecord) -> NetconfHostKeyTrust:
    try:
        payload = json.loads(endpoint.trust_policy_json)
    except json.JSONDecodeError as cause:
        raise WorkbenchServiceError(
            "NETCONF_TRUST_POLICY_INVALID",
            "NETCONF host-key 정책을 읽을 수 없습니다.",
        ) from cause
    if not isinstance(payload, dict):
        raise WorkbenchServiceError(
            "NETCONF_TRUST_POLICY_INVALID",
            "NETCONF host-key 정책 형식이 올바르지 않습니다.",
        )
    try:
        mode = NetconfHostKeyTrustMode(payload.get("mode"))
        if mode is NetconfHostKeyTrustMode.PINNED_SHA256:
            return NetconfHostKeyTrust(
                mode=mode,
                pinned_sha256=_required_text(payload.get("pinned_sha256"), "pinned_sha256"),
            )
        return NetconfHostKeyTrust(
            mode=mode,
            known_hosts=_required_text(payload.get("known_hosts"), "known_hosts"),
        )
    except (TypeError, ValueError, WorkbenchServiceError) as cause:
        raise WorkbenchServiceError(
            "NETCONF_TRUST_POLICY_INVALID",
            "NETCONF host-key 정책 값이 올바르지 않습니다.",
        ) from cause


def _write_result_json(result: object) -> dict[str, object]:
    return {
        "status": result.status.value,  # type: ignore[attr-defined]
        "execution_context_hash": result.execution_context_hash,  # type: ignore[attr-defined]
        "server_capabilities_hash": result.server_capabilities_hash,  # type: ignore[attr-defined]
        "config_sha256": result.config_sha256,  # type: ignore[attr-defined]
        "persist_id": result.persist_id,  # type: ignore[attr-defined]
        "lock_candidate": result.lock_candidate,  # type: ignore[attr-defined]
        "steps": [asdict(step) for step in result.steps],  # type: ignore[attr-defined]
        "post_check_evidence_hash": result.post_check_evidence_hash,  # type: ignore[attr-defined]
        "unlock_succeeded": result.unlock_succeeded,  # type: ignore[attr-defined]
        "failure_code": result.failure_code,  # type: ignore[attr-defined]
    }


def _rpc_error_json(error: object) -> dict[str, object]:
    return {
        "error_type": error.error_type,  # type: ignore[attr-defined]
        "error_tag": error.error_tag,  # type: ignore[attr-defined]
        "error_severity": error.error_severity,  # type: ignore[attr-defined]
        "error_app_tag": error.error_app_tag,  # type: ignore[attr-defined]
        "error_path": error.error_path,  # type: ignore[attr-defined]
        "error_message": error.error_message,  # type: ignore[attr-defined]
    }


def _safe_error(cause: Exception) -> tuple[str, str]:
    code = getattr(cause, "code", type(cause).__name__.upper())
    if not isinstance(code, str) or not code:
        code = "NETCONF_OPERATION_FAILED"
    host_key_message = "SSH host key가 등록된 신뢰 정책과 일치하지 않습니다."
    safe_messages = {
        "NETCONF_SSH_HOST_KEY_NOT_VERIFIABLE": host_key_message,
        "NETCONF_SSH_HOST_KEY_REJECTED": host_key_message,
        "NETCONF_SSH_AUTHENTICATION_FAILED": "NETCONF SSH 인증에 실패했습니다.",
        "NETCONF_SSH_AUTH_FAILED": "NETCONF SSH 인증에 실패했습니다.",
        "NETCONF_HELLO_TIMEOUT": "NETCONF hello 응답 시간이 초과되었습니다.",
        "NETCONF_RPC_TIMEOUT": "NETCONF RPC 응답 시간이 초과되었습니다.",
    }
    return code, safe_messages.get(code, str(cause) or "NETCONF 작업에 실패했습니다.")


def _config_bytes(value: str) -> bytes:
    if not isinstance(value, str):
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_INVALID",
            "NETCONF 설정 XML이 필요합니다.",
        )
    encoded = value.strip().encode("utf-8")
    if not encoded:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_EMPTY",
            "NETCONF 설정 XML이 비어 있습니다.",
        )
    if len(encoded) > _MAX_XML_BYTES:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_TOO_LARGE",
            "NETCONF 설정 XML이 허용 크기를 초과했습니다.",
        )
    lowered = value.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_DTD_FORBIDDEN",
            "쓰기 설정에는 DTD 또는 entity 선언을 사용할 수 없습니다.",
        )
    if "<!--" in value or "<?" in value:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_MARKUP_FORBIDDEN",
            "쓰기 설정에는 주석 또는 처리 명령을 사용할 수 없습니다.",
        )
    return _unwrap_config_payload(encoded)


def _snapshot_hash(response_xml: bytes) -> str:
    """Hash candidate data without the per-request NETCONF RPC envelope."""

    try:
        root = ET.fromstring(response_xml)
    except ET.ParseError as cause:
        raise WorkbenchServiceError(
            "NETCONF_BEFORE_SNAPSHOT_INVALID",
            "candidate 사전 스냅샷 XML을 해석하지 못했습니다.",
            status=422,
        ) from cause
    data = next(
        (
            child
            for child in root
            if _xml_namespace(child.tag) == _NETCONF_XML_NAMESPACE
            and _xml_name(child.tag) == "data"
        ),
        None,
    )
    if data is None:
        raise WorkbenchServiceError(
            "NETCONF_BEFORE_SNAPSHOT_DATA_MISSING",
            "candidate 사전 스냅샷에 NETCONF data 요소가 없습니다.",
            status=422,
        )
    canonical = ET.canonicalize(
        xml_data=ET.tostring(data, encoding="unicode"),
        with_comments=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _unwrap_config_payload(encoded: bytes) -> bytes:
    """Accept model data or unwrap a copied NETCONF edit-config request."""

    try:
        root = ET.fromstring(encoded)
    except ET.ParseError:
        # The write executor performs the authoritative fragment and safety validation.
        return encoded

    root_name = _xml_name(root.tag)
    root_namespace = _xml_namespace(root.tag)
    if root_namespace != _NETCONF_XML_NAMESPACE or root_name not in {
        "rpc",
        "edit-config",
        "config",
    }:
        return encoded

    operation = root
    if root_name == "rpc":
        operations = [
            child
            for child in root
            if _xml_namespace(child.tag) == _NETCONF_XML_NAMESPACE
        ]
        if len(operations) != 1 or _xml_name(operations[0].tag) != "edit-config":
            raise WorkbenchServiceError(
                "NETCONF_WRITE_RPC_OPERATION_INVALID",
                "쓰기 입력의 rpc에는 edit-config 작업 하나만 있어야 합니다.",
            )
        operation = operations[0]

    if _xml_name(operation.tag) == "edit-config":
        target = next(
            (
                child
                for child in operation
                if _xml_namespace(child.tag) == _NETCONF_XML_NAMESPACE
                and _xml_name(child.tag) == "target"
            ),
            None,
        )
        if target is not None and not any(
            _xml_namespace(child.tag) == _NETCONF_XML_NAMESPACE
            and _xml_name(child.tag) == "candidate"
            for child in target
        ):
            raise WorkbenchServiceError(
                "NETCONF_WRITE_TARGET_INVALID",
                "이 프로그램의 안전 쓰기는 candidate 대상만 허용합니다.",
            )
        configs = [
            child
            for child in operation
            if _xml_namespace(child.tag) == _NETCONF_XML_NAMESPACE
            and _xml_name(child.tag) == "config"
        ]
        if len(configs) != 1:
            raise WorkbenchServiceError(
                "NETCONF_WRITE_CONFIG_WRAPPER_INVALID",
                "edit-config 안에는 config 요소 하나가 필요합니다.",
            )
        config = configs[0]
    else:
        config = operation

    if (config.text or "").strip() or any((child.tail or "").strip() for child in config):
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_WRAPPER_TEXT",
            "config 요소에는 설정 XML 외의 텍스트를 넣을 수 없습니다.",
        )
    children = list(config)
    if not children:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_EMPTY",
            "config 요소 안에 적용할 설정 XML이 없습니다.",
        )
    normalized = b"".join(ET.tostring(child, encoding="utf-8") for child in children)
    if len(normalized) > _MAX_XML_BYTES:
        raise WorkbenchServiceError(
            "NETCONF_WRITE_CONFIG_TOO_LARGE",
            "NETCONF 설정 XML이 허용 크기를 초과했습니다.",
        )
    return normalized


def _xml_name(tag: object) -> str:
    value = str(tag)
    return value.split("}", 1)[1] if value.startswith("{") and "}" in value else value


def _xml_namespace(tag: object) -> str:
    value = str(tag)
    return value[1:].split("}", 1)[0] if value.startswith("{") and "}" in value else ""


def _confirmed_timeout(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 30 <= value <= 600:
        raise WorkbenchServiceError(
            "NETCONF_CONFIRMED_TIMEOUT_OUT_OF_RANGE",
            "confirmed-commit timeout은 30초에서 600초 사이여야 합니다.",
        )
    return value


def _write_mode_lock_candidate(value: str) -> bool:
    if value == "locked":
        return True
    if value == "global-shared":
        return False
    raise WorkbenchServiceError(
        "NETCONF_WRITE_MODE_INVALID",
        "NETCONF 쓰기 모드는 locked 또는 global-shared여야 합니다.",
    )


def _sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise WorkbenchServiceError(
            "NETCONF_APPROVAL_HASH_INVALID",
            f"{label} 값이 올바르지 않습니다.",
        )
    return value


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError(
            "WORKBENCH_INPUT_INVALID",
            f"{label} 값이 필요합니다.",
        )
    return value


def _notification_filter_kind(value: str) -> NetconfNotificationFilterKind:
    try:
        return NetconfNotificationFilterKind(_required_text(value, "filter_kind").casefold())
    except ValueError as cause:
        raise WorkbenchServiceError(
            "NETCONF_NOTIFICATION_FILTER_INVALID",
            "NETCONF 알림 필터는 none, subtree 또는 xpath여야 합니다.",
        ) from cause


def _optional_datetime(value: str, label: str) -> datetime | None:
    if not isinstance(value, str):
        raise WorkbenchServiceError(
            "NETCONF_NOTIFICATION_TIME_INVALID", f"{label} 형식이 올바르지 않습니다."
        )
    if not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "NETCONF_NOTIFICATION_TIME_INVALID",
            f"{label}에는 시간대가 포함된 ISO 8601 시각을 입력하세요.",
        ) from cause
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise WorkbenchServiceError(
            "NETCONF_NOTIFICATION_TIME_INVALID",
            f"{label}에는 시간대가 포함되어야 합니다.",
        )
    return parsed


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _xml_text(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def _preview_xml(value: bytes) -> str:
    if len(value) <= _MAX_XML_BYTES:
        return _xml_text(value)
    return (
        _xml_text(value[:_MAX_XML_BYTES]) + "\n<!-- 표시 한도 이후 내용은 보호된 증적에 저장됨 -->"
    )
