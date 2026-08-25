"""Operational NMS bridge for inventory, bounded status, alarms, and timeline."""

from __future__ import annotations

import asyncio
import hashlib
import socket
import time
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from netverify.engine import ProjectDeviceService
from netverify.nms import (
    InMemoryNmsAlarmStore,
    InMemoryNmsStatusStore,
    InMemoryNmsTimelineStore,
    NmsAlarmProfile,
    NmsAlarmRule,
    NmsAlarmSeverity,
    NmsAlarmSourceEvent,
    NmsAlarmSourceKind,
    NmsAlarmState,
    NmsCapabilityManifestSnapshot,
    NmsKpiProfile,
    NmsKpiSourceProfile,
    NmsKpiTarget,
    NmsNormalizationRule,
    NmsPollLease,
    NmsSourceRequest,
    NmsSourceSample,
    NmsStatusError,
    NmsStatusPlan,
    NmsStatusPoller,
    NmsTimelineClock,
    ProjectNmsInventoryService,
    append_alarm_timeline_event,
    append_run_action_timeline_event,
    append_status_timeline_event,
)
from netverify.storage import new_uuid7

from .netconf_service import WorkbenchServiceError
from .syslog_service import SyslogWorkbenchService

ReceiptProvider = Callable[[str | None], tuple[dict[str, Any], ...]]
_PASS_STATUSES = frozenset({"PASSED", "SUCCESS", "SUCCEEDED", "COMPLETED", "APPLIED"})
_STATUS_SOURCE_KINDS = frozenset({"snmp", "netconf", "ssh"})


class _ReceiptStatusAdapter:
    def __init__(self, receipts: Mapping[str, dict[str, Any]], source_kind: str) -> None:
        self._receipts = dict(receipts)
        self._source_kind = source_kind

    async def poll(self, request: NmsSourceRequest) -> NmsSourceSample:
        receipt = self._receipts.get(request.device_id)
        if receipt is None:
            raise NmsStatusError(
                "NMS_STATUS_RECEIPT_UNAVAILABLE",
                "장비에 연결된 최근 검증 영수증이 없습니다.",
            )
        if _status_source_kind(receipt.get("protocol")) != self._source_kind:
            raise NmsStatusError(
                "NMS_STATUS_SOURCE_CHANGED",
                "최근 검증 영수증의 source가 고정 profile과 다릅니다.",
            )
        status = str(receipt.get("status", "")).upper()
        receipt_id = str(receipt.get("receipt_id") or receipt.get("id") or "")
        if not receipt_id:
            raise NmsStatusError(
                "NMS_STATUS_RECEIPT_INVALID",
                "최근 검증 영수증에 식별자가 없습니다.",
            )
        observed_at_ns = int(receipt.get("ended_at_ns") or receipt.get("completed_at_ns") or 0)
        if observed_at_ns <= 0:
            raise NmsStatusError(
                "NMS_STATUS_RECEIPT_INVALID",
                "최근 검증 영수증에 완료 시각이 없습니다.",
            )
        return NmsSourceSample(
            value=1 if status in _PASS_STATUSES else 0,
            unit="boolean",
            source_sample_id=receipt_id,
            observed_at_ns=observed_at_ns,
        )


class NmsWorkbenchService:
    """Connect session-local NMS stores to real inventory, receipts, and Syslog observations."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        manifest_bytes: bytes,
        syslog: SyslogWorkbenchService,
        receipt_providers: Mapping[str, ReceiptProvider],
    ) -> None:
        self._inventory_source = inventory
        self._syslog = syslog
        self._receipt_providers = dict(receipt_providers)
        manifest = NmsCapabilityManifestSnapshot.from_json_bytes(manifest_bytes)
        self.inventory = ProjectNmsInventoryService(inventory, manifest)
        self.status = InMemoryNmsStatusStore()
        self.alarms = InMemoryNmsAlarmStore(_alarm_profile())
        self.timeline = InMemoryNmsTimelineStore(id_factory=new_uuid7)
        self._host_id = socket.gethostname() or "localhost"
        self._engine_instance_id = new_uuid7()
        self._epoch_id = new_uuid7()

    def refresh_status(self, *, project_id: str, stale_after_seconds: int) -> dict[str, object]:
        project_id = _text(project_id, "project_id")
        if not 1 <= stale_after_seconds <= 86_400:
            raise WorkbenchServiceError(
                "NMS_STATUS_STALE_THRESHOLD_INVALID",
                "상태 stale 기준은 1~86400초여야 합니다.",
            )
        inventory = self._inventory_source.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        if not inventory.devices:
            raise WorkbenchServiceError(
                "NMS_STATUS_TARGET_REQUIRED",
                "상태 snapshot을 만들 장비를 먼저 등록하세요.",
            )
        receipts = self._latest_device_receipts(project_id)
        source_kinds: dict[str, str] = {}
        targets: list[NmsKpiTarget] = []
        for item in inventory.devices:
            receipt = receipts.get(item.device.id)
            source_kind = (
                _status_source_kind(receipt.get("protocol"))
                if receipt is not None
                else _device_source_kind(item.endpoints)
            )
            source_kinds[item.device.id] = source_kind
            targets.append(NmsKpiTarget(item.device.id, _status_profile(source_kind)))
        adapters = {
            f"workbench.{kind}.receipt": _ReceiptStatusAdapter(receipts, kind)
            for kind in _STATUS_SOURCE_KINDS
        }
        now_ns = time.time_ns()
        run_id = new_uuid7()
        lease = NmsPollLease(
            run_id=run_id,
            lease_id=new_uuid7(),
            issued_at_ns=now_ns - 1_000_000,
            expires_at_ns=now_ns + 2_000_000_000,
            interval_ns=1_000_000_000,
            poll_budget_ns=500_000_000,
            stale_after_ns=stale_after_seconds * 1_000_000_000,
            max_poll_cycles=1,
        )
        plan = NmsStatusPlan(project_id, lease, tuple(targets))
        started_clock = self._clock(source_wall_time_ns=now_ns)
        append_run_action_timeline_event(
            self.timeline,
            project_id=project_id,
            run_id=run_id,
            action="status-refresh-started",
            source_event_id=f"nms-status-run:{run_id}:started",
            clock=started_clock,
        )
        try:
            result = asyncio.run(NmsStatusPoller(adapters, self.status).run(plan))
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _service_error(cause, "NMS_STATUS_REFRESH_FAILED") from cause
        samples_by_series = {item.series_id: item for item in result.samples}
        for view in result.views:
            if view.series_id is None:
                continue
            sample = samples_by_series.get(view.series_id)
            if sample is None:
                continue
            append_status_timeline_event(
                self.timeline,
                view,
                project_id=project_id,
                source_event_id=f"nms-status:{run_id}:{view.device_id}",
                source_event_sha256=sample.source_sample_id_sha256,
                clock=self._clock(source_wall_time_ns=view.last_observed_at_ns),
            )
        append_run_action_timeline_event(
            self.timeline,
            project_id=project_id,
            run_id=run_id,
            action="status-refresh-completed",
            source_event_id=f"nms-status-run:{run_id}:completed",
            clock=self._clock(source_wall_time_ns=result.completed_at_ns),
        )
        return {
            "project_id": project_id,
            "run_id": result.run_id,
            "lease_id": result.lease_id,
            "plan_sha256": result.plan_sha256,
            "result_sha256": result.result_sha256,
            "device_count": len(result.views),
            "sample_count": len(result.samples),
            "unknown_count": sum(item.series_id is None for item in result.views),
            "stop_reason": result.stop_reason,
            "source_kinds": source_kinds,
        }

    def sync_syslog_alarms(self, *, project_id: str, limit: int) -> dict[str, object]:
        project_id = _text(project_id, "project_id")
        if not 1 <= limit <= 1_000:
            raise WorkbenchServiceError(
                "NMS_ALARM_SYNC_LIMIT_INVALID", "Syslog 동기화 제한은 1~1000이어야 합니다."
            )
        inventory = self._inventory_source.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        events = self._syslog.list_events(project_id=project_id, limit=limit)
        matched = 0
        skipped = 0
        alarm_ids: set[str] = set()
        for event in events:
            device_id = _match_device_id(event, inventory.devices)
            severity = event.get("severity")
            if device_id is None or isinstance(severity, bool) or not isinstance(severity, int):
                skipped += 1
                continue
            if severity not in range(0, 5):
                skipped += 1
                continue
            source_event_id = str(event.get("event_id") or event.get("observation_id") or "")
            raw_sha256 = str(event.get("raw_sha256") or "")
            if not source_event_id or not _is_sha256(raw_sha256):
                skipped += 1
                continue
            received_at_ns = int(event.get("received_at_ns") or 0)
            if received_at_ns <= 0:
                skipped += 1
                continue
            source_host = str(event.get("source_host") or "unknown")
            source_port = event.get("source_port")
            object_key = str(
                event.get("msgid")
                or event.get("app_name")
                or event.get("hostname")
                or "syslog"
            )
            alarm = self.alarms.ingest(
                NmsAlarmSourceEvent(
                    project_id=project_id,
                    device_id=device_id,
                    source_kind=NmsAlarmSourceKind.SYSLOG,
                    source_instance_id=f"syslog:{source_host}:{source_port}",
                    source_event_id=source_event_id,
                    event_code=f"syslog.severity.{severity}",
                    object_key=object_key,
                    received_at_ns=received_at_ns,
                    source_time_ns=_source_time_ns(event.get("source_timestamp")),
                    raw_event_sha256=raw_sha256,
                )
            )
            append_alarm_timeline_event(
                self.timeline,
                alarm,
                clock=self._clock(source_wall_time_ns=alarm.last_received_at_ns),
            )
            alarm_ids.add(alarm.alarm_id)
            matched += 1
        stale = self.alarms.sweep_stale(now_ns=time.time_ns())
        for alarm in stale:
            append_alarm_timeline_event(
                self.timeline,
                alarm,
                clock=self._clock(source_wall_time_ns=alarm.last_received_at_ns),
            )
        return {
            "project_id": project_id,
            "examined_count": len(events),
            "matched_event_count": matched,
            "skipped_event_count": skipped,
            "alarm_count": len(alarm_ids),
            "stale_transition_count": len(stale),
        }

    def _latest_device_receipts(self, project_id: str) -> dict[str, dict[str, Any]]:
        latest: dict[str, dict[str, Any]] = {}
        for protocol, provider in self._receipt_providers.items():
            try:
                receipts = provider(project_id)
            except Exception:
                continue
            for raw in receipts:
                if not isinstance(raw, dict):
                    continue
                device_id = raw.get("device_id")
                if not isinstance(device_id, str) or not device_id:
                    continue
                receipt = dict(raw)
                receipt.setdefault("protocol", protocol)
                previous = latest.get(device_id)
                if previous is None or _receipt_time(receipt) > _receipt_time(previous):
                    latest[device_id] = receipt
        return latest

    def _clock(self, *, source_wall_time_ns: int | None) -> NmsTimelineClock:
        return NmsTimelineClock(
            host_id=self._host_id,
            engine_instance_id=self._engine_instance_id,
            monotonic_epoch_id=self._epoch_id,
            receive_monotonic_ns=time.monotonic_ns(),
            received_at_utc_ns=time.time_ns(),
            clock_uncertainty_ns=1_000_000,
            wall_clock_source="windows.precise-system-time",
            monotonic_source="windows.query-performance-counter",
            source_wall_time_ns=source_wall_time_ns,
        )


def _status_profile(source_kind: str) -> NmsKpiProfile:
    source_id = f"workbench.{source_kind}.receipt"
    query_hash = hashlib.sha256(
        f"workbench-last-validation-receipt/v1:{source_kind}".encode()
    ).hexdigest()
    return NmsKpiProfile(
        profile_id=f"workbench-last-validation-{source_kind}",
        profile_version=1,
        kpi_id="workbench.last-validation.success",
        output_unit="boolean",
        sources=(
            NmsKpiSourceProfile(
                source_id,
                source_kind,
                query_hash,
                NmsNormalizationRule(
                    f"workbench-{source_kind}-boolean-v1",
                    "boolean",
                    "boolean",
                ),
            ),
        ),
    )


def _alarm_profile() -> NmsAlarmProfile:
    severity_mapping = {
        0: NmsAlarmSeverity.CRITICAL,
        1: NmsAlarmSeverity.CRITICAL,
        2: NmsAlarmSeverity.CRITICAL,
        3: NmsAlarmSeverity.MAJOR,
        4: NmsAlarmSeverity.WARNING,
    }
    return NmsAlarmProfile(
        profile_id="workbench-syslog-severity-v1",
        profile_version=1,
        dedup_window_ns=60_000_000_000,
        stale_after_ns=900_000_000_000,
        rules=tuple(
            NmsAlarmRule(
                rule_id=f"syslog-severity-{severity}",
                source_kind=NmsAlarmSourceKind.SYSLOG,
                event_code=f"syslog.severity.{severity}",
                alarm_code="syslog.high-severity",
                state=NmsAlarmState.ACTIVE,
                severity=alarm_severity,
            )
            for severity, alarm_severity in severity_mapping.items()
        ),
    )


def _match_device_id(event: Mapping[str, object], devices: tuple[Any, ...]) -> str | None:
    candidates = {
        str(event.get("source_host") or "").casefold(),
        str(event.get("hostname") or "").casefold(),
    }
    candidates.discard("")
    for item in devices:
        device = item.device
        values = {
            device.name.casefold(),
            device.mgmt_host.casefold(),
            (device.resolved_ip or "").casefold(),
        }
        values.update(endpoint.host.casefold() for endpoint in item.endpoints)
        if candidates.intersection(values):
            return device.id
    return None


def _device_source_kind(endpoints: tuple[Any, ...]) -> str:
    protocols = {str(endpoint.protocol).casefold() for endpoint in endpoints}
    if "snmp" in protocols:
        return "snmp"
    if "netconf" in protocols:
        return "netconf"
    return "ssh"


def _status_source_kind(protocol: object) -> str:
    value = str(protocol or "").casefold()
    if value == "snmp":
        return "snmp"
    if value == "netconf":
        return "netconf"
    return "ssh"


def _receipt_time(receipt: Mapping[str, object]) -> int:
    return int(receipt.get("ended_at_ns") or receipt.get("completed_at_ns") or 0)


def _source_time_ns(value: object) -> int | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1_000_000_000)
    except ValueError:
        return None


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("NMS_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _service_error(cause: Exception, fallback_code: str) -> WorkbenchServiceError:
    code = str(getattr(cause, "code", fallback_code)).upper()
    message = str(getattr(cause, "message", "NMS 작업을 완료하지 못했습니다."))
    return WorkbenchServiceError(code, message, status=502)
