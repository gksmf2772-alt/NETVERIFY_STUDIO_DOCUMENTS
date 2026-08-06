"""Bounded local NMS alarm normalization and deduplication."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Protocol, runtime_checkable

from netverify.netconf.notifications import (
    NetconfNotificationKind,
    NetconfNotificationRecord,
)
from netverify.snmp.notification import SnmpNotificationReceipt
from netverify.syslog.parser import SyslogEvent


class NmsAlarmSourceKind(str, Enum):
    SYSLOG = "syslog"
    SNMP_TRAP = "snmp_trap"
    NETCONF_NOTIFICATION = "netconf_notification"


class NmsAlarmState(str, Enum):
    ACTIVE = "active"
    CLEARED = "cleared"


class NmsAlarmSeverity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True, slots=True)
class NmsAlarmSourceEvent:
    project_id: str
    device_id: str
    source_kind: NmsAlarmSourceKind
    source_instance_id: str
    source_event_id: str
    event_code: str
    object_key: str
    received_at_ns: int
    source_time_ns: int | None
    raw_event_sha256: str

    def __post_init__(self) -> None:
        for label, value in (
            ("project_id", self.project_id),
            ("device_id", self.device_id),
            ("source_instance_id", self.source_instance_id),
            ("source_event_id", self.source_event_id),
            ("event_code", self.event_code),
            ("object_key", self.object_key),
        ):
            _trimmed(value, label)
        if not isinstance(self.source_kind, NmsAlarmSourceKind):
            raise TypeError("source_kind must be NmsAlarmSourceKind")
        _non_negative_ns(self.received_at_ns, "received_at_ns")
        if self.source_time_ns is not None:
            _non_negative_ns(self.source_time_ns, "source_time_ns")
        _sha256(self.raw_event_sha256, "raw_event_sha256")


@dataclass(frozen=True, slots=True)
class NmsAlarmRule:
    rule_id: str
    source_kind: NmsAlarmSourceKind
    event_code: str
    alarm_code: str
    state: NmsAlarmState
    severity: NmsAlarmSeverity

    def __post_init__(self) -> None:
        for label, value in (
            ("rule_id", self.rule_id),
            ("event_code", self.event_code),
            ("alarm_code", self.alarm_code),
        ):
            _trimmed(value, label)
        if not isinstance(self.source_kind, NmsAlarmSourceKind):
            raise TypeError("source_kind must be NmsAlarmSourceKind")
        if not isinstance(self.state, NmsAlarmState):
            raise TypeError("state must be NmsAlarmState")
        if not isinstance(self.severity, NmsAlarmSeverity):
            raise TypeError("severity must be NmsAlarmSeverity")


@dataclass(frozen=True, slots=True)
class NmsAlarmProfile:
    profile_id: str
    profile_version: int
    dedup_window_ns: int
    stale_after_ns: int
    rules: tuple[NmsAlarmRule, ...]

    def __post_init__(self) -> None:
        _trimmed(self.profile_id, "profile_id")
        if (
            isinstance(self.profile_version, bool)
            or not isinstance(self.profile_version, int)
            or self.profile_version < 1
        ):
            raise ValueError("profile_version must be a positive integer")
        _positive_ns(self.dedup_window_ns, "dedup_window_ns")
        _positive_ns(self.stale_after_ns, "stale_after_ns")
        if not self.rules:
            raise ValueError("alarm profile must contain at least one rule")
        keys = tuple((rule.source_kind, rule.event_code) for rule in self.rules)
        if len(set(keys)) != len(keys):
            raise ValueError("alarm profile source/event rules must be unique")
        if len({rule.rule_id for rule in self.rules}) != len(self.rules):
            raise ValueError("alarm profile rule IDs must be unique")

    @property
    def profile_sha256(self) -> str:
        payload = {
            "dedup_window_ns": self.dedup_window_ns,
            "profile_id": self.profile_id,
            "profile_version": self.profile_version,
            "rules": [
                {
                    "alarm_code": rule.alarm_code,
                    "event_code": rule.event_code,
                    "rule_id": rule.rule_id,
                    "severity": rule.severity.value,
                    "source_kind": rule.source_kind.value,
                    "state": rule.state.value,
                }
                for rule in self.rules
            ],
            "stale_after_ns": self.stale_after_ns,
        }
        return hashlib.sha256(_canonical_json(payload)).hexdigest()

    def match(self, event: NmsAlarmSourceEvent) -> NmsAlarmRule:
        for rule in self.rules:
            if rule.source_kind is event.source_kind and rule.event_code == event.event_code:
                return rule
        raise NmsAlarmError(
            "NMS_ALARM_RULE_NOT_FOUND",
            f"no alarm rule matches {event.source_kind.value}:{event.event_code}",
        )


@dataclass(frozen=True, slots=True)
class NmsAlarmRawLink:
    source_event_id: str
    raw_event_sha256: str
    source_time_ns: int | None
    received_at_ns: int


@dataclass(frozen=True, slots=True)
class NmsAlarmTransition:
    state_version: int
    state: NmsAlarmState
    severity: NmsAlarmSeverity
    stale: bool
    reason: str
    source_event_id: str | None
    at_ns: int


@dataclass(frozen=True, slots=True)
class NmsAlarmRecord:
    alarm_id: str
    project_id: str
    device_id: str
    source_kind: NmsAlarmSourceKind
    source_instance_id: str
    alarm_code: str
    object_key: str
    profile_sha256: str
    rule_id: str
    state: NmsAlarmState
    severity: NmsAlarmSeverity
    stale: bool
    count: int
    first_received_at_ns: int
    last_received_at_ns: int
    state_version: int
    raw_links: tuple[NmsAlarmRawLink, ...]
    transitions: tuple[NmsAlarmTransition, ...]

    @property
    def dedup_key_sha256(self) -> str:
        return hashlib.sha256(
            _canonical_json(
                {
                    "alarm_code": self.alarm_code,
                    "device_id": self.device_id,
                    "object_key": self.object_key,
                    "profile_sha256": self.profile_sha256,
                    "project_id": self.project_id,
                    "source_instance_id": self.source_instance_id,
                    "source_kind": self.source_kind.value,
                }
            )
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class NmsAlarmQuery:
    device_ids: tuple[str, ...] = ()
    source_kinds: tuple[NmsAlarmSourceKind, ...] = ()
    states: tuple[NmsAlarmState, ...] = ()
    severities: tuple[NmsAlarmSeverity, ...] = ()
    stale: bool | None = None
    after_alarm_id: str | None = None
    expected_snapshot_sha256: str | None = None
    limit: int = 200

    def __post_init__(self) -> None:
        if (
            isinstance(self.limit, bool)
            or not isinstance(self.limit, int)
            or not 1 <= self.limit <= 200
        ):
            raise ValueError("alarm query limit must be between 1 and 200")
        if self.after_alarm_id is not None:
            _trimmed(self.after_alarm_id, "after_alarm_id")
        if self.expected_snapshot_sha256 is not None:
            _sha256(self.expected_snapshot_sha256, "expected_snapshot_sha256")


@dataclass(frozen=True, slots=True)
class NmsAlarmPage:
    alarms: tuple[NmsAlarmRecord, ...]
    source_snapshot_sha256: str
    total_matched_alarms: int
    next_after_alarm_id: str | None


class NmsAlarmError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@runtime_checkable
class NmsAlarmQueryService(Protocol):
    def list_project_alarms(
        self,
        project_id: str,
        query: NmsAlarmQuery,
    ) -> NmsAlarmPage: ...


class InMemoryNmsAlarmStore(NmsAlarmQueryService):
    """Thread-safe bounded alarm store with idempotent raw-event ingestion."""

    def __init__(
        self,
        profile: NmsAlarmProfile,
        *,
        max_alarms: int = 10_000,
        max_raw_links: int = 100_000,
        id_factory: Callable[[], str] = lambda: str(uuid.uuid4()),
    ) -> None:
        if not isinstance(profile, NmsAlarmProfile):
            raise TypeError("profile must be NmsAlarmProfile")
        if isinstance(max_alarms, bool) or not isinstance(max_alarms, int) or max_alarms < 1:
            raise ValueError("max_alarms must be a positive integer")
        if (
            isinstance(max_raw_links, bool)
            or not isinstance(max_raw_links, int)
            or max_raw_links < 1
        ):
            raise ValueError("max_raw_links must be a positive integer")
        if not callable(id_factory):
            raise TypeError("id_factory must be callable")
        self._profile = profile
        self._max_alarms = max_alarms
        self._max_raw_links = max_raw_links
        self._id_factory = id_factory
        self._alarms: dict[str, NmsAlarmRecord] = {}
        self._dedup: dict[tuple[str, ...], list[str]] = {}
        self._event_index: dict[tuple[str, str, str, str], str] = {}
        self._raw_link_count = 0
        self._lock = threading.RLock()

    @property
    def profile(self) -> NmsAlarmProfile:
        return self._profile

    def ingest(self, event: NmsAlarmSourceEvent) -> NmsAlarmRecord:
        if not isinstance(event, NmsAlarmSourceEvent):
            raise TypeError("event must be NmsAlarmSourceEvent")
        rule = self._profile.match(event)
        identity = (
            event.project_id,
            event.source_kind.value,
            event.source_instance_id,
            event.source_event_id,
        )
        key = self._dedup_key(event, rule)
        with self._lock:
            existing_id = self._event_index.get(identity)
            if existing_id is not None:
                return self._alarms[existing_id]
            candidates = self._dedup.get(key, ())
            current = self._alarms[candidates[-1]] if candidates else None
            if (
                current is None
                or event.received_at_ns < current.last_received_at_ns
                or event.received_at_ns - current.last_received_at_ns
                > self._profile.dedup_window_ns
            ):
                record = self._create(event, rule)
                self._dedup.setdefault(key, []).append(record.alarm_id)
            else:
                record = self._merge(current, event, rule)
            self._alarms[record.alarm_id] = record
            self._event_index[identity] = record.alarm_id
            self._raw_link_count += 1
            return record

    def sweep_stale(self, *, now_ns: int) -> tuple[NmsAlarmRecord, ...]:
        _non_negative_ns(now_ns, "now_ns")
        changed: list[NmsAlarmRecord] = []
        with self._lock:
            for alarm_id, record in tuple(self._alarms.items()):
                if (
                    record.state is NmsAlarmState.ACTIVE
                    and not record.stale
                    and now_ns - record.last_received_at_ns > self._profile.stale_after_ns
                ):
                    version = record.state_version + 1
                    updated = replace(
                        record,
                        stale=True,
                        state_version=version,
                        transitions=(
                            *record.transitions,
                            NmsAlarmTransition(
                                version,
                                record.state,
                                record.severity,
                                True,
                                "stale_threshold_exceeded",
                                None,
                                now_ns,
                            ),
                        ),
                    )
                    self._alarms[alarm_id] = updated
                    changed.append(updated)
        return tuple(changed)

    def list_project_alarms(
        self,
        project_id: str,
        query: NmsAlarmQuery,
    ) -> NmsAlarmPage:
        _trimmed(project_id, "project_id")
        if not isinstance(query, NmsAlarmQuery):
            raise TypeError("query must be NmsAlarmQuery")
        with self._lock:
            project_records = tuple(
                sorted(
                    (item for item in self._alarms.values() if item.project_id == project_id),
                    key=lambda item: (item.first_received_at_ns, item.alarm_id),
                )
            )
            snapshot = _alarm_snapshot(project_records)
            if (
                query.expected_snapshot_sha256 is not None
                and query.expected_snapshot_sha256 != snapshot
            ):
                raise NmsAlarmError(
                    "NMS_ALARM_SNAPSHOT_CHANGED",
                    "alarm state changed while the result page was being read",
                )
            records = tuple(item for item in project_records if _matches(item, query))
            start = 0
            if query.after_alarm_id is not None:
                for index, item in enumerate(records):
                    if item.alarm_id == query.after_alarm_id:
                        start = index + 1
                        break
                else:
                    raise NmsAlarmError(
                        "NMS_ALARM_CURSOR_NOT_FOUND",
                        "alarm cursor target is not present in this result",
                    )
            page = records[start : start + query.limit]
            next_id = page[-1].alarm_id if start + len(page) < len(records) else None
            return NmsAlarmPage(page, snapshot, len(records), next_id)

    def _create(self, event: NmsAlarmSourceEvent, rule: NmsAlarmRule) -> NmsAlarmRecord:
        if len(self._alarms) >= self._max_alarms:
            raise NmsAlarmError("NMS_ALARM_CAPACITY_EXCEEDED", "alarm capacity was exceeded")
        if self._raw_link_count >= self._max_raw_links:
            raise NmsAlarmError(
                "NMS_ALARM_RAW_LINK_CAPACITY_EXCEEDED",
                "alarm raw-link capacity was exceeded",
            )
        alarm_id = self._id_factory()
        _trimmed(alarm_id, "alarm_id")
        if alarm_id in self._alarms:
            raise NmsAlarmError("NMS_ALARM_ID_COLLISION", "alarm ID factory returned a duplicate")
        link = _raw_link(event)
        transition = NmsAlarmTransition(
            1,
            rule.state,
            rule.severity,
            False,
            "source_event_ingested",
            event.source_event_id,
            event.received_at_ns,
        )
        return NmsAlarmRecord(
            alarm_id=alarm_id,
            project_id=event.project_id,
            device_id=event.device_id,
            source_kind=event.source_kind,
            source_instance_id=event.source_instance_id,
            alarm_code=rule.alarm_code,
            object_key=event.object_key,
            profile_sha256=self._profile.profile_sha256,
            rule_id=rule.rule_id,
            state=rule.state,
            severity=rule.severity,
            stale=False,
            count=1,
            first_received_at_ns=event.received_at_ns,
            last_received_at_ns=event.received_at_ns,
            state_version=1,
            raw_links=(link,),
            transitions=(transition,),
        )

    def _merge(
        self,
        current: NmsAlarmRecord,
        event: NmsAlarmSourceEvent,
        rule: NmsAlarmRule,
    ) -> NmsAlarmRecord:
        if self._raw_link_count >= self._max_raw_links:
            raise NmsAlarmError(
                "NMS_ALARM_RAW_LINK_CAPACITY_EXCEEDED",
                "alarm raw-link capacity was exceeded",
            )
        version = current.state_version + 1
        return replace(
            current,
            rule_id=rule.rule_id,
            state=rule.state,
            severity=rule.severity,
            stale=False,
            count=current.count + 1,
            last_received_at_ns=event.received_at_ns,
            state_version=version,
            raw_links=(*current.raw_links, _raw_link(event)),
            transitions=(
                *current.transitions,
                NmsAlarmTransition(
                    version,
                    rule.state,
                    rule.severity,
                    False,
                    "source_event_ingested",
                    event.source_event_id,
                    event.received_at_ns,
                ),
            ),
        )

    def _dedup_key(
        self,
        event: NmsAlarmSourceEvent,
        rule: NmsAlarmRule,
    ) -> tuple[str, ...]:
        return (
            event.project_id,
            event.device_id,
            event.source_kind.value,
            event.source_instance_id,
            rule.alarm_code,
            event.object_key,
            self._profile.profile_sha256,
        )


def alarm_event_from_syslog(
    event: SyslogEvent,
    *,
    project_id: str,
    device_id: str,
    source_instance_id: str,
) -> NmsAlarmSourceEvent:
    if not isinstance(event, SyslogEvent):
        raise TypeError("event must be SyslogEvent")
    event_code = event.msgid or event.app_name or "syslog.message"
    object_key = event.hostname or event.source_host
    return NmsAlarmSourceEvent(
        project_id,
        device_id,
        NmsAlarmSourceKind.SYSLOG,
        source_instance_id,
        event.event_id,
        event_code,
        object_key,
        event.received_at_ns,
        _timestamp_ns(event.source_timestamp),
        event.raw_sha256,
    )


def alarm_event_from_snmp(
    receipt: SnmpNotificationReceipt,
    *,
    device_id: str,
    source_instance_id: str,
    object_key: str | None = None,
) -> NmsAlarmSourceEvent:
    if not isinstance(receipt, SnmpNotificationReceipt):
        raise TypeError("receipt must be SnmpNotificationReceipt")
    try:
        payload = json.loads(receipt.observation.payload_json)
    except json.JSONDecodeError as cause:
        raise NmsAlarmError(
            "NMS_ALARM_SNMP_PAYLOAD_INVALID",
            "SNMP observation payload is not valid JSON",
        ) from cause
    event_code = _snmp_notification_oid(payload) or "snmp.notification"
    return NmsAlarmSourceEvent(
        receipt.observation.project_id,
        device_id,
        NmsAlarmSourceKind.SNMP_TRAP,
        source_instance_id,
        receipt.observation.id,
        event_code,
        object_key or receipt.source_host,
        receipt.observation.received_at_ns,
        None,
        receipt.raw_pdu_sha256,
    )


def alarm_event_from_netconf(
    record: NetconfNotificationRecord,
    *,
    project_id: str,
    device_id: str,
    source_instance_id: str,
    source_event_id: str,
    received_at_ns: int,
    object_key: str,
) -> NmsAlarmSourceEvent:
    if not isinstance(record, NetconfNotificationRecord):
        raise TypeError("record must be NetconfNotificationRecord")
    if record.kind is not NetconfNotificationKind.EVENT:
        raise NmsAlarmError(
            "NMS_ALARM_NETCONF_EVENT_REQUIRED",
            "NETCONF replay/completion markers cannot become alarms",
        )
    return NmsAlarmSourceEvent(
        project_id,
        device_id,
        NmsAlarmSourceKind.NETCONF_NOTIFICATION,
        source_instance_id,
        source_event_id,
        record.content_qnames[0],
        object_key,
        received_at_ns,
        _timestamp_ns(record.event_time),
        record.payload_sha256,
    )


def _raw_link(event: NmsAlarmSourceEvent) -> NmsAlarmRawLink:
    return NmsAlarmRawLink(
        event.source_event_id,
        event.raw_event_sha256,
        event.source_time_ns,
        event.received_at_ns,
    )


def _matches(record: NmsAlarmRecord, query: NmsAlarmQuery) -> bool:
    return (
        (not query.device_ids or record.device_id in query.device_ids)
        and (not query.source_kinds or record.source_kind in query.source_kinds)
        and (not query.states or record.state in query.states)
        and (not query.severities or record.severity in query.severities)
        and (query.stale is None or record.stale is query.stale)
    )


def _alarm_snapshot(records: tuple[NmsAlarmRecord, ...]) -> str:
    return hashlib.sha256(
        _canonical_json(
            [
                {
                    "alarm_id": record.alarm_id,
                    "count": record.count,
                    "last_received_at_ns": record.last_received_at_ns,
                    "state_version": record.state_version,
                }
                for record in records
            ]
        )
    ).hexdigest()


def _snmp_notification_oid(payload: object) -> str | None:
    if not isinstance(payload, dict):
        return None
    varbinds = payload.get("varbinds")
    if not isinstance(varbinds, list):
        return None
    trap_oid = "1.3.6.1.6.3.1.1.4.1.0"
    for item in varbinds:
        if not isinstance(item, dict) or item.get("oid") != trap_oid:
            continue
        value = item.get("value")
        if isinstance(value, dict) and isinstance(value.get("value"), str):
            return value["value"]
    first = next((item for item in varbinds if isinstance(item, dict)), None)
    return (
        first.get("oid") if isinstance(first, dict) and isinstance(first.get("oid"), str) else None
    )


def _timestamp_ns(value: str | None) -> int | None:
    if value is None:
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return int(parsed.timestamp() * 1_000_000_000)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _trimmed(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty trimmed string")


def _sha256(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")


def _non_negative_ns(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be non-negative integer nanoseconds")


def _positive_ns(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be positive integer nanoseconds")
