"""Read-only NMS inventory snapshots backed by Project/Device records and a build manifest."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from netverify.engine import ProjectDeviceService
from netverify.storage import DeviceRecord, EndpointRecord, ProjectRecord

_FIELDS = frozenset({"device", "endpoints", "profiles", "capabilities"})
_SUPPORT_VERDICTS = frozenset(
    {"planned", "implemented", "interop-verified", "experimental", "unsupported"}
)
_EXPOSED_VERDICTS = frozenset({"implemented", "interop-verified"})


class NmsInventoryError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class NmsCapabilityProfileSnapshot:
    capability_id: str
    action_profile_id: str
    role: str
    target_release: str
    support_verdict: str
    profile_sha256: str
    ui_commands: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NmsCapabilityManifestSnapshot:
    build_id: str
    source_manifest_sha256: str
    profiles: tuple[NmsCapabilityProfileSnapshot, ...]
    safe_bulk_action_ids: tuple[str, ...]

    @classmethod
    def from_json_bytes(
        cls,
        raw: bytes,
        *,
        safe_bulk_action_ids: tuple[str, ...] = (),
    ) -> NmsCapabilityManifestSnapshot:
        if not isinstance(raw, bytes) or not raw:
            raise NmsInventoryError("NMS_MANIFEST_INVALID", "build manifest bytes are required")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as cause:
            raise NmsInventoryError(
                "NMS_MANIFEST_INVALID", "build manifest must be UTF-8 JSON"
            ) from cause
        if not isinstance(payload, dict):
            raise NmsInventoryError("NMS_MANIFEST_INVALID", "build manifest root must be an object")
        build_id = _required_text(payload.get("build_id"), "build_id")
        raw_profiles = payload.get("capability_profiles")
        if not isinstance(raw_profiles, list):
            raise NmsInventoryError("NMS_MANIFEST_INVALID", "capability_profiles must be an array")
        safe_actions = _unique_text_tuple(safe_bulk_action_ids, "safe bulk action IDs")
        profiles: list[NmsCapabilityProfileSnapshot] = []
        identities: set[tuple[str, str]] = set()
        for raw_profile in raw_profiles:
            if not isinstance(raw_profile, dict):
                raise NmsInventoryError(
                    "NMS_MANIFEST_INVALID", "capability profile must be an object"
                )
            capability_id = _required_text(raw_profile.get("capability_id"), "capability_id")
            action_profile_id = _required_text(
                raw_profile.get("action_profile_id"), "action_profile_id"
            )
            identity = (capability_id, action_profile_id)
            if identity in identities:
                raise NmsInventoryError(
                    "NMS_MANIFEST_INVALID", "capability profile identity is duplicated"
                )
            identities.add(identity)
            support_verdict = _required_text(raw_profile.get("support_verdict"), "support_verdict")
            if support_verdict not in _SUPPORT_VERDICTS:
                raise NmsInventoryError(
                    "NMS_MANIFEST_INVALID", "capability support verdict is invalid"
                )
            commands = _unique_text_tuple(raw_profile.get("ui_commands"), "ui_commands")
            if commands and support_verdict not in _EXPOSED_VERDICTS:
                raise NmsInventoryError(
                    "NMS_MANIFEST_INVALID",
                    "unimplemented capability profile cannot expose commands",
                )
            profile_sha256 = hashlib.sha256(_canonical_json_bytes(raw_profile)).hexdigest()
            profiles.append(
                NmsCapabilityProfileSnapshot(
                    capability_id=capability_id,
                    action_profile_id=action_profile_id,
                    role=_required_text(raw_profile.get("role"), "role"),
                    target_release=_required_text(
                        raw_profile.get("target_release"), "target_release"
                    ),
                    support_verdict=support_verdict,
                    profile_sha256=profile_sha256,
                    ui_commands=commands,
                )
            )
        profiles.sort(key=lambda item: (item.capability_id, item.action_profile_id))
        return cls(
            build_id=build_id,
            source_manifest_sha256=hashlib.sha256(raw).hexdigest(),
            profiles=tuple(profiles),
            safe_bulk_action_ids=tuple(sorted(safe_actions)),
        )

    @property
    def available_bulk_action_ids(self) -> tuple[str, ...]:
        implemented = {
            command
            for profile in self.profiles
            if profile.support_verdict in _EXPOSED_VERDICTS
            for command in profile.ui_commands
        }
        return tuple(
            action_id for action_id in self.safe_bulk_action_ids if action_id in implemented
        )


@dataclass(frozen=True, slots=True)
class NmsEndpointProfileSnapshot:
    profile_id: str
    endpoint_id: str
    protocol: str
    role: str
    transport: str
    address_family: str
    timeout_ms: int
    scope_id: str | None
    trust_policy_sha256: str
    credential_reference_present: bool


@dataclass(frozen=True, slots=True)
class NmsDeviceSnapshot:
    id: str
    device: DeviceRecord | None
    endpoints: tuple[EndpointRecord, ...]
    profiles: tuple[NmsEndpointProfileSnapshot, ...]


@dataclass(frozen=True, slots=True)
class NmsInventoryQuery:
    search: str | None = None
    vendors: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()
    capability_ids: tuple[str, ...] = ()
    support_verdicts: tuple[str, ...] = ()
    fields: tuple[str, ...] = ("device", "endpoints", "profiles", "capabilities")
    requested_bulk_action_ids: tuple[str, ...] = ()
    after_device_id: str | None = None
    expected_source_snapshot_sha256: str | None = None
    limit: int = 200

    def __post_init__(self) -> None:
        if self.search is not None:
            _required_text(self.search, "inventory search")
        for values, label in (
            (self.vendors, "vendor filters"),
            (self.protocols, "protocol filters"),
            (self.capability_ids, "capability filters"),
            (self.requested_bulk_action_ids, "bulk action filters"),
        ):
            _unique_text_tuple(values, label)
        verdicts = _unique_text_tuple(self.support_verdicts, "support verdict filters")
        if any(item not in _SUPPORT_VERDICTS for item in verdicts):
            raise NmsInventoryError(
                "NMS_INVENTORY_QUERY_INVALID", "support verdict filter is invalid"
            )
        fields = _unique_text_tuple(self.fields, "inventory fields")
        if not fields or any(item not in _FIELDS for item in fields):
            raise NmsInventoryError(
                "NMS_INVENTORY_QUERY_INVALID", "inventory field selection is invalid"
            )
        if self.after_device_id is not None:
            _required_text(self.after_device_id, "inventory cursor device ID")
        if self.expected_source_snapshot_sha256 is not None:
            _sha256(self.expected_source_snapshot_sha256, "inventory source snapshot hash")
        if (
            isinstance(self.limit, bool)
            or not isinstance(self.limit, int)
            or not 1 <= self.limit <= 200
        ):
            raise NmsInventoryError(
                "NMS_INVENTORY_QUERY_INVALID", "inventory limit must be between 1 and 200"
            )


@dataclass(frozen=True, slots=True)
class NmsInventoryPage:
    project: ProjectRecord
    devices: tuple[NmsDeviceSnapshot, ...]
    capability_profiles: tuple[NmsCapabilityProfileSnapshot, ...]
    bulk_action_ids: tuple[str, ...]
    fields: tuple[str, ...]
    source_snapshot_sha256: str
    source_manifest_sha256: str
    total_matched_devices: int
    next_after_device_id: str | None


@runtime_checkable
class NmsInventoryService(Protocol):
    def query(
        self,
        project_id: str,
        query: NmsInventoryQuery,
    ) -> NmsInventoryPage | None: ...


class ProjectNmsInventoryService(NmsInventoryService):
    """Create immutable query pages without adding NMS-owned mutable inventory state."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        manifest: NmsCapabilityManifestSnapshot,
        *,
        max_snapshot_devices: int = 10_000,
        max_snapshot_endpoints: int = 100_000,
    ) -> None:
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(manifest, NmsCapabilityManifestSnapshot):
            raise TypeError("manifest must be NmsCapabilityManifestSnapshot")
        for value, label in (
            (max_snapshot_devices, "device snapshot limit"),
            (max_snapshot_endpoints, "endpoint snapshot limit"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{label} must be positive")
        self._inventory = inventory
        self._manifest = manifest
        self._max_snapshot_devices = max_snapshot_devices
        self._max_snapshot_endpoints = max_snapshot_endpoints

    def query(
        self,
        project_id: str,
        query: NmsInventoryQuery,
    ) -> NmsInventoryPage | None:
        _required_text(project_id, "project ID")
        if not isinstance(query, NmsInventoryQuery):
            raise TypeError("query must be NmsInventoryQuery")
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            return None
        if len(inventory.devices) > self._max_snapshot_devices:
            raise NmsInventoryError(
                "NMS_INVENTORY_SNAPSHOT_LIMIT", "device snapshot exceeds bounded limit"
            )
        endpoint_count = sum(len(item.endpoints) for item in inventory.devices)
        if endpoint_count > self._max_snapshot_endpoints:
            raise NmsInventoryError(
                "NMS_INVENTORY_SNAPSHOT_LIMIT", "endpoint snapshot exceeds bounded limit"
            )
        source_hash = _source_snapshot_hash(
            inventory.project,
            tuple((item.device, item.endpoints) for item in inventory.devices),
            self._manifest.source_manifest_sha256,
        )
        if (
            query.expected_source_snapshot_sha256 is not None
            and query.expected_source_snapshot_sha256 != source_hash
        ):
            raise NmsInventoryError(
                "NMS_INVENTORY_SNAPSHOT_CHANGED",
                "inventory changed between requested pages",
            )
        filtered = [
            item
            for item in inventory.devices
            if _matches_device(item.device, item.endpoints, query)
            and (query.after_device_id is None or item.device.id > query.after_device_id)
        ]
        filtered.sort(key=lambda item: item.device.id)
        total_matched = sum(
            1 for item in inventory.devices if _matches_device(item.device, item.endpoints, query)
        )
        selected = filtered[: query.limit]
        has_more = len(filtered) > query.limit
        fields = frozenset(query.fields)
        device_snapshots = tuple(
            NmsDeviceSnapshot(
                id=item.device.id,
                device=item.device if "device" in fields else None,
                endpoints=item.endpoints if "endpoints" in fields else (),
                profiles=(
                    tuple(_endpoint_profile(endpoint) for endpoint in item.endpoints)
                    if "profiles" in fields
                    else ()
                ),
            )
            for item in selected
        )
        capability_profiles = tuple(
            profile
            for profile in self._manifest.profiles
            if "capabilities" in fields
            and (not query.capability_ids or profile.capability_id in query.capability_ids)
            and (not query.support_verdicts or profile.support_verdict in query.support_verdicts)
        )
        available_actions = self._manifest.available_bulk_action_ids
        bulk_actions = (
            available_actions
            if not query.requested_bulk_action_ids
            else tuple(
                action_id
                for action_id in query.requested_bulk_action_ids
                if action_id in available_actions
            )
        )
        return NmsInventoryPage(
            project=inventory.project,
            devices=device_snapshots,
            capability_profiles=capability_profiles,
            bulk_action_ids=bulk_actions,
            fields=query.fields,
            source_snapshot_sha256=source_hash,
            source_manifest_sha256=self._manifest.source_manifest_sha256,
            total_matched_devices=total_matched,
            next_after_device_id=(selected[-1].device.id if has_more and selected else None),
        )


def _matches_device(
    device: DeviceRecord,
    endpoints: tuple[EndpointRecord, ...],
    query: NmsInventoryQuery,
) -> bool:
    if query.vendors and (device.vendor or "").casefold() not in {
        item.casefold() for item in query.vendors
    }:
        return False
    if query.protocols and not {
        endpoint.protocol.casefold() for endpoint in endpoints
    }.intersection(item.casefold() for item in query.protocols):
        return False
    if query.search is None:
        return True
    needle = query.search.casefold()
    values: list[str] = [
        device.id,
        device.name,
        device.mgmt_host,
        device.resolved_ip or "",
        device.vendor or "",
        device.product or "",
        device.os or "",
        device.release or "",
        device.cli_mode or "",
        device.tags_json,
    ]
    for endpoint in endpoints:
        values.extend(
            (
                endpoint.id,
                endpoint.protocol,
                endpoint.role,
                endpoint.host,
                endpoint.transport,
                endpoint.address_family,
                endpoint.scope_id or "",
            )
        )
    return any(needle in value.casefold() for value in values)


def _endpoint_profile(endpoint: EndpointRecord) -> NmsEndpointProfileSnapshot:
    profile_payload = {
        "address_family": endpoint.address_family,
        "protocol": endpoint.protocol,
        "role": endpoint.role,
        "scope_id": endpoint.scope_id,
        "timeout_ms": endpoint.timeout_ms,
        "transport": endpoint.transport,
        "trust_policy_sha256": hashlib.sha256(
            endpoint.trust_policy_json.encode("utf-8")
        ).hexdigest(),
        "type": "netverify.nms.endpoint-profile.v1",
    }
    return NmsEndpointProfileSnapshot(
        profile_id=hashlib.sha256(_canonical_json_bytes(profile_payload)).hexdigest(),
        endpoint_id=endpoint.id,
        protocol=endpoint.protocol,
        role=endpoint.role,
        transport=endpoint.transport,
        address_family=endpoint.address_family,
        timeout_ms=endpoint.timeout_ms,
        scope_id=endpoint.scope_id,
        trust_policy_sha256=str(profile_payload["trust_policy_sha256"]),
        credential_reference_present=endpoint.credential_ref_id is not None,
    )


def _source_snapshot_hash(
    project: ProjectRecord,
    devices: tuple[tuple[DeviceRecord, tuple[EndpointRecord, ...]], ...],
    source_manifest_sha256: str,
) -> str:
    payload = {
        "devices": [
            {
                "device": _device_source(device),
                "endpoints": [_endpoint_source(endpoint) for endpoint in endpoints],
            }
            for device, endpoints in sorted(devices, key=lambda item: item[0].id)
        ],
        "project": _project_source(project),
        "source_manifest_sha256": source_manifest_sha256,
        "type": "netverify.nms.inventory-source-snapshot.v1",
    }
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _project_source(record: ProjectRecord) -> dict[str, object]:
    return {
        "id": record.id,
        "name": record.name,
        "owner": record.owner,
        "retention": json.loads(record.retention_json),
        "safety_policy": json.loads(record.safety_policy_json),
        "schema_version": record.schema_version,
        "state_version": record.state_version,
        "tags": json.loads(record.tags_json),
        "timezone": record.timezone,
    }


def _device_source(record: DeviceRecord) -> dict[str, object]:
    return {
        "cli_mode": record.cli_mode,
        "id": record.id,
        "mgmt_host": record.mgmt_host,
        "name": record.name,
        "os": record.os,
        "product": record.product,
        "project_id": record.project_id,
        "release": record.release,
        "resolved_ip": record.resolved_ip,
        "tags": json.loads(record.tags_json),
        "vendor": record.vendor,
    }


def _endpoint_source(record: EndpointRecord) -> dict[str, object]:
    return {
        "address_family": record.address_family,
        "credential_ref_id": record.credential_ref_id,
        "device_id": record.device_id,
        "host": record.host,
        "id": record.id,
        "port": record.port,
        "protocol": record.protocol,
        "role": record.role,
        "scope_id": record.scope_id,
        "timeout_ms": record.timeout_ms,
        "transport": record.transport,
        "trust_policy": json.loads(record.trust_policy_json),
    }


def _unique_text_tuple(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, tuple | list):
        raise NmsInventoryError("NMS_INVENTORY_QUERY_INVALID", f"{label} must be a list")
    result = tuple(_required_text(item, label) for item in value)
    if len(result) != len(set(result)):
        raise NmsInventoryError("NMS_INVENTORY_QUERY_INVALID", f"{label} must be unique")
    return result


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise NmsInventoryError("NMS_INVENTORY_QUERY_INVALID", f"{label} is required")
    return value


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(item not in "0123456789abcdef" for item in value):
        raise NmsInventoryError("NMS_INVENTORY_QUERY_INVALID", f"{label} is invalid")


def _canonical_json_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as cause:
        raise NmsInventoryError("NMS_MANIFEST_INVALID", "snapshot JSON is invalid") from cause
