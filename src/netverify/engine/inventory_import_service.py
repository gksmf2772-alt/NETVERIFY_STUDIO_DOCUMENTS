"""Dry-run and atomic commit service for CSV/JSON inventory imports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from netverify.storage import (
    ControlStore,
    DeviceRecord,
    EndpointRecord,
    InventoryImportRecord,
    ProjectRecord,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .project_device_service import ProjectDeviceService, ProjectDeviceServiceError

_MAX_DEVICES = 200
_MAX_ENDPOINTS_PER_DEVICE = 50


class InventoryImportServiceError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class DryRunInventoryImport:
    project_id: str
    source_format: str
    content: str


@dataclass(frozen=True, slots=True)
class CommitInventoryImport:
    project_id: str
    import_id: str
    preview_hash: str
    expected_project_version: int


@dataclass(frozen=True, slots=True)
class InventoryImportPreview:
    record: InventoryImportRecord
    creates: int
    updates: int
    unchanged: int
    operations: tuple[Mapping[str, object], ...]


@dataclass(frozen=True, slots=True)
class InventoryImportCommitResult:
    record: InventoryImportRecord
    project: ProjectRecord


class InventoryImportService:
    def __init__(
        self,
        inventory: ProjectDeviceService,
        store: ControlStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(store, ControlStore):
            raise TypeError("store must implement ControlStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("inventory import factories must be callable")
        self._inventory = inventory
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def dry_run(self, command: DryRunInventoryImport) -> InventoryImportPreview:
        if not isinstance(command, DryRunInventoryImport):
            raise TypeError("command must be DryRunInventoryImport")
        project_inventory = self._inventory.get_project_inventory(command.project_id)
        if project_inventory is None:
            raise InventoryImportServiceError("PROJECT_NOT_FOUND", "project does not exist")
        source_format = command.source_format.lower()
        if source_format == "json":
            incoming = _parse_json(command.content)
        elif source_format == "csv":
            incoming = _parse_csv(command.content)
        else:
            raise InventoryImportServiceError(
                "INVENTORY_FORMAT_UNSUPPORTED",
                "inventory format must be csv or json",
            )
        existing_by_name = {}
        for item in project_inventory.devices:
            if item.device.name in existing_by_name:
                raise InventoryImportServiceError(
                    "INVENTORY_EXISTING_DEVICE_COLLISION",
                    "multiple existing devices share the imported identity",
                )
            existing_by_name[item.device.name] = item
        operations: list[Mapping[str, object]] = []
        names: set[str] = set()
        for payload in incoming:
            name = _required_text(payload, "name")
            if name in names:
                raise InventoryImportServiceError(
                    "INVENTORY_DUPLICATE_DEVICE",
                    "inventory contains a duplicate device name",
                )
            names.add(name)
            existing = existing_by_name.get(name)
            device_id = existing.device.id if existing is not None else self._id_factory()
            device = _device_from_payload(command.project_id, device_id, payload)
            existing_endpoints = () if existing is None else existing.endpoints
            endpoints = _endpoints_from_payload(
                device_id,
                payload.get("endpoints", []),
                existing_endpoints,
                self._id_factory,
            )
            before = (
                None if existing is None else _device_bundle(existing.device, existing.endpoints)
            )
            after = _device_bundle(device, endpoints)
            action = (
                "CREATE" if existing is None else ("UNCHANGED" if before == after else "UPDATE")
            )
            operations.append(
                {
                    "action": action,
                    "after": after,
                    "before": before,
                    "device_id": device_id,
                    "name": name,
                }
            )
        input_sha256 = hashlib.sha256(command.content.encode()).hexdigest()
        base_version = project_inventory.project.state_version
        plan_without_hash = {
            "base_project_version": base_version,
            "input_sha256": input_sha256,
            "operations": operations,
            "project_id": command.project_id,
            "source_format": source_format,
        }
        preview_hash = hashlib.sha256(canonical_json(plan_without_hash).encode()).hexdigest()
        plan = {**plan_without_hash, "preview_hash": preview_hash}
        record = InventoryImportRecord(
            id=self._id_factory(),
            project_id=command.project_id,
            source_format=source_format,
            input_sha256=input_sha256,
            preview_hash=preview_hash,
            base_project_version=base_version,
            plan_json=canonical_json(plan),
            status="DRY_RUN",
            created_at_ns=self._clock_ns(),
        )
        self._mutate(lambda: self._store.add_inventory_import(record))
        counts = {action: 0 for action in ("CREATE", "UPDATE", "UNCHANGED")}
        for operation in operations:
            counts[str(operation["action"])] += 1
        return InventoryImportPreview(
            record=record,
            creates=counts["CREATE"],
            updates=counts["UPDATE"],
            unchanged=counts["UNCHANGED"],
            operations=tuple(operations),
        )

    def commit(self, command: CommitInventoryImport) -> InventoryImportCommitResult:
        if not isinstance(command, CommitInventoryImport):
            raise TypeError("command must be CommitInventoryImport")
        record = self._read(lambda: self._store.get_inventory_import(command.import_id))
        if record is None:
            raise InventoryImportServiceError(
                "INVENTORY_PREVIEW_NOT_FOUND",
                "inventory preview does not exist",
            )
        if record.project_id != command.project_id:
            raise InventoryImportServiceError(
                "VERSION_CONFLICT",
                "inventory preview belongs to another project",
            )
        try:
            plan = json.loads(record.plan_json)
            operations = plan["operations"]
            devices: list[DeviceRecord] = []
            endpoints: list[EndpointRecord] = []
            for operation in operations:
                if operation["action"] == "UNCHANGED":
                    continue
                bundle = operation["after"]
                devices.append(_device_record(bundle["device"]))
                endpoints.extend(_endpoint_record(item) for item in bundle["endpoints"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as cause:
            raise InventoryImportServiceError(
                "INVENTORY_PREVIEW_CORRUPT",
                "inventory preview plan is invalid",
            ) from cause
        committed, project = self._mutate_result(
            lambda: self._store.commit_inventory_import(
                command.import_id,
                preview_hash=command.preview_hash,
                expected_project_version=command.expected_project_version,
                devices=tuple(devices),
                endpoints=tuple(endpoints),
                committed_at_ns=self._clock_ns(),
            )
        )
        return InventoryImportCommitResult(committed, project)

    @staticmethod
    def _read[T](operation: Callable[[], T]) -> T:
        try:
            return operation()
        except (RepositoryError, ProjectDeviceServiceError) as cause:
            raise _translate_store_error(cause) from cause

    @staticmethod
    def _mutate(operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause

    @staticmethod
    def _mutate_result[T](operation: Callable[[], T]) -> T:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause


def _parse_json(content: str) -> list[Mapping[str, object]]:
    try:
        decoded = json.loads(content)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise InventoryImportServiceError(
            "INVENTORY_JSON_INVALID",
            "inventory JSON is invalid",
        ) from cause
    values = decoded.get("devices") if isinstance(decoded, dict) else decoded
    if not isinstance(values, list) or not values:
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            "inventory JSON must contain a non-empty devices array",
        )
    if len(values) > _MAX_DEVICES or any(not isinstance(item, dict) for item in values):
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            "inventory devices exceed limits or contain an invalid item",
        )
    return values


def _parse_csv(content: str) -> list[Mapping[str, object]]:
    try:
        reader = csv.DictReader(io.StringIO(content, newline=""), strict=True)
        if reader.fieldnames is None or not {"name", "mgmt_host"}.issubset(reader.fieldnames):
            raise InventoryImportServiceError(
                "INVENTORY_SCHEMA_INVALID",
                "inventory CSV requires name and mgmt_host columns",
            )
        rows = [dict(row) for row in reader]
    except csv.Error as cause:
        raise InventoryImportServiceError(
            "INVENTORY_CSV_INVALID",
            "inventory CSV is invalid",
        ) from cause
    if not rows or len(rows) > _MAX_DEVICES:
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            "inventory CSV row count is outside the allowed range",
        )
    for row in rows:
        row["tags"] = [item for item in row.get("tags", "").split(";") if item]
        row["endpoints"] = []
        for key, value in tuple(row.items()):
            if value == "":
                row[key] = None
    return rows


def _device_from_payload(
    project_id: str, device_id: str, payload: Mapping[str, object]
) -> DeviceRecord:
    tags = payload.get("tags", [])
    if not isinstance(tags, list) or any(not isinstance(item, str) or not item for item in tags):
        raise InventoryImportServiceError("INVENTORY_SCHEMA_INVALID", "device tags are invalid")
    return DeviceRecord(
        id=device_id,
        project_id=project_id,
        name=_required_text(payload, "name"),
        mgmt_host=_required_text(payload, "mgmt_host"),
        resolved_ip=_optional_text(payload.get("resolved_ip"), "resolved_ip"),
        vendor=_optional_text(payload.get("vendor"), "vendor"),
        product=_optional_text(payload.get("product"), "product"),
        os=_optional_text(payload.get("os"), "os"),
        release=_optional_text(payload.get("release"), "release"),
        cli_mode=_optional_text(payload.get("cli_mode"), "cli_mode"),
        tags_json=canonical_json(tags),
    )


def _endpoints_from_payload(
    device_id: str,
    value: object,
    existing: tuple[EndpointRecord, ...],
    id_factory: Callable[[], str],
) -> tuple[EndpointRecord, ...]:
    if not isinstance(value, list) or len(value) > _MAX_ENDPOINTS_PER_DEVICE:
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            "device endpoints must be a bounded array",
        )
    existing_by_key = {(item.protocol, item.role): item for item in existing}
    keys: set[tuple[str, str]] = set()
    records: list[EndpointRecord] = []
    for item in value:
        if not isinstance(item, dict):
            raise InventoryImportServiceError(
                "INVENTORY_SCHEMA_INVALID",
                "endpoint item must be an object",
            )
        protocol = _required_text(item, "protocol")
        role = _required_text(item, "role")
        key = (protocol, role)
        if key in keys:
            raise InventoryImportServiceError(
                "INVENTORY_DUPLICATE_ENDPOINT",
                "device contains a duplicate protocol and role endpoint",
            )
        keys.add(key)
        previous = existing_by_key.get(key)
        endpoint_id = previous.id if previous is not None else id_factory()
        port = item.get("port")
        timeout_ms = item.get("timeout_ms", 5000)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise InventoryImportServiceError(
                "INVENTORY_SCHEMA_INVALID", "endpoint port is invalid"
            )
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms < 1:
            raise InventoryImportServiceError(
                "INVENTORY_SCHEMA_INVALID",
                "endpoint timeout is invalid",
            )
        trust_policy = item.get("trust_policy", {})
        if not isinstance(trust_policy, dict):
            raise InventoryImportServiceError(
                "INVENTORY_SCHEMA_INVALID",
                "endpoint trust policy must be an object",
            )
        records.append(
            EndpointRecord(
                id=endpoint_id,
                device_id=device_id,
                protocol=protocol,
                role=role,
                host=_required_text(item, "host"),
                port=port,
                transport=_required_text(item, "transport"),
                address_family=_required_text(item, "address_family"),
                timeout_ms=timeout_ms,
                scope_id=_optional_text(item.get("scope_id"), "scope_id"),
                trust_policy_json=canonical_json(trust_policy),
                credential_ref_id=_optional_text(
                    item.get("credential_ref_id"),
                    "credential_ref_id",
                ),
            )
        )
    return tuple(records)


def _required_text(payload: Mapping[str, object], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value or value != value.strip():
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            f"inventory field {key} must be non-empty text",
        )
    return value


def _optional_text(value: object, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value != value.strip():
        raise InventoryImportServiceError(
            "INVENTORY_SCHEMA_INVALID",
            f"inventory field {label} is invalid",
        )
    return value


def _device_bundle(
    device: DeviceRecord, endpoints: tuple[EndpointRecord, ...]
) -> Mapping[str, object]:
    return {
        "device": {
            "cli_mode": device.cli_mode,
            "id": device.id,
            "mgmt_host": device.mgmt_host,
            "name": device.name,
            "os": device.os,
            "product": device.product,
            "project_id": device.project_id,
            "release": device.release,
            "resolved_ip": device.resolved_ip,
            "tags_json": device.tags_json,
            "vendor": device.vendor,
        },
        "endpoints": [
            {
                "address_family": item.address_family,
                "credential_ref_id": item.credential_ref_id,
                "device_id": item.device_id,
                "host": item.host,
                "id": item.id,
                "port": item.port,
                "protocol": item.protocol,
                "role": item.role,
                "scope_id": item.scope_id,
                "timeout_ms": item.timeout_ms,
                "transport": item.transport,
                "trust_policy_json": item.trust_policy_json,
            }
            for item in endpoints
        ],
    }


def _device_record(value: Mapping[str, object]) -> DeviceRecord:
    return DeviceRecord(**value)  # type: ignore[arg-type]


def _endpoint_record(value: Mapping[str, object]) -> EndpointRecord:
    return EndpointRecord(**value)  # type: ignore[arg-type]


def _translate_store_error(cause: Exception) -> InventoryImportServiceError:
    code = getattr(cause, "code", "INVENTORY_STORE_ERROR")
    if code in {"REPOSITORY_VERSION_CONFLICT", "INVENTORY_CONFLICT"}:
        return InventoryImportServiceError(
            "VERSION_CONFLICT",
            "inventory preview or project version is stale",
            cause_code=code,
        )
    if code in {"REPOSITORY_REFERENCE_INVALID", "PROJECT_NOT_FOUND"}:
        return InventoryImportServiceError(
            "INVENTORY_REFERENCE_INVALID",
            "inventory parent reference is invalid",
            cause_code=code,
        )
    return InventoryImportServiceError(
        "INVENTORY_STORE_ERROR",
        "inventory operation could not be stored",
        cause_code=code,
    )
