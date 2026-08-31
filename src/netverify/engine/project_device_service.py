"""Project and device inventory service backed by repository contracts."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from netverify.storage import (
    DeviceRecord,
    EndpointRecord,
    ProjectRecord,
    Repository,
    RepositoryError,
    canonical_json,
    new_uuid7,
)


class ProjectDeviceServiceError(RuntimeError):
    """Stable Engine-facing inventory failure."""

    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class CreateProject:
    name: str
    owner: str
    timezone: str
    tags: tuple[str, ...] = ()
    safety_policy: Mapping[str, object] | None = None
    retention: Mapping[str, object] | None = None
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class RegisterDevice:
    project_id: str
    name: str
    mgmt_host: str
    resolved_ip: str | None = None
    vendor: str | None = None
    product: str | None = None
    os: str | None = None
    release: str | None = None
    cli_mode: str | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AddEndpoint:
    device_id: str
    protocol: str
    role: str
    host: str
    port: int
    transport: str
    address_family: str
    timeout_ms: int
    scope_id: str | None = None
    trust_policy: Mapping[str, object] | None = None
    credential_ref_id: str | None = None


@dataclass(frozen=True, slots=True)
class DeviceInventory:
    device: DeviceRecord
    endpoints: tuple[EndpointRecord, ...]


@dataclass(frozen=True, slots=True)
class ProjectInventory:
    project: ProjectRecord
    devices: tuple[DeviceInventory, ...]


@runtime_checkable
class ProjectDeviceService(Protocol):
    """Engine contract consumed later by the authenticated local API."""

    def create_project(self, command: CreateProject) -> ProjectRecord: ...

    def get_project(self, project_id: str) -> ProjectRecord | None: ...

    def list_projects(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ProjectRecord, ...]: ...

    def register_device(self, command: RegisterDevice) -> DeviceRecord: ...

    def get_device(self, device_id: str) -> DeviceRecord | None: ...

    def list_devices(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[DeviceRecord, ...]: ...

    def delete_device(self, device_id: str) -> DeviceRecord: ...

    def add_endpoint(self, command: AddEndpoint) -> EndpointRecord: ...

    def get_endpoint(self, endpoint_id: str) -> EndpointRecord | None: ...

    def list_endpoints(
        self,
        device_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EndpointRecord, ...]: ...

    def get_project_inventory(self, project_id: str) -> ProjectInventory | None: ...


class RepositoryProjectDeviceService(ProjectDeviceService):
    """Project/device Engine service with no direct SQLite access."""

    _INVENTORY_PAGE_SIZE = 200

    def __init__(
        self,
        repository: Repository,
        *,
        id_factory: Callable[[], str] = new_uuid7,
    ) -> None:
        if not isinstance(repository, Repository):
            raise TypeError("repository must implement Repository")
        if not callable(id_factory):
            raise TypeError("id_factory must be callable")
        self._repository = repository
        self._id_factory = id_factory

    def create_project(self, command: CreateProject) -> ProjectRecord:
        if not isinstance(command, CreateProject):
            raise TypeError("command must be CreateProject")
        record = ProjectRecord(
            id=self._id_factory(),
            name=command.name,
            owner=command.owner,
            timezone=command.timezone,
            tags_json=_engine_canonical_json(list(command.tags)),
            safety_policy_json=_engine_canonical_json(dict(command.safety_policy or {})),
            retention_json=_engine_canonical_json(dict(command.retention or {})),
            schema_version=command.schema_version,
        )
        self._mutate(lambda: self._repository.add_project(record))
        return record

    def get_project(self, project_id: str) -> ProjectRecord | None:
        return self._read(lambda: self._repository.get_project(project_id))

    def list_projects(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ProjectRecord, ...]:
        return self._read(lambda: self._repository.list_projects(after_id=after_id, limit=limit))

    def register_device(self, command: RegisterDevice) -> DeviceRecord:
        if not isinstance(command, RegisterDevice):
            raise TypeError("command must be RegisterDevice")
        if self.get_project(command.project_id) is None:
            raise ProjectDeviceServiceError(
                "PROJECT_NOT_FOUND",
                "project does not exist",
            )
        record = DeviceRecord(
            id=self._id_factory(),
            project_id=command.project_id,
            name=command.name,
            mgmt_host=command.mgmt_host,
            resolved_ip=command.resolved_ip,
            vendor=command.vendor,
            product=command.product,
            os=command.os,
            release=command.release,
            cli_mode=command.cli_mode,
            tags_json=_engine_canonical_json(list(command.tags)),
        )
        self._mutate(lambda: self._repository.add_device(record))
        return record

    def get_device(self, device_id: str) -> DeviceRecord | None:
        return self._read(lambda: self._repository.get_device(device_id))

    def list_devices(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[DeviceRecord, ...]:
        return self._read(
            lambda: self._repository.list_devices(
                project_id,
                after_id=after_id,
                limit=limit,
            )
        )

    def delete_device(self, device_id: str) -> DeviceRecord:
        record = self.get_device(device_id)
        if record is None:
            raise ProjectDeviceServiceError("DEVICE_NOT_FOUND", "device does not exist")
        try:
            deleted = self._repository.delete_device(device_id)
        except RepositoryError as cause:
            if cause.code == "REPOSITORY_REFERENCE_INVALID":
                raise ProjectDeviceServiceError(
                    "DEVICE_IN_USE",
                    "device is referenced by an active or retained session",
                    cause_code=cause.code,
                ) from cause
            raise _translate_repository_error(cause) from cause
        if not deleted:
            raise ProjectDeviceServiceError("DEVICE_NOT_FOUND", "device does not exist")
        return record

    def add_endpoint(self, command: AddEndpoint) -> EndpointRecord:
        if not isinstance(command, AddEndpoint):
            raise TypeError("command must be AddEndpoint")
        if self.get_device(command.device_id) is None:
            raise ProjectDeviceServiceError(
                "DEVICE_NOT_FOUND",
                "device does not exist",
            )
        record = EndpointRecord(
            id=self._id_factory(),
            device_id=command.device_id,
            protocol=command.protocol,
            role=command.role,
            host=command.host,
            port=command.port,
            transport=command.transport,
            address_family=command.address_family,
            timeout_ms=command.timeout_ms,
            scope_id=command.scope_id,
            trust_policy_json=_engine_canonical_json(dict(command.trust_policy or {})),
            credential_ref_id=command.credential_ref_id,
        )
        self._mutate(lambda: self._repository.add_endpoint(record))
        return record

    def get_endpoint(self, endpoint_id: str) -> EndpointRecord | None:
        return self._read(lambda: self._repository.get_endpoint(endpoint_id))

    def list_endpoints(
        self,
        device_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EndpointRecord, ...]:
        return self._read(
            lambda: self._repository.list_endpoints(
                device_id,
                after_id=after_id,
                limit=limit,
            )
        )

    def get_project_inventory(self, project_id: str) -> ProjectInventory | None:
        project = self.get_project(project_id)
        if project is None:
            return None
        devices = self._all_devices(project_id)
        return ProjectInventory(
            project=project,
            devices=tuple(
                DeviceInventory(
                    device=device,
                    endpoints=self._all_endpoints(device.id),
                )
                for device in devices
            ),
        )

    def _all_devices(self, project_id: str) -> tuple[DeviceRecord, ...]:
        records: list[DeviceRecord] = []
        after_id: str | None = None
        while True:
            page = self.list_devices(
                project_id,
                after_id=after_id,
                limit=self._INVENTORY_PAGE_SIZE,
            )
            records.extend(page)
            if len(page) < self._INVENTORY_PAGE_SIZE:
                return tuple(records)
            after_id = page[-1].id

    def _all_endpoints(self, device_id: str) -> tuple[EndpointRecord, ...]:
        records: list[EndpointRecord] = []
        after_id: str | None = None
        while True:
            page = self.list_endpoints(
                device_id,
                after_id=after_id,
                limit=self._INVENTORY_PAGE_SIZE,
            )
            records.extend(page)
            if len(page) < self._INVENTORY_PAGE_SIZE:
                return tuple(records)
            after_id = page[-1].id

    @staticmethod
    def _read[T](operation: Callable[[], T]) -> T:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause

    @staticmethod
    def _mutate(operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause


def _translate_repository_error(cause: RepositoryError) -> ProjectDeviceServiceError:
    if cause.code == "REPOSITORY_CONFLICT":
        code = "INVENTORY_CONFLICT"
        message = "inventory identity already exists"
    elif cause.code == "REPOSITORY_REFERENCE_INVALID":
        code = "INVENTORY_REFERENCE_INVALID"
        message = "inventory parent reference is invalid"
    elif cause.code == "REPOSITORY_CLOSED":
        code = "INVENTORY_UNAVAILABLE"
        message = "inventory repository is unavailable"
    else:
        code = "INVENTORY_INPUT_INVALID"
        message = "inventory request was rejected"
    return ProjectDeviceServiceError(code, message, cause_code=cause.code)


def _engine_canonical_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise _translate_repository_error(cause) from cause
