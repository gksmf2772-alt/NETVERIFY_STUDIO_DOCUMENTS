from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.engine import (
    AddEndpoint,
    CreateProject,
    ProjectDeviceService,
    ProjectDeviceServiceError,
    RegisterDevice,
    RepositoryProjectDeviceService,
)
from netverify.storage import SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_100_000_000 + sequence,
            random_bits=sequence,
        )


def _project_command(name: str = "Local verification") -> CreateProject:
    return CreateProject(
        name=name,
        owner="operator",
        timezone="Asia/Seoul",
        tags=("test", "local"),
        safety_policy={"netconf_write": True, "approval": {"required": True}},
        retention={"days": 7},
    )


def _device_command(project_id: str, name: str = "router-01") -> RegisterDevice:
    return RegisterDevice(
        project_id=project_id,
        name=name,
        mgmt_host=f"{name}.local",
        resolved_ip="192.0.2.10",
        vendor="fixture",
        product="virtual-router",
        os="fixture-os",
        release="1.0",
        cli_mode="netconf",
        tags=("lab",),
    )


def _endpoint_command(device_id: str) -> AddEndpoint:
    return AddEndpoint(
        device_id=device_id,
        protocol="netconf",
        role="management",
        host="router-01.local",
        port=830,
        transport="ssh",
        address_family="dns",
        timeout_ms=5000,
        trust_policy={"fingerprint": "SHA256:fixture", "mode": "pin"},
        credential_ref_id="credential://local/router-01",
    )


class ProjectDeviceServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "netverify.sqlite3"

    def tearDown(self) -> None:
        self._temporary_directory.cleanup()

    def test_service_creates_and_reopens_complete_project_inventory(self) -> None:
        repository = SqliteRepository(self.database_path)
        service = RepositoryProjectDeviceService(repository, id_factory=_IdSequence())
        self.assertIsInstance(service, ProjectDeviceService)
        self.assertFalse(hasattr(service, "connection"))

        project = service.create_project(_project_command())
        device = service.register_device(_device_command(project.id))
        endpoint = service.add_endpoint(_endpoint_command(device.id))
        repository.close()

        reopened_repository = SqliteRepository(self.database_path)
        reopened = RepositoryProjectDeviceService(reopened_repository)
        inventory = reopened.get_project_inventory(project.id)

        self.assertIsNotNone(inventory)
        assert inventory is not None
        self.assertEqual(inventory.project, project)
        self.assertEqual(inventory.devices[0].device, device)
        self.assertEqual(inventory.devices[0].endpoints, (endpoint,))
        self.assertEqual(
            inventory.project.safety_policy_json,
            '{"approval":{"required":true},"netconf_write":true}',
        )
        self.assertEqual(
            inventory.devices[0].endpoints[0].trust_policy_json,
            '{"fingerprint":"SHA256:fixture","mode":"pin"}',
        )
        reopened_repository.close()

    def test_service_lists_projects_devices_and_endpoints_with_cursors(self) -> None:
        with SqliteRepository(self.database_path) as repository:
            service = RepositoryProjectDeviceService(repository, id_factory=_IdSequence())
            first_project = service.create_project(_project_command("first"))
            second_project = service.create_project(_project_command("second"))
            first_device = service.register_device(_device_command(first_project.id, "r1"))
            second_device = service.register_device(_device_command(first_project.id, "r2"))
            endpoint = service.add_endpoint(_endpoint_command(first_device.id))

            self.assertEqual(service.list_projects(limit=1), (first_project,))
            self.assertEqual(
                service.list_projects(after_id=first_project.id),
                (second_project,),
            )
            self.assertEqual(
                service.list_devices(first_project.id, limit=1),
                (first_device,),
            )
            self.assertEqual(
                service.list_devices(first_project.id, after_id=first_device.id),
                (second_device,),
            )
            self.assertEqual(service.list_endpoints(first_device.id), (endpoint,))
            self.assertEqual(service.get_project_inventory(second_project.id).devices, ())

    def test_missing_parent_is_rejected_before_mutation(self) -> None:
        with SqliteRepository(self.database_path) as repository:
            service = RepositoryProjectDeviceService(repository, id_factory=_IdSequence())
            missing_project_id = new_uuid7(unix_ms=1_720_000_000_000, random_bits=1)

            with self.assertRaises(ProjectDeviceServiceError) as project_missing:
                service.register_device(_device_command(missing_project_id))

            self.assertEqual(project_missing.exception.code, "PROJECT_NOT_FOUND")
            self.assertEqual(service.list_projects(), ())

            project = service.create_project(_project_command())
            missing_device_id = new_uuid7(unix_ms=1_720_000_000_001, random_bits=2)
            with self.assertRaises(ProjectDeviceServiceError) as device_missing:
                service.add_endpoint(_endpoint_command(missing_device_id))

            self.assertEqual(device_missing.exception.code, "DEVICE_NOT_FOUND")
            self.assertEqual(service.list_devices(project.id), ())

    def test_delete_device_removes_its_endpoints_and_preserves_project(self) -> None:
        with SqliteRepository(self.database_path) as repository:
            service = RepositoryProjectDeviceService(repository, id_factory=_IdSequence())
            project = service.create_project(_project_command())
            device = service.register_device(_device_command(project.id))
            endpoint = service.add_endpoint(_endpoint_command(device.id))

            deleted = service.delete_device(device.id)

            self.assertEqual(deleted, device)
            self.assertIsNone(service.get_device(device.id))
            self.assertIsNone(service.get_endpoint(endpoint.id))
            self.assertIsNotNone(service.get_project(project.id))
            with self.assertRaises(ProjectDeviceServiceError) as missing:
                service.delete_device(device.id)
            self.assertEqual(missing.exception.code, "DEVICE_NOT_FOUND")

    def test_repository_failures_are_translated_without_sql_details(self) -> None:
        duplicate_id = new_uuid7(unix_ms=1_720_000_000_000, random_bits=1)
        with SqliteRepository(self.database_path) as repository:
            service = RepositoryProjectDeviceService(
                repository,
                id_factory=lambda: duplicate_id,
            )
            service.create_project(_project_command("first"))

            with self.assertRaises(ProjectDeviceServiceError) as duplicate:
                service.create_project(_project_command("second"))

            self.assertEqual(duplicate.exception.code, "INVENTORY_CONFLICT")
            self.assertEqual(duplicate.exception.cause_code, "REPOSITORY_CONFLICT")
            self.assertNotIn("sqlite", str(duplicate.exception).lower())

    def test_invalid_structured_input_and_closed_repository_fail_safely(self) -> None:
        repository = SqliteRepository(self.database_path)
        service = RepositoryProjectDeviceService(repository, id_factory=_IdSequence())

        with self.assertRaises(ProjectDeviceServiceError) as invalid:
            service.create_project(
                CreateProject(
                    name="invalid",
                    owner="operator",
                    timezone="Asia/Seoul",
                    safety_policy={"threshold": float("nan")},
                )
            )

        self.assertEqual(invalid.exception.code, "INVENTORY_INPUT_INVALID")
        self.assertEqual(invalid.exception.cause_code, "REPOSITORY_JSON_INVALID")
        self.assertEqual(service.list_projects(), ())

        repository.close()
        with self.assertRaises(ProjectDeviceServiceError) as unavailable:
            service.list_projects()
        self.assertEqual(unavailable.exception.code, "INVENTORY_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
