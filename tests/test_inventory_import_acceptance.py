from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.engine import (
    CommitInventoryImport,
    CreateProject,
    DryRunInventoryImport,
    InventoryImportService,
    InventoryImportServiceError,
    RegisterDevice,
    RepositoryProjectDeviceService,
)
from netverify.storage import (
    DeviceRecord,
    EndpointRecord,
    RepositoryError,
    SqliteRepository,
    new_uuid7,
)


class _IdSequence:
    def __init__(self, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_732_000_000_000 + sequence, random_bits=sequence)


class InventoryImportAcceptanceTests(unittest.TestCase):
    def test_csv_json_preview_commit_collision_schema_and_atomic_fault_matrix(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "inventory-import.sqlite3"
            ids = _IdSequence()
            repository = SqliteRepository(database_path)
            inventory = RepositoryProjectDeviceService(repository, id_factory=ids)
            imports = InventoryImportService(
                inventory,
                repository,
                id_factory=ids,
                clock_ns=lambda: 1_732_000_000_000_000_000,
            )
            project = inventory.create_project(
                CreateProject(name="inventory", owner="operator", timezone="UTC")
            )
            unchanged = inventory.register_device(
                RegisterDevice(
                    project_id=project.id,
                    name="unchanged",
                    mgmt_host="192.0.2.10",
                    vendor="Fixture",
                    tags=("stable",),
                )
            )
            changed = inventory.register_device(
                RegisterDevice(
                    project_id=project.id,
                    name="changed",
                    mgmt_host="192.0.2.20",
                    vendor="Before",
                    tags=("old",),
                )
            )
            before_json = inventory.get_project_inventory(project.id)
            json_content = json.dumps(
                {
                    "devices": [
                        {
                            "name": "unchanged",
                            "mgmt_host": "192.0.2.10",
                            "vendor": "Fixture",
                            "tags": ["stable"],
                            "endpoints": [],
                        },
                        {
                            "name": "changed",
                            "mgmt_host": "192.0.2.21",
                            "vendor": "After",
                            "tags": ["new"],
                            "endpoints": [],
                        },
                        {
                            "name": "created-json",
                            "mgmt_host": "192.0.2.30",
                            "vendor": "Fixture",
                            "tags": ["json"],
                            "endpoints": [
                                {
                                    "protocol": "netconf",
                                    "role": "management",
                                    "host": "192.0.2.30",
                                    "port": 830,
                                    "transport": "ssh",
                                    "address_family": "ipv4",
                                    "timeout_ms": 5000,
                                }
                            ],
                        },
                    ]
                },
                sort_keys=True,
            )
            preview = imports.dry_run(
                DryRunInventoryImport(
                    project_id=project.id,
                    source_format="json",
                    content=json_content,
                )
            )
            self.assertEqual((preview.creates, preview.updates, preview.unchanged), (1, 1, 1))
            self.assertEqual(
                tuple(operation["action"] for operation in preview.operations),
                ("UNCHANGED", "UPDATE", "CREATE"),
            )
            self.assertEqual(inventory.get_project_inventory(project.id), before_json)

            with self.assertRaises(InventoryImportServiceError) as stale:
                imports.commit(
                    CommitInventoryImport(
                        project_id=project.id,
                        import_id=preview.record.id,
                        preview_hash="0" * 64,
                        expected_project_version=0,
                    )
                )
            self.assertEqual(stale.exception.code, "VERSION_CONFLICT")
            self.assertEqual(inventory.get_project_inventory(project.id), before_json)

            committed = imports.commit(
                CommitInventoryImport(
                    project_id=project.id,
                    import_id=preview.record.id,
                    preview_hash=preview.record.preview_hash,
                    expected_project_version=0,
                )
            )
            self.assertEqual(committed.record.status, "COMMITTED")
            self.assertEqual(committed.project.state_version, 1)
            devices = {item.name: item for item in inventory.list_devices(project.id)}
            self.assertEqual(devices["unchanged"].id, unchanged.id)
            self.assertEqual(devices["changed"].id, changed.id)
            self.assertEqual(devices["changed"].mgmt_host, "192.0.2.21")
            self.assertEqual(devices["changed"].vendor, "After")
            created_endpoints = inventory.list_endpoints(devices["created-json"].id)
            self.assertEqual(len(created_endpoints), 1)
            self.assertEqual(created_endpoints[0].protocol, "netconf")

            csv_preview = imports.dry_run(
                DryRunInventoryImport(
                    project_id=project.id,
                    source_format="csv",
                    content=(
                        "name,mgmt_host,resolved_ip,vendor,product,os,release,cli_mode,tags\n"
                        "created-csv,192.0.2.40,192.0.2.40,Fixture,R1,FixtureOS,1.0,ssh,csv;lab\n"
                    ),
                )
            )
            self.assertEqual((csv_preview.creates, csv_preview.updates), (1, 0))
            self.assertNotIn(
                "created-csv",
                {item.name for item in inventory.list_devices(project.id)},
            )
            csv_commit = imports.commit(
                CommitInventoryImport(
                    project_id=project.id,
                    import_id=csv_preview.record.id,
                    preview_hash=csv_preview.record.preview_hash,
                    expected_project_version=1,
                )
            )
            self.assertEqual(csv_commit.project.state_version, 2)
            self.assertIn(
                "created-csv",
                {item.name for item in inventory.list_devices(project.id)},
            )

            before_rejections = inventory.get_project_inventory(project.id)
            duplicate_content = json.dumps(
                {
                    "devices": [
                        {"name": "duplicate", "mgmt_host": "192.0.2.50"},
                        {"name": "duplicate", "mgmt_host": "192.0.2.51"},
                    ]
                }
            )
            with self.assertRaises(InventoryImportServiceError) as duplicate:
                imports.dry_run(DryRunInventoryImport(project.id, "json", duplicate_content))
            self.assertEqual(duplicate.exception.code, "INVENTORY_DUPLICATE_DEVICE")

            for invalid_content in (
                '{"devices":[]}',
                '{"devices":[{"mgmt_host":"192.0.2.60"}]}',
                "name,wrong\ninvalid,value\n",
            ):
                source_format = "csv" if invalid_content.startswith("name,") else "json"
                with self.subTest(invalid_content=invalid_content):
                    with self.assertRaises(InventoryImportServiceError) as invalid:
                        imports.dry_run(
                            DryRunInventoryImport(
                                project.id,
                                source_format,
                                invalid_content,
                            )
                        )
                    self.assertIn(
                        invalid.exception.code,
                        {"INVENTORY_SCHEMA_INVALID", "INVENTORY_JSON_INVALID"},
                    )
            self.assertEqual(inventory.get_project_inventory(project.id), before_rejections)

            inventory.register_device(
                RegisterDevice(
                    project_id=project.id,
                    name="existing-collision",
                    mgmt_host="192.0.2.70",
                )
            )
            inventory.register_device(
                RegisterDevice(
                    project_id=project.id,
                    name="existing-collision",
                    mgmt_host="192.0.2.71",
                )
            )
            before_collision = inventory.get_project_inventory(project.id)
            with self.assertRaises(InventoryImportServiceError) as collision:
                imports.dry_run(
                    DryRunInventoryImport(
                        project.id,
                        "json",
                        '{"devices":[{"name":"existing-collision","mgmt_host":"192.0.2.72"}]}',
                    )
                )
            self.assertEqual(collision.exception.code, "INVENTORY_EXISTING_DEVICE_COLLISION")
            self.assertEqual(inventory.get_project_inventory(project.id), before_collision)

            fault_project = inventory.create_project(
                CreateProject(name="fault", owner="operator", timezone="UTC")
            )
            fault_preview = imports.dry_run(
                DryRunInventoryImport(
                    fault_project.id,
                    "json",
                    '{"devices":[{"name":"fault-device","mgmt_host":"192.0.2.80"}]}',
                )
            )
            fault_device_id = ids()
            duplicate_endpoint_id = ids()
            fault_device = DeviceRecord(
                id=fault_device_id,
                project_id=fault_project.id,
                name="fault-device",
                mgmt_host="192.0.2.80",
            )
            endpoint = EndpointRecord(
                id=duplicate_endpoint_id,
                device_id=fault_device_id,
                protocol="netconf",
                role="management",
                host="192.0.2.80",
                port=830,
                transport="ssh",
                address_family="ipv4",
                timeout_ms=5000,
            )
            with self.assertRaises(RepositoryError) as transaction_fault:
                repository.commit_inventory_import(
                    fault_preview.record.id,
                    preview_hash=fault_preview.record.preview_hash,
                    expected_project_version=0,
                    devices=(fault_device,),
                    endpoints=(endpoint, endpoint),
                    committed_at_ns=1_732_000_000_000_000_001,
                )
            self.assertEqual(transaction_fault.exception.code, "REPOSITORY_CONFLICT")
            self.assertEqual(inventory.list_devices(fault_project.id), ())
            self.assertEqual(inventory.get_project(fault_project.id).state_version, 0)
            self.assertEqual(
                repository.get_inventory_import(fault_preview.record.id).status,
                "DRY_RUN",
            )

            repository.close()
            reopened = SqliteRepository(database_path)
            reopened_inventory = RepositoryProjectDeviceService(reopened)
            reopened_devices = {
                item.name: item for item in reopened_inventory.list_devices(project.id)
            }
            self.assertEqual(reopened_devices["changed"].mgmt_host, "192.0.2.21")
            self.assertIn("created-json", reopened_devices)
            self.assertIn("created-csv", reopened_devices)
            self.assertEqual(reopened.list_devices(fault_project.id), ())
            reopened.close()


if __name__ == "__main__":
    unittest.main()
