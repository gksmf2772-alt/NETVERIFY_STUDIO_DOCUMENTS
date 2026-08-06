from __future__ import annotations

import hashlib
import http.client
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from netverify.api import BootstrapTokenAuthority, LocalApiApplication, LocalApiServer
from netverify.engine import (
    AddEndpoint,
    CreateProject,
    RegisterDevice,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
)
from netverify.nms import NmsCapabilityManifestSnapshot, ProjectNmsInventoryService
from netverify.storage import SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        value = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_760_000_000_000 + value, random_bits=value)


class NmsInventoryTest(unittest.TestCase):
    def test_api_snapshot_search_filter_pagination_and_manifest_bulk_gate(self) -> None:
        with TemporaryDirectory() as directory:
            repository = SqliteRepository(Path(directory) / "nms-inventory.sqlite3")
            ids = _IdSequence()
            inventory = RepositoryProjectDeviceService(repository, id_factory=ids)
            runs = RepositoryRunStateService(repository, id_factory=ids)
            project = inventory.create_project(
                CreateProject("NMS lab", "operator", "Asia/Seoul", tags=("local",))
            )
            first = self._device(inventory, project.id, "edge-router-01", "netconf")
            second = self._device(inventory, project.id, "edge-router-02", "netconf")
            self._device(inventory, project.id, "access-switch-01", "snmp")
            manifest_bytes = _manifest_bytes()
            manifest = NmsCapabilityManifestSnapshot.from_json_bytes(
                manifest_bytes,
                safe_bulk_action_ids=(
                    "inventory.delete",
                    "inventory.export-snapshot",
                    "inventory.run-read-check",
                ),
            )
            nms = ProjectNmsInventoryService(inventory, manifest)
            now_ns = 1_760_000_000_000_000_000
            auth = BootstrapTokenAuthority(
                clock_ns=lambda: now_ns,
                token_factory=lambda: "nms-inventory-token-0000000000000001",
            )
            credential = auth.issue(process_id=os.getpid(), ttl_seconds=60)
            server = LocalApiServer(
                LocalApiApplication(
                    auth=auth,
                    inventory=inventory,
                    runs=runs,
                    nms_inventory=nms,
                    cursor_secret=b"nms-inventory-cursor-secret-32b!",
                    clock_ns=lambda: now_ns,
                )
            ).start()
            try:
                query = urlencode(
                    [
                        ("search", "edge"),
                        ("vendor", "Fixture Networks"),
                        ("protocol", "netconf"),
                        ("capability_id", "CAP.NMS.INVENTORY"),
                        ("support_verdict", "implemented"),
                        ("field", "device"),
                        ("field", "endpoints"),
                        ("field", "profiles"),
                        ("field", "capabilities"),
                        ("bulk_action_id", "inventory.run-read-check"),
                        ("bulk_action_id", "inventory.delete"),
                        ("limit", "1"),
                    ]
                )
                first_status, first_page = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/inventory?{query}",
                )
                self.assertEqual(first_status, 200)
                self.assertEqual(first_page["total_matched_devices"], 2)
                self.assertEqual(len(first_page["items"]), 1)
                self.assertEqual(first_page["items"][0]["id"], first.id)
                self.assertEqual(first_page["items"][0]["device"]["vendor"], "Fixture Networks")
                self.assertEqual(first_page["items"][0]["endpoints"][0]["protocol"], "netconf")
                self.assertEqual(len(first_page["items"][0]["profiles"][0]["profile_id"]), 64)
                self.assertEqual(
                    first_page["capability_profiles"][0]["capability_id"],
                    "CAP.NMS.INVENTORY",
                )
                self.assertEqual(
                    first_page["bulk_action_ids"],
                    ["inventory.run-read-check"],
                )
                self.assertNotIn("inventory.delete", json.dumps(first_page))
                self.assertEqual(
                    first_page["source_manifest_sha256"],
                    hashlib.sha256(manifest_bytes).hexdigest(),
                )
                self.assertEqual(len(first_page["source_snapshot_sha256"]), 64)
                self.assertIsNotNone(first_page["next_cursor"])

                second_status, second_page = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/inventory?{query}&cursor={first_page['next_cursor']}",
                )
                self.assertEqual(second_status, 200)
                self.assertEqual(second_page["items"][0]["id"], second.id)
                self.assertEqual(
                    second_page["source_snapshot_sha256"],
                    first_page["source_snapshot_sha256"],
                )
                self.assertIsNone(second_page["next_cursor"])
                serialized = json.dumps(first_page, sort_keys=True)
                self.assertNotIn("topology", serialized.lower())
                self.assertNotIn("assign", serialized.lower())

                self._device(inventory, project.id, "edge-router-03", "netconf")
                changed_status, changed_body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/inventory?{query}&cursor={first_page['next_cursor']}",
                )
                self.assertEqual(changed_status, 409)
                self.assertEqual(
                    changed_body["error"]["code"],
                    "NMS_INVENTORY_SNAPSHOT_CHANGED",
                )
            finally:
                server.close()
                repository.close()

    @staticmethod
    def _device(
        inventory: RepositoryProjectDeviceService,
        project_id: str,
        name: str,
        protocol: str,
    ):
        device = inventory.register_device(
            RegisterDevice(
                project_id=project_id,
                name=name,
                mgmt_host=f"{name}.lab.example",
                resolved_ip="192.0.2.10",
                vendor="Fixture Networks",
                product="Virtual Router",
                os="FixtureOS",
                release="1.0",
                cli_mode=protocol,
                tags=("lab", "edge" if name.startswith("edge") else "access"),
            )
        )
        inventory.add_endpoint(
            AddEndpoint(
                device_id=device.id,
                protocol=protocol,
                role="management",
                host=f"{name}.lab.example",
                port=830 if protocol == "netconf" else 161,
                transport="ssh" if protocol == "netconf" else "udp",
                address_family="dns",
                timeout_ms=1000,
                trust_policy={"mode": "pin", "value": f"{name}-fingerprint"},
                credential_ref_id=f"vault://devices/{name}",
            )
        )
        return device


def _manifest_bytes() -> bytes:
    return json.dumps(
        {
            "schema_version": "1.0",
            "build_id": "nms-inventory-test-build",
            "capability_profiles": [
                {
                    "capability_id": "CAP.NMS.INVENTORY",
                    "role": "inventory_view",
                    "target_release": "V1.0",
                    "action_profile_id": "default",
                    "support_verdict": "implemented",
                    "ui_commands": [
                        "inventory.export-snapshot",
                        "inventory.run-read-check",
                    ],
                },
                {
                    "capability_id": "CAP.NMS.TOPOLOGY",
                    "role": "discovery_topology",
                    "target_release": "POST-V1",
                    "action_profile_id": "default",
                    "support_verdict": "unsupported",
                    "ui_commands": [],
                },
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _request(
    server: LocalApiServer,
    token: str,
    process_id: int,
    target: str,
) -> tuple[int, dict[str, object]]:
    host, port = server.address
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(
            "GET",
            target,
            headers={
                "Authorization": f"Bearer {token}",
                "X-NetVerify-Process-ID": str(process_id),
            },
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


if __name__ == "__main__":
    unittest.main()
