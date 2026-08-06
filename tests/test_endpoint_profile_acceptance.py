from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.api import BootstrapTokenAuthority, LocalApiApplication
from netverify.engine import (
    AddEndpoint,
    CreateProject,
    RegisterDevice,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
)
from netverify.storage import SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_731_000_000_000 + sequence, random_bits=sequence)


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


class EndpointProfileAcceptanceTests(unittest.TestCase):
    def test_each_endpoint_field_mutation_remains_isolated_after_reopen_and_api(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "endpoint-profile.sqlite3"
            repository = SqliteRepository(database_path)
            ids = _IdSequence()
            service = RepositoryProjectDeviceService(repository, id_factory=ids)
            project = service.create_project(
                CreateProject(name="endpoint-profile", owner="operator", timezone="UTC")
            )
            device = service.register_device(
                RegisterDevice(
                    project_id=project.id,
                    name="router-01",
                    mgmt_host="router-01.lab.example",
                )
            )

            baseline = {
                "protocol": "netconf",
                "role": "management",
                "host": "router-01.lab.example",
                "port": 830,
                "transport": "ssh",
                "address_family": "dns",
                "scope_id": "lab-nic-12",
                "timeout_ms": 5000,
                "trust_policy": {
                    "mode": "pin",
                    "fingerprint": "SHA256:baseline",
                },
                "credential_ref_id": "credential://endpoint/baseline",
            }
            mutations = {
                "protocol": "restconf",
                "role": "notification",
                "host": "2001:db8::20",
                "port": 8443,
                "transport": "tls",
                "address_family": "ipv6",
                "scope_id": "lab-nic-24",
                "timeout_ms": 12000,
                "trust_policy": {
                    "mode": "ca",
                    "ca_bundle_sha256": "a" * 64,
                },
                "credential_ref_id": "credential://endpoint/variant",
            }
            commands = [("baseline", baseline)]
            for field, changed_value in mutations.items():
                values = {**baseline, field: changed_value}
                commands.append((field, values))

            expected_by_id: dict[str, tuple[str, dict[str, object]]] = {}
            for label, values in commands:
                endpoint = service.add_endpoint(AddEndpoint(device_id=device.id, **values))
                expected_by_id[endpoint.id] = (
                    label,
                    {
                        "address_family": values["address_family"],
                        "credential_ref_id": values["credential_ref_id"],
                        "device_id": device.id,
                        "host": values["host"],
                        "id": endpoint.id,
                        "port": values["port"],
                        "protocol": values["protocol"],
                        "role": values["role"],
                        "scope_id": values["scope_id"],
                        "timeout_ms": values["timeout_ms"],
                        "transport": values["transport"],
                        "trust_policy": values["trust_policy"],
                    },
                )
            repository.close()

            reopened_repository = SqliteRepository(database_path)
            reopened_service = RepositoryProjectDeviceService(reopened_repository)
            auth = BootstrapTokenAuthority(
                token_factory=lambda: "endpoint-profile-token-0000000000000001"
            )
            credential = auth.issue(process_id=os.getpid())
            application = LocalApiApplication(
                auth=auth,
                inventory=reopened_service,
                runs=RepositoryRunStateService(reopened_repository),
            )
            headers = {
                "Authorization": f"Bearer {credential.token}",
                "X-NetVerify-Process-ID": str(credential.process_id),
            }
            response = application.handle(
                method="GET",
                target=f"/v1/devices/{device.id}/endpoints?limit=200",
                headers=headers,
                body=b"",
                peer_ip="127.0.0.1",
            )
            self.assertEqual(response.status, 200)
            items = tuple(response.body["items"])
            self.assertEqual(len(items), len(commands))
            self.assertIsNone(response.body["next_cursor"])

            observed_by_id = {item["id"]: item for item in items}
            self.assertEqual(set(observed_by_id), set(expected_by_id))
            baseline_item = next(
                expected for label, expected in expected_by_id.values() if label == "baseline"
            )
            endpoint_fields = tuple(baseline)
            for endpoint_id, (changed_field, expected) in expected_by_id.items():
                with self.subTest(changed_field=changed_field):
                    actual = observed_by_id[endpoint_id]
                    self.assertEqual(_canonical(actual), _canonical(expected))
                    if changed_field == "baseline":
                        continue
                    for field in endpoint_fields:
                        if field == changed_field:
                            self.assertNotEqual(actual[field], baseline_item[field])
                        else:
                            self.assertEqual(actual[field], baseline_item[field])

                    individual = application.handle(
                        method="GET",
                        target=f"/v1/endpoints/{endpoint_id}",
                        headers=headers,
                        body=b"",
                        peer_ip="127.0.0.1",
                    )
                    self.assertEqual(individual.status, 200)
                    self.assertEqual(
                        _canonical(individual.body["endpoint"]),
                        _canonical(expected),
                    )
            reopened_repository.close()


if __name__ == "__main__":
    unittest.main()
