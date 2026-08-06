from __future__ import annotations

import http.client
import json
import os
import unittest
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from netverify.api import (
    BootstrapTokenAuthority,
    LocalApiApplication,
    LocalApiServer,
    RepositoryApiRuntime,
)
from netverify.engine import RepositoryProjectDeviceService, RepositoryRunStateService
from netverify.evidence import RepositoryEvidenceService
from netverify.storage import SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self, start: int) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_730_000_000_000 + sequence, random_bits=sequence)


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


class _ApiFixture:
    def __init__(self, repository: SqliteRepository, *, id_start: int) -> None:
        ids = _IdSequence(id_start)
        inventory = RepositoryProjectDeviceService(repository, id_factory=ids)
        runs = RepositoryRunStateService(repository, id_factory=ids)
        evidence = RepositoryEvidenceService(repository, repository, id_factory=ids)
        runtime = RepositoryApiRuntime(repository, id_factory=ids)
        self._now_ns = 1_730_000_000_000_000_000
        self.auth = BootstrapTokenAuthority(
            clock_ns=lambda: self._now_ns,
            token_factory=lambda: f"project-model-token-{id_start:032d}",
        )
        self.credential = self.auth.issue(process_id=os.getpid(), ttl_seconds=60)
        self.server = LocalApiServer(
            LocalApiApplication(
                auth=self.auth,
                inventory=inventory,
                runs=runs,
                evidence=evidence,
                runtime=runtime,
                cursor_secret=b"project-model-cursor-secret-32b!",
                clock_ns=lambda: self._now_ns,
            )
        ).start()

    def request(
        self,
        method: str,
        target: str,
        *,
        payload: object | None = None,
        mutation: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        headers = {
            "Authorization": f"Bearer {self.credential.token}",
            "X-NetVerify-Process-ID": str(self.credential.process_id),
        }
        if mutation is not None:
            headers["Idempotency-Key"] = f"project-model-{mutation}"
            headers["X-Request-ID"] = f"request-project-model-{mutation}"
        body = None
        if payload is not None:
            body = _canonical_bytes(payload)
            headers["Content-Type"] = "application/json"
        host, port = self.server.address
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def close(self) -> None:
        self.server.close()


class ProjectModelAcceptanceTests(unittest.TestCase):
    def test_create_close_reopen_api_round_trip_is_canonical_and_complete(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "project-model.sqlite3"
            repository = SqliteRepository(database_path)
            first = _ApiFixture(repository, id_start=1)

            project_status, project_body = first.request(
                "POST",
                "/v1/projects",
                mutation=1,
                payload={
                    "name": "서울 Lab 검증",
                    "owner": "verification-team",
                    "timezone": "Asia/Seoul",
                    "tags": ["lab", "netconf", "재현"],
                    "safety_policy": {
                        "allowed_classes": ["READ_ONLY", "CONFIGURATION_CHANGE"],
                        "approval_required": True,
                    },
                    "retention": {"days": 31, "legal_hold": False},
                    "schema_version": 3,
                },
            )
            self.assertEqual(project_status, 201)
            project = project_body["project"]

            device_status, device_body = first.request(
                "POST",
                f"/v1/projects/{project['id']}/devices",
                mutation=2,
                payload={
                    "name": "edge-router-01",
                    "mgmt_host": "router-01.lab.example",
                    "resolved_ip": "2001:db8::10",
                    "vendor": "Fixture Networks",
                    "product": "XR-9000",
                    "os": "FixtureOS",
                    "release": "9.4.2",
                    "cli_mode": "netconf",
                    "tags": ["edge", "ipv6", "candidate"],
                },
            )
            self.assertEqual(device_status, 201)
            device = device_body["device"]

            endpoint_status, endpoint_body = first.request(
                "POST",
                f"/v1/devices/{device['id']}/endpoints",
                mutation=3,
                payload={
                    "protocol": "netconf",
                    "role": "management",
                    "host": "router-01.lab.example",
                    "port": 830,
                    "transport": "ssh",
                    "address_family": "dns",
                    "scope_id": "lab-nic-12",
                    "timeout_ms": 7000,
                    "trust_policy": {
                        "mode": "pin",
                        "fingerprint": "SHA256:fixture-host-key",
                    },
                    "credential_ref_id": "credential://project/router-01",
                },
            )
            self.assertEqual(endpoint_status, 201)
            endpoint = endpoint_body["endpoint"]

            expected_inventory = {
                "project": project,
                "devices": [{**device, "endpoints": [endpoint]}],
            }
            before_status, before_inventory = first.request(
                "GET", f"/v1/projects/{project['id']}/inventory"
            )
            self.assertEqual(before_status, 200)
            self.assertEqual(
                _canonical_bytes(before_inventory), _canonical_bytes(expected_inventory)
            )

            for identity in (project["id"], device["id"], endpoint["id"]):
                parsed = uuid.UUID(identity)
                self.assertEqual(parsed.version, 7)
                self.assertEqual(parsed.variant, uuid.RFC_4122)

            self.assertEqual(
                project,
                {
                    "id": project["id"],
                    "name": "서울 Lab 검증",
                    "owner": "verification-team",
                    "retention": {"days": 31, "legal_hold": False},
                    "safety_policy": {
                        "allowed_classes": ["READ_ONLY", "CONFIGURATION_CHANGE"],
                        "approval_required": True,
                    },
                    "schema_version": 3,
                    "state_version": 0,
                    "tags": ["lab", "netconf", "재현"],
                    "timezone": "Asia/Seoul",
                },
            )
            self.assertEqual(device["project_id"], project["id"])
            self.assertEqual(endpoint["device_id"], device["id"])

            first.close()
            repository.close()

            reopened_repository = SqliteRepository(database_path)
            reopened = _ApiFixture(reopened_repository, id_start=100)
            try:
                after_status, after_inventory = reopened.request(
                    "GET", f"/v1/projects/{project['id']}/inventory"
                )
                self.assertEqual(after_status, 200)
                self.assertEqual(
                    _canonical_bytes(after_inventory),
                    _canonical_bytes(expected_inventory),
                )

                for resource, identity, expected in (
                    ("projects", project["id"], project),
                    ("devices", device["id"], device),
                    ("endpoints", endpoint["id"], endpoint),
                ):
                    status, body = reopened.request("GET", f"/v1/{resource}/{identity}")
                    self.assertEqual(status, 200)
                    singular = resource.removesuffix("s")
                    self.assertEqual(_canonical_bytes(body[singular]), _canonical_bytes(expected))
            finally:
                reopened.close()
                reopened_repository.close()


if __name__ == "__main__":
    unittest.main()
