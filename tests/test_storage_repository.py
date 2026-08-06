from __future__ import annotations

import hashlib
import json
import unittest
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.storage import (
    ApiRuntimeStore,
    BulkObservation,
    BulkObservationStore,
    DeviceRecord,
    EndpointRecord,
    ProjectRecord,
    Repository,
    RepositoryError,
    RepositoryLimits,
    SqliteRepository,
    canonical_json,
    new_uuid7,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "storage-repository-profile.json"


def _id(sequence: int) -> str:
    return new_uuid7(unix_ms=1_720_000_000_000 + sequence, random_bits=sequence)


def _project(*, project_id: str = _id(1)) -> ProjectRecord:
    return ProjectRecord(
        id=project_id,
        name="Local verification",
        owner="operator",
        timezone="Asia/Seoul",
        tags_json=canonical_json(["local", "test"]),
        safety_policy_json=canonical_json({"netconf_write": True}),
        retention_json=canonical_json({"days": 7}),
    )


def _device(*, device_id: str = _id(2), project_id: str = _id(1)) -> DeviceRecord:
    return DeviceRecord(
        id=device_id,
        project_id=project_id,
        name="router-01",
        mgmt_host="router-01.local",
        resolved_ip="192.0.2.10",
        vendor="fixture",
        product="virtual-router",
        os="fixture-os",
        release="1.0",
        cli_mode="netconf",
        tags_json=canonical_json(["lab"]),
    )


def _endpoint(
    *,
    endpoint_id: str = _id(3),
    device_id: str = _id(2),
) -> EndpointRecord:
    return EndpointRecord(
        id=endpoint_id,
        device_id=device_id,
        protocol="netconf",
        role="management",
        host="router-01.local",
        port=830,
        transport="ssh",
        address_family="dns",
        timeout_ms=5000,
        trust_policy_json=canonical_json({"mode": "known_hosts"}),
        credential_ref_id="credential://local/router-01",
    )


def _observation(
    sequence: int,
    *,
    project_id: str = _id(1),
    protocol: str = "syslog",
) -> BulkObservation:
    return BulkObservation(
        id=_id(100 + sequence),
        project_id=project_id,
        protocol=protocol,
        schema_version=1,
        received_at_ns=1_720_000_000_000_000_000 + sequence,
        payload_json=canonical_json({"message": f"fixture-{sequence}", "sequence": sequence}),
    )


class SqliteRepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "netverify.sqlite3"

    def tearDown(self) -> None:
        self._temporary_directory.cleanup()

    def test_uuid7_is_canonical_ordered_and_rejects_out_of_range_values(self) -> None:
        first = _id(1)
        second = _id(2)

        self.assertEqual(uuid.UUID(first).version, 7)
        self.assertLess(first, second)
        with self.assertRaises(ValueError):
            new_uuid7(unix_ms=1 << 48)
        with self.assertRaises(ValueError):
            new_uuid7(random_bits=1 << 74)

    def test_canonical_json_is_deterministic_and_rejects_non_finite_values(self) -> None:
        self.assertEqual(canonical_json({"b": 2, "a": "한글"}), '{"a":"한글","b":2}')

        with self.assertRaises(RepositoryError) as caught:
            canonical_json({"invalid": float("nan")})

        self.assertEqual(caught.exception.code, "REPOSITORY_JSON_INVALID")

    def test_repository_contract_and_sqlite_safety_configuration_are_active(self) -> None:
        with SqliteRepository(self.database_path) as repository:
            self.assertIsInstance(repository, Repository)
            self.assertIsInstance(repository, BulkObservationStore)
            self.assertIsInstance(repository, ApiRuntimeStore)
            self.assertFalse(hasattr(repository, "connection"))
            self.assertEqual(repository.diagnostics.schema_version, 9)
            self.assertEqual(repository.diagnostics.journal_mode, "wal")
            self.assertTrue(repository.diagnostics.foreign_keys)
            self.assertEqual(repository.diagnostics.busy_timeout_ms, 5000)

    def test_metadata_round_trips_after_repository_reopen(self) -> None:
        project = _project()
        first_device = _device()
        second_device = _device(device_id=_id(4))
        endpoint = _endpoint()
        repository = SqliteRepository(self.database_path)
        repository.add_project(project)
        repository.add_device(first_device)
        repository.add_device(second_device)
        repository.add_endpoint(endpoint)
        repository.close()

        with SqliteRepository(self.database_path) as reopened:
            self.assertEqual(reopened.get_project(project.id), project)
            self.assertEqual(reopened.list_projects(), (project,))
            self.assertEqual(reopened.get_device(first_device.id), first_device)
            self.assertEqual(reopened.get_endpoint(endpoint.id), endpoint)
            self.assertEqual(reopened.list_devices(project.id, limit=1), (first_device,))
            self.assertEqual(
                reopened.list_devices(project.id, after_id=first_device.id),
                (second_device,),
            )
            self.assertEqual(reopened.list_endpoints(first_device.id), (endpoint,))

    def test_foreign_key_and_identity_failures_use_stable_error_codes(self) -> None:
        with SqliteRepository(self.database_path) as repository:
            with self.assertRaises(RepositoryError) as missing_parent:
                repository.add_device(_device())
            self.assertEqual(
                missing_parent.exception.code,
                "REPOSITORY_REFERENCE_INVALID",
            )

            project = _project()
            repository.add_project(project)
            with self.assertRaises(RepositoryError) as duplicate:
                repository.add_project(project)
            self.assertEqual(duplicate.exception.code, "REPOSITORY_CONFLICT")

    def test_bulk_observation_batch_is_atomic_on_identity_conflict(self) -> None:
        project = _project()
        duplicate = _observation(1)
        with SqliteRepository(self.database_path) as repository:
            repository.add_project(project)

            with self.assertRaises(RepositoryError) as caught:
                repository.append_observations((duplicate, duplicate))

            self.assertEqual(caught.exception.code, "REPOSITORY_CONFLICT")
            self.assertEqual(repository.list_observations(project.id), ())

    def test_observation_pages_and_protocol_filter_survive_reopen(self) -> None:
        project = _project()
        first = _observation(1)
        second = _observation(2, protocol="netconf")
        third = _observation(3)
        repository = SqliteRepository(self.database_path)
        repository.add_project(project)
        repository.append_observations((first, second, third))
        repository.close()

        with SqliteRepository(self.database_path) as reopened:
            self.assertEqual(reopened.list_observations(project.id, limit=2), (first, second))
            self.assertEqual(
                reopened.list_observations(project.id, after_id=second.id),
                (third,),
            )
            self.assertEqual(
                reopened.list_observations(project.id, protocol="netconf"),
                (second,),
            )

    def test_validation_fails_before_mutation_and_closed_repository_is_rejected(self) -> None:
        limits = RepositoryLimits(max_bulk_batch=1, max_page_size=1)
        repository = SqliteRepository(self.database_path, limits=limits)
        project = _project()
        repository.add_project(project)

        with self.assertRaises(RepositoryError) as bad_json:
            repository.add_device(
                DeviceRecord(
                    id=_id(2),
                    project_id=project.id,
                    name="router-01",
                    mgmt_host="router-01.local",
                    tags_json='{ "not": "canonical" }',
                )
            )
        self.assertEqual(bad_json.exception.code, "REPOSITORY_JSON_NOT_CANONICAL")
        self.assertEqual(repository.list_devices(project.id, limit=1), ())

        with self.assertRaises(RepositoryError) as oversized_batch:
            repository.append_observations((_observation(1), _observation(2)))
        self.assertEqual(oversized_batch.exception.code, "REPOSITORY_BULK_BATCH_LIMIT")

        repository.close()
        with self.assertRaises(RepositoryError) as closed:
            repository.get_project(project.id)
        self.assertEqual(closed.exception.code, "REPOSITORY_CLOSED")

    def test_profile_binds_repository_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        for path in (
            "src/netverify/storage/repository.py",
            "src/netverify/storage/__init__.py",
            "tests/test_storage_repository.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
