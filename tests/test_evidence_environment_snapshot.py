from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState
from netverify.engine import CreateRun, RepositoryRunStateService, TransitionRun
from netverify.evidence import (
    CommitRunEvidence,
    ComponentBuild,
    ComponentRole,
    DutSnapshot,
    EnvironmentSnapshot,
    EnvironmentSnapshotError,
    FirewallSnapshot,
    GpoSnapshot,
    NicOffload,
    NicSnapshot,
    OperationOutcome,
    OperationStatus,
    RepositoryEvidenceService,
    RouteSnapshot,
    SaveScenarioVersion,
    SnapshotReason,
    SupplyChainSnapshot,
    VersionedAsset,
    WatchdogSnapshot,
    WindowsSnapshot,
    environment_snapshot_from_payload,
    environment_snapshot_to_payload,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


def _hash(marker: str) -> str:
    return hashlib.sha256(marker.encode()).hexdigest()


def _component(role: ComponentRole, name: str) -> ComponentBuild:
    return ComponentBuild(
        role=role,
        name=name,
        version="1.2.3",
        build_id=f"{name}-build-17",
        commit_sha="abc123def456",
        binary_sha256=_hash(f"{name}-binary"),
        dependency_sha256=_hash(f"{name}-dependencies"),
        sbom_sha256=_hash(f"{name}-sbom"),
    )


def _asset(name: str) -> VersionedAsset:
    return VersionedAsset(name=name, version="2026.08", sha256=_hash(name))


def _outcome(name: str) -> OperationOutcome:
    return OperationOutcome(
        status=OperationStatus.SUCCEEDED,
        reason_code=f"{name.upper()}_VERIFIED",
        reason_message=f"{name} completed and was independently checked",
        evidence_sha256=_hash(f"{name}-evidence"),
    )


def _snapshot(*, watchdog_required: bool = True) -> EnvironmentSnapshot:
    return EnvironmentSnapshot(
        app=_component(ComponentRole.APP, "netverify-app"),
        engine=_component(ComponentRole.ENGINE, "netverify-engine"),
        workers=(_component(ComponentRole.WORKER, "netconf-worker"),),
        supply_chain=SupplyChainSnapshot(
            vendor_packs=(_asset("vendor-pack"),),
            mibs=(_asset("IF-MIB"),),
            yang_modules=(_asset("ietf-netconf"),),
            dictionaries=(_asset("syslog-dictionary"),),
            o02_oracles=(_asset("o02-oracle"),),
        ),
        watchdog_required=watchdog_required,
        watchdog=(
            WatchdogSnapshot(
                version="2.0.0",
                binary_sha256=_hash("watchdog-binary"),
                api_version="watchdog-api/v2",
                arm_schema_version="arm-schema/v3",
                arm_schema_sha256=_hash("arm-schema"),
                sbom_sha256=_hash("watchdog-sbom"),
                o08_policy_version="o08-policy/v1",
                o08_policy_sha256=_hash("o08-policy"),
                signed_arm_receipt_sha256=_hash("arm-receipt"),
            )
            if watchdog_required
            else None
        ),
        watchdog_reason=(
            None
            if watchdog_required
            else SnapshotReason(
                code="WATCHDOG_NOT_REQUIRED",
                message="selected action path does not require an external Watchdog",
            )
        ),
        windows=WindowsSnapshot(
            edition="Windows 11 Enterprise",
            build="10.0.26100.3915",
            locale="ko-KR",
            timezone="Asia/Seoul",
            cpu_model="Fixture CPU",
            cpu_logical_processors=16,
            ram_bytes=34_359_738_368,
            nics=(
                NicSnapshot(
                    name="Lab Ethernet",
                    interface_index=12,
                    driver_name="Fixture Ethernet Driver",
                    driver_version="4.5.6",
                    offloads=(
                        NicOffload(name="checksum", enabled=True),
                        NicOffload(name="large_send", enabled=False),
                    ),
                    mtu=1500,
                ),
            ),
            routes=(
                RouteSnapshot(
                    destination_prefix="192.0.2.0/24",
                    next_hop="192.0.2.1",
                    interface_index=12,
                    metric=25,
                ),
            ),
            firewall=FirewallSnapshot(
                active_profiles=("Domain", "Private"),
                rule_count=37,
                policy_sha256=_hash("firewall-policy"),
            ),
            gpo=GpoSnapshot(
                applied_policy_ids=("corp-baseline", "lab-exception"),
                snapshot_sha256=_hash("gpo-snapshot"),
            ),
        ),
        duts=(
            DutSnapshot(
                alias="dut-edge-1",
                vendor="Fixture Networks",
                product="Router 9000",
                release="9.3.1",
                features=("candidate", "confirmed-commit", "rollback-on-error"),
                serial_alias="serial-alias-001",
                before_config_sha256=_hash("before-config"),
                after_config_sha256=_hash("after-config"),
                oob_result=_outcome("oob"),
                rollback_result=_outcome("rollback"),
            ),
        ),
    )


def _dictionary_paths(value: object, prefix: tuple[object, ...] = ()):
    if isinstance(value, dict):
        for key, nested in value.items():
            path = (*prefix, key)
            yield path
            yield from _dictionary_paths(nested, path)
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            yield from _dictionary_paths(nested, (*prefix, index))


def _remove_path(payload: dict[str, object], path: tuple[object, ...]) -> None:
    target: object = payload
    for part in path[:-1]:
        target = target[part]  # type: ignore[index]
    del target[path[-1]]  # type: ignore[index]


class EnvironmentSnapshotTests(unittest.TestCase):
    def test_payload_round_trip_and_every_field_removal_is_rejected(self) -> None:
        snapshot = _snapshot()
        payload = environment_snapshot_to_payload(snapshot)

        self.assertEqual(environment_snapshot_from_payload(payload), snapshot)
        paths = tuple(_dictionary_paths(payload))
        self.assertGreater(len(paths), 80)
        for path in paths:
            mutated = copy.deepcopy(payload)
            _remove_path(mutated, path)
            with self.subTest(path=path):
                with self.assertRaises((EnvironmentSnapshotError, TypeError)):
                    environment_snapshot_from_payload(mutated)

    def test_watchdog_contract_is_conditional_and_exact(self) -> None:
        not_required = _snapshot(watchdog_required=False)
        self.assertEqual(
            environment_snapshot_from_payload(environment_snapshot_to_payload(not_required)),
            not_required,
        )

        required_payload = environment_snapshot_to_payload(_snapshot())
        required_payload["watchdog"] = None
        with self.assertRaises(EnvironmentSnapshotError) as missing:
            environment_snapshot_from_payload(required_payload)
        self.assertEqual(missing.exception.code, "ENVIRONMENT_WATCHDOG_INVALID")

        not_required_payload = environment_snapshot_to_payload(not_required)
        not_required_payload["watchdog_reason"] = None
        with self.assertRaises(EnvironmentSnapshotError) as no_reason:
            environment_snapshot_from_payload(not_required_payload)
        self.assertEqual(no_reason.exception.code, "ENVIRONMENT_WATCHDOG_INVALID")

    def test_manifest_persists_verifies_and_reopens_environment_snapshot(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "environment.sqlite3"
            repository = SqliteRepository(database_path)
            sequence = 0

            def next_id() -> str:
                nonlocal sequence
                sequence += 1
                return new_uuid7(unix_ms=1_728_000_000_000 + sequence, random_bits=sequence)

            project_id = next_id()
            repository.add_project(
                ProjectRecord(
                    id=project_id,
                    name="environment-evidence",
                    owner="operator",
                    timezone="Asia/Seoul",
                )
            )
            runs = RepositoryRunStateService(repository, id_factory=next_id)
            evidence = RepositoryEvidenceService(repository, repository, id_factory=next_id)
            scenario = evidence.save_scenario_version(
                SaveScenarioVersion(
                    project_id=project_id,
                    scenario_id=next_id(),
                    schema_version="1.0",
                    canonical_yaml='schema_version: "1.0"\nid: environment-fixture\n',
                    created_by="operator",
                )
            )
            run = runs.create_run(
                CreateRun(project_id=project_id, scenario_version_id=scenario.id, seed=41)
            )
            run = runs.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.QUEUED,
                    expected_state_version=0,
                    next_state=RunState.CANCELLED,
                    idempotency_key="cancel-before-wire",
                    reason_code="FIXTURE_COMPLETE",
                )
            ).run
            snapshot = _snapshot()
            committed = evidence.commit_run_evidence(
                CommitRunEvidence(
                    run_id=run.id,
                    test_case_id="CASE-EVIDENCE-ENVIRONMENT-SNAPSHOT",
                    parameter_hash=_hash("parameters"),
                    inventory_snapshot={"project_id": project_id},
                    actor="operator",
                    idempotency_key="environment-manifest",
                    environment_snapshot=snapshot,
                )
            )
            payload = json.loads(committed.manifest.manifest_json)
            self.assertEqual(payload["completeness"]["environment_snapshot"], "known")
            self.assertEqual(
                environment_snapshot_from_payload(payload["environment_snapshot"]), snapshot
            )
            self.assertTrue(evidence.verify_manifest(run.id).valid)

            repository.close()
            reopened = SqliteRepository(database_path)
            reopened_evidence = RepositoryEvidenceService(reopened, reopened)
            self.assertEqual(reopened_evidence.get_manifest(run.id), committed.manifest)
            self.assertTrue(reopened_evidence.verify_manifest(run.id).valid)
            reopened.close()

    def test_invalid_hashes_roles_and_required_collections_are_rejected(self) -> None:
        payload = environment_snapshot_to_payload(_snapshot())
        payload["app"]["sbom_sha256"] = "0"  # type: ignore[index]
        with self.assertRaises(EnvironmentSnapshotError) as bad_hash:
            environment_snapshot_from_payload(payload)
        self.assertEqual(bad_hash.exception.code, "ENVIRONMENT_HASH_INVALID")

        payload = environment_snapshot_to_payload(_snapshot())
        payload["workers"][0]["role"] = "engine"  # type: ignore[index]
        with self.assertRaises(EnvironmentSnapshotError) as bad_role:
            environment_snapshot_from_payload(payload)
        self.assertEqual(bad_role.exception.code, "ENVIRONMENT_COMPONENT_ROLE_INVALID")

        payload = environment_snapshot_to_payload(_snapshot())
        payload["duts"] = []
        with self.assertRaises(EnvironmentSnapshotError) as missing_dut:
            environment_snapshot_from_payload(payload)
        self.assertEqual(missing_dut.exception.code, "ENVIRONMENT_VALUE_INVALID")


if __name__ == "__main__":
    unittest.main()
