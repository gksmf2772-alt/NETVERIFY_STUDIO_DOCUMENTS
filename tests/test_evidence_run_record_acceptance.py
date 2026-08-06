from __future__ import annotations

import hashlib
import http.client
import json
import os
import unittest
import zipfile
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from netverify.api import BootstrapTokenAuthority, LocalApiApplication, LocalApiServer
from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
    TransitionRun,
    TransitionStep,
)
from netverify.evidence import (
    CommitRunEvidence,
    ComponentBuild,
    ComponentRole,
    DutSnapshot,
    EnvironmentSnapshot,
    EvidenceBundleError,
    EvidenceCompletenessProfile,
    EvidenceKind,
    EvidenceObservation,
    EvidenceProfileItem,
    EvidenceStatus,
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
    StageRequirement,
    SupplyChainSnapshot,
    VersionedAsset,
    WindowsSnapshot,
    create_evidence_bundle,
    evaluate_completeness,
    verify_evidence_bundle,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


def _hash(marker: str) -> str:
    return hashlib.sha256(marker.encode()).hexdigest()


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_733_000_000_000 + sequence, random_bits=sequence)


class _Clock:
    def __init__(self) -> None:
        self._next = 1_733_000_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


def _component(role: ComponentRole, name: str) -> ComponentBuild:
    return ComponentBuild(
        role=role,
        name=name,
        version="1.0.0",
        build_id=f"{name}-build",
        commit_sha="abc123",
        binary_sha256=_hash(f"{name}-binary"),
        dependency_sha256=_hash(f"{name}-dependencies"),
        sbom_sha256=_hash(f"{name}-sbom"),
    )


def _asset(name: str) -> VersionedAsset:
    return VersionedAsset(name=name, version="1.0", sha256=_hash(name))


def _outcome(name: str) -> OperationOutcome:
    return OperationOutcome(
        status=OperationStatus.SUCCEEDED,
        reason_code=f"{name.upper()}_VERIFIED",
        reason_message=f"{name} completed",
        evidence_sha256=_hash(f"{name}-evidence"),
    )


def _environment() -> EnvironmentSnapshot:
    return EnvironmentSnapshot(
        app=_component(ComponentRole.APP, "app"),
        engine=_component(ComponentRole.ENGINE, "engine"),
        workers=(_component(ComponentRole.WORKER, "worker"),),
        supply_chain=SupplyChainSnapshot(
            vendor_packs=(_asset("vendor-pack"),),
            mibs=(_asset("IF-MIB"),),
            yang_modules=(_asset("ietf-netconf"),),
            dictionaries=(_asset("syslog"),),
            o02_oracles=(_asset("oracle"),),
        ),
        watchdog_required=False,
        watchdog=None,
        watchdog_reason=SnapshotReason(
            code="WATCHDOG_NOT_REQUIRED",
            message="the selected read-only path does not require Watchdog",
        ),
        windows=WindowsSnapshot(
            edition="Windows 11 Enterprise",
            build="10.0.26100",
            locale="ko-KR",
            timezone="Asia/Seoul",
            cpu_model="Fixture CPU",
            cpu_logical_processors=8,
            ram_bytes=17_179_869_184,
            nics=(
                NicSnapshot(
                    name="Lab Ethernet",
                    interface_index=12,
                    driver_name="Fixture Driver",
                    driver_version="1.0",
                    offloads=(NicOffload(name="checksum", enabled=True),),
                    mtu=1500,
                ),
            ),
            routes=(
                RouteSnapshot(
                    destination_prefix="192.0.2.0/24",
                    next_hop="192.0.2.1",
                    interface_index=12,
                    metric=10,
                ),
            ),
            firewall=FirewallSnapshot(
                active_profiles=("Private",),
                rule_count=1,
                policy_sha256=_hash("firewall"),
            ),
            gpo=GpoSnapshot(
                applied_policy_ids=("lab-baseline",),
                snapshot_sha256=_hash("gpo"),
            ),
        ),
        duts=(
            DutSnapshot(
                alias="dut-1",
                vendor="Fixture",
                product="Router",
                release="1.0",
                features=("netconf",),
                serial_alias="serial-alias",
                before_config_sha256=_hash("before"),
                after_config_sha256=_hash("after"),
                oob_result=_outcome("oob"),
                rollback_result=_outcome("rollback"),
            ),
        ),
    )


def _completeness():
    profile = EvidenceCompletenessProfile(
        profile_id="PROFILE.RUN.RECORD.COMPLETE.V1",
        items=(
            EvidenceProfileItem(
                evidence_id="environment",
                kind=EvidenceKind.EVIDENCE,
                requirement=StageRequirement.REQUIRED,
            ),
            EvidenceProfileItem(
                evidence_id="raw-transcript",
                kind=EvidenceKind.RAW_LINKAGE,
                requirement=StageRequirement.REQUIRED,
            ),
            EvidenceProfileItem(
                evidence_id="primary-segment",
                kind=EvidenceKind.SEGMENT_HASH,
                requirement=StageRequirement.REQUIRED,
            ),
        ),
    )
    observations = tuple(
        EvidenceObservation(
            evidence_id=item.evidence_id,
            kind=item.kind,
            status=EvidenceStatus.KNOWN,
            evidence_sha256=_hash(item.evidence_id),
            reason=None,
        )
        for item in profile.items
    )
    return evaluate_completeness(profile, observations, base_state=RunState.PASSED)


def _rewrite_bundle_verdict(content: bytes, verdict_state: str) -> bytes:
    with zipfile.ZipFile(BytesIO(content), "r") as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    verdict = json.loads(files["verdict.json"])
    verdict["verdict"] = verdict_state
    files["verdict.json"] = _canonical_bytes(verdict)
    index = json.loads(files["bundle-index.json"])
    index["verdict"]["sha256"] = hashlib.sha256(files["verdict.json"]).hexdigest()
    index["verdict"]["size_bytes"] = len(files["verdict.json"])
    files["bundle-index.json"] = _canonical_bytes(index)
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, value in sorted(files.items()):
            archive.writestr(name, value)
    return output.getvalue()


class EvidenceRunRecordAcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = TemporaryDirectory()
        self.database_path = Path(self.temporary.name) / "run-record.sqlite3"
        self.ids = _IdSequence()
        self.clock = _Clock()
        self.repository = SqliteRepository(self.database_path)
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="run-record",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        self.runs = RepositoryRunStateService(
            self.repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        self.evidence = RepositoryEvidenceService(
            self.repository,
            self.repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        self.scenario = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version="1.0",
                canonical_yaml='schema_version: "1.0"\nid: run-record\n',
                created_by="operator",
            )
        )

    def tearDown(self) -> None:
        self.repository.close()
        self.temporary.cleanup()

    def _run_to_running(self, label: str):
        run = self.runs.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=self.scenario.id,
                seed=7,
            )
        )
        run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key=f"{label}-preflight",
                reason_code="DEQUEUED",
            )
        ).run
        return self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=1,
                next_state=RunState.RUNNING,
                idempotency_key=f"{label}-running",
                reason_code="PREFLIGHT_PASSED",
            )
        ).run

    def _terminal_step(self, run_id: str, state: StepState):
        label = state.value.lower()
        step = self.runs.create_step(
            CreateStepRun(run_id=run_id, step_key=label, action="fixture.action")
        )
        key_prefix = f"{step.id}-{label}"
        if state in {StepState.SKIPPED, StepState.NOT_APPLICABLE, StepState.CANCELLED}:
            return self.runs.transition_step(
                TransitionStep(
                    step_id=step.id,
                    expected_state=StepState.PENDING,
                    expected_state_version=0,
                    next_state=state,
                    idempotency_key=f"{key_prefix}-terminal",
                    reason_code=f"{state.value}_REASON",
                )
            ).step
        step = self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key=f"{key_prefix}-ready",
                reason_code="DEPENDENCIES_READY",
            )
        ).step
        step = self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=1,
                next_state=StepState.RUNNING,
                idempotency_key=f"{key_prefix}-running",
                reason_code="ACTION_STARTED",
            )
        ).step
        owners: dict[str, object] = {}
        if state is StepState.FAILED:
            owners["outcome_owner"] = "DUT"
        elif state is StepState.INCONCLUSIVE:
            owners["outcome_owner"] = "EVIDENCE"
        elif state is StepState.ERROR:
            owners["outcome_owner"] = "TOOL"
        elif state is StepState.TIMED_OUT:
            owners["timeout_owner"] = "EVIDENCE"
        return self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.RUNNING,
                expected_state_version=2,
                next_state=state,
                idempotency_key=f"{key_prefix}-terminal",
                reason_code=f"{state.value}_REASON",
                **owners,
            )
        ).step

    def test_complete_record_matches_authenticated_api_and_independent_bundle(self) -> None:
        run = self._run_to_running("complete")
        step = self._terminal_step(run.id, StepState.PASSED)
        run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.RUNNING,
                expected_state_version=2,
                next_state=RunState.PASSED,
                idempotency_key="complete-passed",
                reason_code="ASSERTIONS_PASSED",
                cleanup_status="SUCCEEDED",
            )
        ).run
        committed = self.evidence.commit_run_evidence(
            CommitRunEvidence(
                run_id=run.id,
                test_case_id="CASE-EVIDENCE-RUN-RECORD-VERTICAL",
                parameter_hash=_hash("parameters"),
                inventory_snapshot={
                    "project_id": self.project_id,
                    "devices": [{"id": "dut-1", "profile_hash": _hash("profile")}],
                },
                actor="operator",
                idempotency_key="complete-manifest",
                effective_config_snapshot={"mode": "read-only"},
                response_snapshot={"assertion": "matched"},
                action_plan_hash=_hash("action-plan"),
                oracle_hash=_hash("oracle"),
                environment_snapshot=_environment(),
                completeness_verdict=_completeness(),
            )
        )
        manifest_payload = json.loads(committed.manifest.manifest_json)
        self.assertTrue(self.evidence.verify_manifest(run.id).valid)
        self.assertEqual(
            manifest_payload["inputs"]["test_case_id"], "CASE-EVIDENCE-RUN-RECORD-VERTICAL"
        )
        self.assertEqual(manifest_payload["inputs"]["actor"], "operator")
        self.assertEqual(manifest_payload["scenario"]["sha256"], self.scenario.sha256)
        self.assertEqual(manifest_payload["run"]["state"], "PASSED")
        self.assertEqual(manifest_payload["run"]["terminal_reason_code"], "ASSERTIONS_PASSED")
        self.assertEqual(manifest_payload["run"]["state_version"], 3)
        self.assertEqual(manifest_payload["steps"][0]["state"], "PASSED")
        self.assertEqual(manifest_payload["steps"][0]["reason_code"], "PASSED_REASON")
        self.assertEqual(manifest_payload["steps"][0]["state_version"], 3)
        self.assertEqual(manifest_payload["completeness"]["environment_snapshot"], "known")
        self.assertEqual(manifest_payload["completeness"]["completeness_verdict"], "known")

        auth = BootstrapTokenAuthority(
            clock_ns=self.clock,
            token_factory=lambda: "run-record-token-" + "x" * 32,
        )
        credential = auth.issue(process_id=os.getpid(), ttl_seconds=60)
        server = LocalApiServer(
            LocalApiApplication(
                auth=auth,
                inventory=RepositoryProjectDeviceService(self.repository, id_factory=self.ids),
                runs=self.runs,
                evidence=self.evidence,
                clock_ns=self.clock,
            )
        ).start()
        headers = {
            "Authorization": f"Bearer {credential.token}",
            "X-NetVerify-Process-ID": str(credential.process_id),
        }

        def request(target: str) -> tuple[int, dict[str, Any]]:
            host, port = server.address
            connection = http.client.HTTPConnection(host, port, timeout=5)
            try:
                connection.request("GET", target, headers=headers)
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        try:
            run_status, run_body = request(f"/v1/runs/{run.id}")
            step_status, step_body = request(f"/v1/steps/{step.id}")
            manifest_status, manifest_body = request(f"/v1/runs/{run.id}/manifest")
            verify_status, verify_body = request(f"/v1/runs/{run.id}/evidence-verification")
        finally:
            server.close()
        self.assertEqual(
            (run_status, step_status, manifest_status, verify_status), (200, 200, 200, 200)
        )
        self.assertEqual(run_body["run"], manifest_payload["run"])
        self.assertEqual(step_body["step"], manifest_payload["steps"][0])
        self.assertEqual(manifest_body["manifest"]["manifest"], manifest_payload)
        self.assertTrue(verify_body["verification"]["valid"])

        bundle = create_evidence_bundle(
            manifest=committed.manifest,
            verdict={"run_id": run.id, "verdict": run.state},
            artifacts=(),
        )
        self.assertTrue(verify_evidence_bundle(bundle.content, expected_run_id=run.id).valid)
        with zipfile.ZipFile(BytesIO(bundle.content), "r") as archive:
            self.assertEqual(json.loads(archive.read("manifest.json")), manifest_payload)
            self.assertEqual(
                json.loads(archive.read("verdict.json")),
                {"run_id": run.id, "verdict": "PASSED"},
            )
        with self.assertRaises(EvidenceBundleError) as mismatch:
            create_evidence_bundle(
                manifest=committed.manifest,
                verdict={"run_id": run.id, "verdict": "FAILED"},
                artifacts=(),
            )
        self.assertEqual(mismatch.exception.code, "VERDICT_RUN_STATE_MISMATCH")
        tampered = verify_evidence_bundle(
            _rewrite_bundle_verdict(bundle.content, "FAILED"),
            expected_run_id=run.id,
        )
        self.assertFalse(tampered.valid)
        self.assertIn("VERDICT_RUN_STATE_MISMATCH", tampered.issues)

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        reopened_evidence = RepositoryEvidenceService(reopened, reopened)
        self.assertEqual(reopened_evidence.get_manifest(run.id), committed.manifest)
        self.assertTrue(reopened_evidence.verify_manifest(run.id).valid)
        reopened.close()

    def test_all_persisted_run_and_step_states_are_distinct_manifest_records(self) -> None:
        run_terminal = {
            RunState.PASSED,
            RunState.FAILED,
            RunState.INCONCLUSIVE,
            RunState.ERROR,
            RunState.CANCELLED,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        }
        step_terminal = {
            StepState.PASSED,
            StepState.FAILED,
            StepState.INCONCLUSIVE,
            StepState.ERROR,
            StepState.TIMED_OUT,
            StepState.SKIPPED,
            StepState.NOT_APPLICABLE,
            StepState.CANCELLED,
        }
        self.assertEqual(
            set(RunState),
            run_terminal
            | {
                RunState.QUEUED,
                RunState.PREFLIGHT,
                RunState.AWAITING_APPROVAL,
                RunState.RUNNING,
                RunState.CANCELLING,
            },
        )
        self.assertEqual(
            set(StepState),
            step_terminal | {StepState.PENDING, StepState.READY, StepState.RUNNING},
        )
        self.assertNotIn("PAUSED", {state.value for state in RunState})
        self.assertNotIn("RECOVERING", {state.value for state in RunState})

        for terminal in sorted(run_terminal, key=lambda state: state.value):
            label = f"run-{terminal.value.lower()}"
            if terminal in {RunState.CANCELLED, RunState.ERROR, RunState.ABORTED_ENGINE_CRASH}:
                run = self.runs.create_run(CreateRun(self.project_id, self.scenario.id, seed=11))
                expected = RunState.QUEUED
                version = 0
            else:
                run = self._run_to_running(label)
                expected = RunState.RUNNING
                version = 2
            run = self.runs.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=expected,
                    expected_state_version=version,
                    next_state=terminal,
                    idempotency_key=f"{label}-terminal",
                    reason_code=f"{terminal.value}_REASON",
                    cleanup_status="SUCCEEDED" if terminal is RunState.PASSED else None,
                )
            ).run
            manifest = self.evidence.commit_run_evidence(
                CommitRunEvidence(
                    run_id=run.id,
                    test_case_id=f"CASE-{terminal.value}",
                    parameter_hash=_hash(label),
                    inventory_snapshot={"project_id": self.project_id},
                    actor="operator",
                    idempotency_key=f"{label}-manifest",
                )
            ).manifest
            payload = json.loads(manifest.manifest_json)
            self.assertEqual(payload["run"]["state"], terminal.value)
            self.assertEqual(payload["run"]["terminal_reason_code"], f"{terminal.value}_REASON")
            self.assertEqual(payload["run"]["state_version"], version + 1)

        compatible_run_state = {
            StepState.PASSED: RunState.PASSED,
            StepState.FAILED: RunState.FAILED,
            StepState.INCONCLUSIVE: RunState.INCONCLUSIVE,
            StepState.ERROR: RunState.ERROR,
            StepState.TIMED_OUT: RunState.ERROR,
            StepState.SKIPPED: RunState.ABORTED,
            StepState.NOT_APPLICABLE: RunState.ABORTED,
            StepState.CANCELLED: RunState.CANCELLED,
        }
        for terminal in sorted(step_terminal, key=lambda state: state.value):
            label = f"record-{terminal.value.lower()}"
            run = self.runs.create_run(CreateRun(self.project_id, self.scenario.id, seed=13))
            step = self._terminal_step(run.id, terminal)
            run_terminal_state = compatible_run_state[terminal]
            if run_terminal_state in {RunState.CANCELLED, RunState.ERROR}:
                if terminal is StepState.ERROR or terminal is StepState.TIMED_OUT:
                    run = self.runs.transition_run(
                        TransitionRun(
                            run.id,
                            RunState.QUEUED,
                            0,
                            RunState.PREFLIGHT,
                            f"{label}-preflight",
                            "DEQUEUED",
                        )
                    ).run
                    run = self.runs.transition_run(
                        TransitionRun(
                            run.id,
                            RunState.PREFLIGHT,
                            1,
                            RunState.RUNNING,
                            f"{label}-running",
                            "PREFLIGHT_PASSED",
                        )
                    ).run
                    expected_run_state = RunState.RUNNING
                    expected_run_version = 2
                else:
                    expected_run_state = RunState.QUEUED
                    expected_run_version = 0
            else:
                run = self.runs.transition_run(
                    TransitionRun(
                        run.id,
                        RunState.QUEUED,
                        0,
                        RunState.PREFLIGHT,
                        f"{label}-preflight",
                        "DEQUEUED",
                    )
                ).run
                if run_terminal_state is RunState.ABORTED:
                    expected_run_state = RunState.PREFLIGHT
                    expected_run_version = 1
                else:
                    run = self.runs.transition_run(
                        TransitionRun(
                            run.id,
                            RunState.PREFLIGHT,
                            1,
                            RunState.RUNNING,
                            f"{label}-running",
                            "PREFLIGHT_PASSED",
                        )
                    ).run
                    expected_run_state = RunState.RUNNING
                    expected_run_version = 2
            run = self.runs.transition_run(
                TransitionRun(
                    run.id,
                    expected_run_state,
                    expected_run_version,
                    run_terminal_state,
                    f"{label}-run-terminal",
                    f"{run_terminal_state.value}_REASON",
                    cleanup_status=("SUCCEEDED" if run_terminal_state is RunState.PASSED else None),
                )
            ).run
            payload = json.loads(
                self.evidence.commit_run_evidence(
                    CommitRunEvidence(
                        run_id=run.id,
                        test_case_id=f"CASE-STEP-{terminal.value}",
                        parameter_hash=_hash(label),
                        inventory_snapshot={"project_id": self.project_id},
                        actor="operator",
                        idempotency_key=f"{label}-manifest",
                    )
                ).manifest.manifest_json
            )
            self.assertEqual(payload["steps"][0]["state"], terminal.value)
            self.assertEqual(payload["steps"][0]["reason_code"], f"{terminal.value}_REASON")
            self.assertEqual(payload["steps"][0]["state_version"], step.state_version)


if __name__ == "__main__":
    unittest.main()
