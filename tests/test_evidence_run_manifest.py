from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    RepositoryRunStateService,
    TransitionRun,
    TransitionStep,
)
from netverify.evidence import (
    CommitRunEvidence,
    EvidenceService,
    EvidenceServiceError,
    RepositoryEvidenceService,
    SaveScenarioVersion,
)
from netverify.storage import (
    EvidenceManifestRecord,
    ProjectRecord,
    RepositoryError,
    ScenarioVersionRecord,
    SqliteRepository,
    new_uuid7,
)


class _IdSequence:
    def __init__(self, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_600_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._next = 1_720_600_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


class EvidenceRunManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name) / "evidence.sqlite3"
        self.ids = _IdSequence()
        self.clock = _Clock()
        self.repository = SqliteRepository(self.database_path)
        self.project_id = self.ids()
        self.scenario_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="evidence",
                owner="operator",
                timezone="UTC",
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
        self.assertIsInstance(self.evidence, EvidenceService)

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def _scenario(self):
        return self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.scenario_id,
                schema_version="1.0",
                canonical_yaml='schema_version: "1.0"\nid: evidence-fixture\n',
                created_by="operator",
            )
        )

    def _terminal_run(self):
        scenario = self._scenario()
        run = self.runs.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                seed=42,
            )
        )
        step = self.runs.create_step(
            CreateStepRun(
                run_id=run.id,
                step_key="assert-result",
                action="assert.equals",
            )
        )
        step = self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key="step-ready",
                reason_code="DEPENDENCIES_READY",
            )
        ).step
        step = self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=1,
                next_state=StepState.RUNNING,
                idempotency_key="step-running",
                reason_code="ACTION_STARTED",
            )
        ).step
        step = self.runs.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.RUNNING,
                expected_state_version=2,
                next_state=StepState.PASSED,
                idempotency_key="step-passed",
                reason_code="ASSERTION_MATCHED",
            )
        ).step
        run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key="run-preflight",
                reason_code="DEQUEUED",
            )
        ).run
        run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=1,
                next_state=RunState.RUNNING,
                idempotency_key="run-running",
                reason_code="PREFLIGHT_PASSED",
            )
        ).run
        run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.RUNNING,
                expected_state_version=2,
                next_state=RunState.PASSED,
                idempotency_key="run-passed",
                reason_code="ASSERTIONS_PASSED",
                cleanup_status="SUCCEEDED",
            )
        ).run
        return scenario, run, step

    def test_manifest_is_immutable_idempotent_and_survives_reopen(self) -> None:
        scenario, run, step = self._terminal_run()
        parameter_hash = hashlib.sha256(b'{"marker":"fixture"}').hexdigest()
        command = CommitRunEvidence(
            run_id=run.id,
            test_case_id="CASE-EVIDENCE-RUN-RECORD",
            parameter_hash=parameter_hash,
            inventory_snapshot={
                "devices": [{"id": "fixture-device", "profile_hash": "a" * 64}],
                "project_id": self.project_id,
            },
            actor="operator",
            idempotency_key="manifest-commit",
        )

        committed = self.evidence.commit_run_evidence(command)
        replayed = self.evidence.commit_run_evidence(command)
        verification = self.evidence.verify_manifest(run.id)
        payload = json.loads(committed.manifest.manifest_json)

        self.assertFalse(committed.replayed)
        self.assertTrue(replayed.replayed)
        self.assertEqual(replayed.manifest, committed.manifest)
        self.assertTrue(verification.valid)
        self.assertEqual(verification.issues, ())
        self.assertEqual(payload["run"]["id"], run.id)
        self.assertEqual(payload["run"]["state"], "PASSED")
        self.assertEqual(payload["steps"][0]["id"], step.id)
        self.assertEqual(payload["scenario"]["id"], scenario.id)
        self.assertEqual(payload["scenario"]["sha256"], scenario.sha256)
        self.assertEqual(payload["inputs"]["parameter_hash"], parameter_hash)
        self.assertEqual(payload["inputs"]["actor"], "operator")
        self.assertEqual(
            committed.manifest.manifest_sha256,
            hashlib.sha256(committed.manifest.manifest_json.encode()).hexdigest(),
        )

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        reopened_evidence = RepositoryEvidenceService(reopened, reopened)
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertEqual(
            reopened.get_scenario_version(scenario.id),
            scenario,
        )
        self.assertEqual(
            reopened_evidence.get_manifest(run.id),
            committed.manifest,
        )
        self.assertTrue(reopened_evidence.verify_manifest(run.id).valid)
        reopened.close()

    def test_manifest_requires_terminal_run_steps_and_stored_scenario(self) -> None:
        scenario = self._scenario()
        run = self.runs.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                seed=7,
            )
        )
        command = CommitRunEvidence(
            run_id=run.id,
            test_case_id="CASE-NONTERMINAL",
            parameter_hash="b" * 64,
            inventory_snapshot={"project_id": self.project_id},
            actor="operator",
            idempotency_key="nonterminal",
        )

        with self.assertRaises(EvidenceServiceError) as nonterminal:
            self.evidence.commit_run_evidence(command)

        self.assertEqual(nonterminal.exception.code, "RUN_NOT_TERMINAL")
        self.assertIsNone(self.repository.get_evidence_manifest(run.id))

        missing_scenario_run = self.runs.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=self.ids(),
                seed=8,
            )
        )
        missing_scenario_run = self.runs.transition_run(
            TransitionRun(
                run_id=missing_scenario_run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.CANCELLED,
                idempotency_key="cancel-missing-scenario",
                reason_code="USER_CANCELLED_BEFORE_PREFLIGHT",
            )
        ).run
        with self.assertRaises(EvidenceServiceError) as missing:
            self.evidence.commit_run_evidence(
                CommitRunEvidence(
                    run_id=missing_scenario_run.id,
                    test_case_id="CASE-MISSING-SCENARIO",
                    parameter_hash="c" * 64,
                    inventory_snapshot={"project_id": self.project_id},
                    actor="operator",
                    idempotency_key="missing-scenario",
                )
            )
        self.assertEqual(missing.exception.code, "SCENARIO_VERSION_NOT_FOUND")

    def test_manifest_commit_key_cannot_be_reused_for_different_context(self) -> None:
        _, run, _ = self._terminal_run()
        first = CommitRunEvidence(
            run_id=run.id,
            test_case_id="CASE-FIRST",
            parameter_hash="d" * 64,
            inventory_snapshot={"project_id": self.project_id},
            actor="operator",
            idempotency_key="manifest-key",
        )
        self.evidence.commit_run_evidence(first)

        with self.assertRaises(EvidenceServiceError) as changed:
            self.evidence.commit_run_evidence(
                CommitRunEvidence(
                    run_id=run.id,
                    test_case_id="CASE-CHANGED",
                    parameter_hash="d" * 64,
                    inventory_snapshot={"project_id": self.project_id},
                    actor="operator",
                    idempotency_key="manifest-key",
                )
            )

        self.assertEqual(changed.exception.code, "EVIDENCE_IDEMPOTENCY_CONFLICT")

    def test_repository_rejects_mismatched_exact_hashes_and_orphan_manifest(self) -> None:
        scenario_source = 'schema_version: "1.0"\n'
        with self.assertRaises(RepositoryError) as hash_mismatch:
            self.repository.add_scenario_version(
                ScenarioVersionRecord(
                    id=self.ids(),
                    project_id=self.project_id,
                    scenario_id=self.scenario_id,
                    schema_version="1.0",
                    content_yaml=scenario_source,
                    sha256="0" * 64,
                    created_by="operator",
                    created_at_ns=self.clock(),
                )
            )
        self.assertEqual(hash_mismatch.exception.code, "REPOSITORY_HASH_MISMATCH")

        manifest_json = '{"schema_version":"evidence-manifest/v1"}'
        with self.assertRaises(RepositoryError) as orphan:
            self.repository.add_evidence_manifest(
                EvidenceManifestRecord(
                    id=self.ids(),
                    run_id=self.ids(),
                    schema_version=1,
                    generation=1,
                    manifest_json=manifest_json,
                    manifest_sha256=hashlib.sha256(manifest_json.encode()).hexdigest(),
                    committed_at_ns=self.clock(),
                )
            )
        self.assertEqual(orphan.exception.code, "REPOSITORY_REFERENCE_INVALID")


if __name__ == "__main__":
    unittest.main()
