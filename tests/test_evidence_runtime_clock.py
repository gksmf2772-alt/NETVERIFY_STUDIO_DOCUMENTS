from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState
from netverify.engine import CreateRun, RepositoryRunStateService, TransitionRun
from netverify.evidence import (
    CommitRunEvidence,
    RepositoryEvidenceService,
    RuntimeClockError,
    RuntimeClockEvidence,
    RuntimeClockIdentity,
    RuntimeTick,
    SaveScenarioVersion,
    compare_runtime_ticks,
    runtime_clock_from_payload,
    runtime_clock_to_payload,
    start_runtime_clock,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        value = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_721_000_000_000 + value, random_bits=value)


class _Ticks:
    def __init__(self, *values: int) -> None:
        self._values = iter(values)

    def __call__(self) -> int:
        return next(self._values)


def _identity(*, epoch: str = "epoch-1") -> RuntimeClockIdentity:
    return RuntimeClockIdentity(
        engine_instance_id="engine-instance-1",
        boot_id="windows-boot-42",
        worker_generation=3,
        wall_clock_source="windows.precise-system-time",
        wall_clock_offset_ns=-1_250,
        monotonic_source="windows.query-performance-counter",
        monotonic_epoch_id=epoch,
    )


class RuntimeClockContractTests(unittest.TestCase):
    def test_capture_payload_and_same_epoch_comparison_are_exact(self) -> None:
        capture = start_runtime_clock(_identity(), tick_source=_Ticks(10_000, 10_900))

        evidence = capture.finish()
        payload = runtime_clock_to_payload(evidence)

        self.assertEqual(evidence.duration_ns, 900)
        self.assertEqual(compare_runtime_ticks(evidence.start_tick, evidence.end_tick), -1)
        self.assertEqual(compare_runtime_ticks(evidence.end_tick, evidence.end_tick), 0)
        self.assertEqual(runtime_clock_from_payload(payload), evidence)
        self.assertEqual(
            payload,
            {
                "boot_id": "windows-boot-42",
                "end_tick_ns": 10_900,
                "engine_instance_id": "engine-instance-1",
                "monotonic_epoch_id": "epoch-1",
                "monotonic_source": "windows.query-performance-counter",
                "start_tick_ns": 10_000,
                "wall_clock_offset_ns": -1_250,
                "wall_clock_source": "windows.precise-system-time",
                "worker_generation": 3,
            },
        )

    def test_different_monotonic_epochs_cannot_be_compared_directly(self) -> None:
        with self.assertRaises(RuntimeClockError) as raised:
            compare_runtime_ticks(RuntimeTick("epoch-1", 50), RuntimeTick("epoch-2", 40))

        self.assertEqual(raised.exception.code, "CLOCK_EPOCH_MISMATCH")

    def test_mutated_or_incomplete_clock_payload_is_rejected(self) -> None:
        valid = runtime_clock_to_payload(RuntimeClockEvidence(_identity(), 10, 20))
        mutations = (
            {key: value for key, value in valid.items() if key != "boot_id"},
            {**valid, "worker_generation": -1},
            {**valid, "end_tick_ns": 9},
            {**valid, "monotonic_epoch_id": ""},
            {**valid, "unexpected": "field"},
        )

        for payload in mutations:
            with self.subTest(payload=payload):
                with self.assertRaises(RuntimeClockError):
                    runtime_clock_from_payload(payload)

    def test_manifest_persists_runtime_clock_and_survives_reopen(self) -> None:
        with TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "runtime-clock.sqlite3"
            ids = _IdSequence()
            repository = SqliteRepository(database_path)
            project_id = ids()
            repository.add_project(
                ProjectRecord(
                    id=project_id,
                    name="runtime clock",
                    owner="operator",
                    timezone="UTC",
                )
            )
            runs = RepositoryRunStateService(repository, id_factory=ids)
            evidence_service = RepositoryEvidenceService(repository, repository, id_factory=ids)
            scenario = evidence_service.save_scenario_version(
                SaveScenarioVersion(
                    project_id=project_id,
                    scenario_id=ids(),
                    schema_version="1.0",
                    canonical_yaml='schema_version: "1.0"\nid: runtime-clock\n',
                    created_by="operator",
                )
            )
            run = runs.create_run(
                CreateRun(
                    project_id=project_id,
                    scenario_version_id=scenario.id,
                    seed=7,
                )
            )
            run = runs.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.QUEUED,
                    expected_state_version=0,
                    next_state=RunState.CANCELLED,
                    idempotency_key="cancel-before-start",
                    reason_code="USER_CANCELLED_BEFORE_PREFLIGHT",
                )
            ).run
            runtime_clock = RuntimeClockEvidence(_identity(), 2_000, 2_750)

            committed = evidence_service.commit_run_evidence(
                CommitRunEvidence(
                    run_id=run.id,
                    test_case_id="CASE-EVIDENCE-RUNTIME-CLOCK",
                    parameter_hash="a" * 64,
                    inventory_snapshot={"project_id": project_id},
                    actor="operator",
                    idempotency_key="runtime-clock-manifest",
                    runtime_clock=runtime_clock,
                )
            )
            payload = json.loads(committed.manifest.manifest_json)

            self.assertEqual(payload["runtime_clock"], runtime_clock_to_payload(runtime_clock))
            self.assertEqual(payload["completeness"]["runtime_clock"], "known")
            self.assertTrue(evidence_service.verify_manifest(run.id).valid)
            repository.close()

            reopened = SqliteRepository(database_path)
            reopened_service = RepositoryEvidenceService(reopened, reopened)
            stored = reopened_service.get_manifest(run.id)
            self.assertIsNotNone(stored)
            self.assertEqual(
                runtime_clock_from_payload(json.loads(stored.manifest_json)["runtime_clock"]),
                runtime_clock,
            )
            self.assertTrue(reopened_service.verify_manifest(run.id).valid)
            reopened.close()


if __name__ == "__main__":
    unittest.main()
