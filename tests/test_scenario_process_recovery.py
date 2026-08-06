from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState
from netverify.engine import (
    CreateRun,
    PlanRecoveryAction,
    RecoveryInspection,
    RepositoryRunStateService,
    ScenarioRecoveryCoordinator,
    TransitionRun,
    WindowsJobProcess,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "scenario_recovery_worker.py"
_SEGMENT_HASH = hashlib.sha256(b"netverify-complete-segment-v1\n").hexdigest()
_ARTIFACT_HASH = hashlib.sha256(b"netverify-complete-artifact-v1\n").hexdigest()


class _Ids:
    def __init__(self) -> None:
        self.value = 0

    def __call__(self) -> str:
        self.value += 1
        return new_uuid7(
            unix_ms=1_731_000_000_000 + self.value,
            random_bits=self.value,
        )


class _Clock:
    def __init__(self) -> None:
        self.value = 1_731_000_000_000_000_000

    def __call__(self) -> int:
        self.value += 1
        return self.value


class _ConvergedFileAdapter:
    def __init__(self, effect_path: Path) -> None:
        self.effect_path = effect_path
        self.execute_calls = 0

    async def inspect(self, request):
        converged = self.effect_path.exists()
        return RecoveryInspection(
            status="CONVERGED" if converged else "NEEDS_ACTION",
            residual_resources=() if converged else ({"target": request.target},),
            details={"effect_exists": converged},
        )

    async def execute(self, request):
        self.execute_calls += 1
        raise AssertionError("converged recovery action must not be resent")


class _CompletedArtifactFlush:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.calls = 0

    async def __call__(self, run_id: str) -> None:
        self.calls += 1
        self._assert_hash("segment.complete", _SEGMENT_HASH)
        self._assert_hash("artifact.complete", _ARTIFACT_HASH)

    def _assert_hash(self, name: str, expected: str) -> None:
        actual = hashlib.sha256((self.directory / name).read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError("completed recovery output changed")


@unittest.skipUnless(os.name == "nt", "Windows Job Object acceptance requires Windows")
class ScenarioProcessRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.base = Path(self.temp.name).resolve()
        self.database_path = self.base / "process-recovery.sqlite3"
        self.ids = _Ids()
        self.clock = _Clock()
        self.project_id = self.ids()
        self.scenario_version_id = self.ids()
        self.repository, self.states = self._open()

    def tearDown(self) -> None:
        self.repository.close()
        self.temp.cleanup()

    def _open(self):
        repository = SqliteRepository(self.database_path)
        if repository.get_project(self.project_id) is None:
            repository.add_project(
                ProjectRecord(
                    id=self.project_id,
                    name="process-recovery",
                    owner="operator",
                    timezone="UTC",
                )
            )
        states = RepositoryRunStateService(
            repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        return repository, states

    def _create_run(self, state: RunState):
        run = self.states.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=self.scenario_version_id,
                seed=91,
            )
        )
        if state is RunState.QUEUED:
            return run
        run = self._transition(run, RunState.PREFLIGHT, "DEQUEUED")
        if state is RunState.PREFLIGHT:
            return run
        if state is RunState.AWAITING_APPROVAL:
            return self._transition(run, RunState.AWAITING_APPROVAL, "APPROVAL_REQUIRED")
        run = self._transition(run, RunState.RUNNING, "PREFLIGHT_PASSED")
        if state is RunState.CANCELLING:
            return self._transition(run, RunState.CANCELLING, "USER_CANCELLED")
        return run

    def _transition(self, run, state: RunState, reason: str):
        return self.states.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState(run.state),
                expected_state_version=run.state_version,
                next_state=state,
                idempotency_key=f"{run.id}:{state.value.lower()}",
                reason_code=reason,
            )
        ).run

    async def _kill_worker(self, run_id: str, mode: str, label: str):
        directory = self.base / label
        directory.mkdir()
        paths = {
            "start": directory / "start",
            "ready": directory / "ready.json",
            "descendant": directory / "descendant.pid",
            "effect": directory / "effect",
            "artifacts": directory / "artifacts",
        }
        command = [
            sys.executable,
            str(_WORKER),
            "--database",
            str(self.database_path),
            "--mode",
            mode,
            "--run-id",
            run_id,
            "--start",
            str(paths["start"]),
            "--ready",
            str(paths["ready"]),
            "--descendant",
            str(paths["descendant"]),
            "--effect",
            str(paths["effect"]),
            "--artifact-dir",
            str(paths["artifacts"]),
        ]
        process = await asyncio.to_thread(WindowsJobProcess.launch, command, cwd=_ROOT)
        try:
            paths["start"].touch()
            payload = await self._read_ready(paths["ready"])
            descendant_pid = int(payload["descendant_pid"])
            process.record_descendant(descendant_pid)
            evidence = await asyncio.to_thread(process.terminate, timeout=10)
        except BaseException:
            process.close()
            raise
        self.assertTrue(evidence.clean)
        self.assertEqual(evidence.active_processes, 0)
        self.assertEqual(evidence.live_descendant_pids, ())
        self.assertEqual(evidence.descendant_pids, (descendant_pid,))
        self.assertGreaterEqual(evidence.descendant_count, 1)
        return payload, paths, evidence

    async def _read_ready(self, path: Path) -> dict[str, object]:
        for _ in range(1000):
            if path.exists():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    return payload
            await asyncio.sleep(0.01)
        self.fail(f"worker readiness timed out: {path}")

    async def test_actual_kill_in_each_nonterminal_state_recovers_with_zero_descendants(
        self,
    ) -> None:
        for state in (
            RunState.QUEUED,
            RunState.PREFLIGHT,
            RunState.AWAITING_APPROVAL,
            RunState.RUNNING,
            RunState.CANCELLING,
        ):
            with self.subTest(state=state.value):
                run = self._create_run(state)
                self.repository.close()
                await self._kill_worker(run.id, "idle", f"state-{state.value.lower()}")
                self.repository, self.states = self._open()
                result = await ScenarioRecoveryCoordinator(
                    self.repository,
                    adapters={},
                    id_factory=self.ids,
                    clock_ns=self.clock,
                ).recover_run(run.id)
                self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
                self.assertEqual(result.run.terminal_reason_code, "ENGINE_ROOT_JOB_CRASH")
                self.assertEqual(result.run.cleanup_status, "SUCCEEDED")

    async def test_cancel_each_nonterminal_state_uses_required_transition_path(self) -> None:
        for state in (
            RunState.QUEUED,
            RunState.PREFLIGHT,
            RunState.AWAITING_APPROVAL,
            RunState.RUNNING,
            RunState.CANCELLING,
        ):
            with self.subTest(state=state.value):
                run = self._create_run(state)
                result = await ScenarioRecoveryCoordinator(
                    self.repository,
                    states=self.states,
                    adapters={},
                    id_factory=self.ids,
                    clock_ns=self.clock,
                ).cancel_run(run.id)
                expected_increment = 2 if state is RunState.RUNNING else 1
                self.assertEqual(result.run.state, RunState.CANCELLED.value)
                self.assertEqual(result.run.terminal_reason_code, "USER_CANCELLED")
                self.assertEqual(result.run.cleanup_status, "SUCCEEDED")
                self.assertEqual(
                    result.run.state_version,
                    run.state_version + expected_increment,
                )

    async def test_kill_during_cleanup_uses_postcondition_without_resend(self) -> None:
        run = self._create_run(RunState.RUNNING)
        action = ScenarioRecoveryCoordinator(
            self.repository,
            adapters={},
            id_factory=self.ids,
            clock_ns=self.clock,
        ).plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="process-kill-stop",
                action="fixture.stop",
                target="listener-process",
            )
        )
        self.repository.close()
        payload, paths, _ = await self._kill_worker(run.id, "cleanup", "cleanup-kill")
        self.assertEqual(payload["phase"], "cleanup_execute")
        self.repository, self.states = self._open()
        interrupted = self.repository.list_recovery_actions(run.id)[0]
        self.assertEqual(interrupted.id, action.id)
        self.assertEqual(interrupted.state, "EXECUTING")
        self.assertEqual(interrupted.attempt_count, 1)

        adapter = _ConvergedFileAdapter(paths["effect"])
        result = await ScenarioRecoveryCoordinator(
            self.repository,
            adapters={"fixture.stop": adapter},
            id_factory=self.ids,
            clock_ns=self.clock,
        ).recover_run(run.id)

        self.assertEqual(adapter.execute_calls, 0)
        self.assertEqual(result.actions[0].state, "SUCCEEDED")
        self.assertEqual(result.actions[0].attempt_count, 1)
        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")

    async def test_kill_during_flush_preserves_completed_segment_and_artifact_hashes(
        self,
    ) -> None:
        run = self._create_run(RunState.RUNNING)
        self.repository.close()
        payload, paths, _ = await self._kill_worker(run.id, "flush", "flush-kill")
        self.assertEqual(payload["phase"], "flush_complete")
        self.assertEqual(payload["segment_hash"], _SEGMENT_HASH)
        self.assertEqual(payload["artifact_hash"], _ARTIFACT_HASH)
        before = {
            name: hashlib.sha256((paths["artifacts"] / name).read_bytes()).hexdigest()
            for name in ("segment.complete", "artifact.complete")
        }

        self.repository, self.states = self._open()
        flush = _CompletedArtifactFlush(paths["artifacts"])
        result = await ScenarioRecoveryCoordinator(
            self.repository,
            adapters={},
            flush=flush,
            id_factory=self.ids,
            clock_ns=self.clock,
        ).recover_run(run.id)
        after = {
            name: hashlib.sha256((paths["artifacts"] / name).read_bytes()).hexdigest()
            for name in ("segment.complete", "artifact.complete")
        }

        self.assertEqual(flush.calls, 1)
        self.assertEqual(before, after)
        self.assertEqual(before["segment.complete"], _SEGMENT_HASH)
        self.assertEqual(before["artifact.complete"], _ARTIFACT_HASH)
        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")


if __name__ == "__main__":
    unittest.main()
