from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    RepositoryRunStateService,
    RunStateService,
    RunStateServiceError,
    TransitionRun,
    TransitionStep,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_200_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._next = 1_720_200_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


class RunStateServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "netverify.sqlite3"
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.scenario_version_id = self.ids()

    def tearDown(self) -> None:
        self._temporary_directory.cleanup()

    def _open(self) -> tuple[SqliteRepository, RepositoryRunStateService]:
        repository = SqliteRepository(self.database_path)
        if repository.get_project(self.project_id) is None:
            repository.add_project(
                ProjectRecord(
                    id=self.project_id,
                    name="state-test",
                    owner="operator",
                    timezone="Asia/Seoul",
                )
            )
        service = RepositoryRunStateService(
            repository,
            id_factory=self.ids,
            clock_ns=_Clock(),
        )
        self.assertIsInstance(service, RunStateService)
        return repository, service

    def _create_run(self, service: RepositoryRunStateService):
        return service.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=self.scenario_version_id,
                seed=42,
            )
        )

    def test_run_happy_path_is_versioned_and_survives_reopen(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)

        preflight = service.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key="run-preflight",
                reason_code="DEQUEUED",
            )
        ).run
        running = service.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=1,
                next_state=RunState.RUNNING,
                idempotency_key="run-start",
                reason_code="PREFLIGHT_PASSED",
            )
        ).run
        passed = service.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.RUNNING,
                expected_state_version=2,
                next_state=RunState.PASSED,
                idempotency_key="run-pass",
                reason_code="ASSERTIONS_PASSED",
                cleanup_status="SUCCEEDED",
            )
        ).run

        self.assertEqual(preflight.state_version, 1)
        self.assertEqual(running.state, RunState.RUNNING.value)
        self.assertIsNotNone(running.started_at_ns)
        self.assertEqual(passed.state, RunState.PASSED.value)
        self.assertEqual(passed.state_version, 3)
        self.assertEqual(passed.terminal_reason_code, "ASSERTIONS_PASSED")
        self.assertIsNotNone(passed.ended_at_ns)
        repository.close()

        reopened, reopened_service = self._open()
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertEqual(reopened_service.get_run(run.id), passed)
        self.assertEqual(reopened_service.list_runs(self.project_id), (passed,))
        reopened.close()

    def test_run_transition_is_idempotent_and_key_reuse_is_rejected(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        command = TransitionRun(
            run_id=run.id,
            expected_state=RunState.QUEUED,
            expected_state_version=0,
            next_state=RunState.PREFLIGHT,
            idempotency_key="same-command",
            reason_code="DEQUEUED",
        )

        first = service.transition_run(command)
        replay = service.transition_run(command)

        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.run, first.run)
        with self.assertRaises(RunStateServiceError) as reused:
            service.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.QUEUED,
                    expected_state_version=0,
                    next_state=RunState.PREFLIGHT,
                    idempotency_key="same-command",
                    reason_code="DIFFERENT_REASON",
                )
            )
        self.assertEqual(reused.exception.code, "IDEMPOTENCY_KEY_REUSED")
        self.assertEqual(service.get_run(run.id), first.run)
        repository.close()

        reopened, reopened_service = self._open()
        durable_replay = reopened_service.transition_run(command)
        self.assertTrue(durable_replay.replayed)
        self.assertEqual(durable_replay.run, first.run)
        reopened.close()

    def test_stale_and_invalid_run_transitions_do_not_mutate_state(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        current = service.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key="preflight",
                reason_code="DEQUEUED",
            )
        ).run

        with self.assertRaises(RunStateServiceError) as stale:
            service.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.PREFLIGHT,
                    expected_state_version=0,
                    next_state=RunState.RUNNING,
                    idempotency_key="stale",
                    reason_code="PREFLIGHT_PASSED",
                )
            )
        self.assertEqual(stale.exception.code, "VERSION_CONFLICT")

        with self.assertRaises(RunStateServiceError) as invalid:
            service.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.PREFLIGHT,
                    expected_state_version=1,
                    next_state=RunState.PASSED,
                    idempotency_key="invalid",
                    reason_code="SKIP_RUNNING",
                    cleanup_status="SUCCEEDED",
                )
            )
        self.assertEqual(invalid.exception.code, "INVALID_STATE_TRANSITION")
        self.assertEqual(service.get_run(run.id), current)
        repository.close()

    def test_run_cancel_cleanup_and_crash_paths_follow_the_state_table(self) -> None:
        repository, service = self._open()
        queued = self._create_run(service)
        cancelled = service.transition_run(
            TransitionRun(
                run_id=queued.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.CANCELLED,
                idempotency_key="cancel-before-preflight",
                reason_code="USER_CANCELLED_BEFORE_PREFLIGHT",
            )
        ).run
        self.assertEqual(cancelled.state, RunState.CANCELLED.value)

        crashed = self._create_run(service)
        crashed = service.transition_run(
            TransitionRun(
                run_id=crashed.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.ABORTED_ENGINE_CRASH,
                idempotency_key="engine-crash",
                reason_code="ENGINE_ROOT_JOB_CRASH",
                cleanup_status="UNKNOWN",
                recovery_errors=({"code": "RECOVERY_PENDING"},),
            )
        ).run
        self.assertEqual(crashed.state, RunState.ABORTED_ENGINE_CRASH.value)
        repository.close()

    def test_step_happy_path_increments_attempt_and_terminal_is_immutable(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        step = service.create_step(
            CreateStepRun(run_id=run.id, step_key="read", action="netconf.get")
        )
        ready = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key="step-ready",
                reason_code="DEPENDENCIES_READY",
            )
        ).step
        running = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=1,
                next_state=StepState.RUNNING,
                idempotency_key="step-running",
                reason_code="ACTION_STARTED",
            )
        ).step
        passed = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.RUNNING,
                expected_state_version=2,
                next_state=StepState.PASSED,
                idempotency_key="step-passed",
                reason_code="ASSERTION_MATCHED",
            )
        ).step

        self.assertEqual(ready.state_version, 1)
        self.assertEqual(running.attempts, 1)
        self.assertEqual(passed.state, StepState.PASSED.value)
        with self.assertRaises(RunStateServiceError) as terminal:
            service.transition_step(
                TransitionStep(
                    step_id=step.id,
                    expected_state=StepState.PASSED,
                    expected_state_version=3,
                    next_state=StepState.RUNNING,
                    idempotency_key="terminal-restart",
                    reason_code="INVALID",
                )
            )
        self.assertEqual(terminal.exception.code, "INVALID_STATE_TRANSITION")
        self.assertEqual(service.get_step(step.id), passed)
        repository.close()

    def test_terminal_step_can_record_retries_but_cannot_reduce_attempts(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        step = service.create_step(
            CreateStepRun(run_id=run.id, step_key="retry", action="event.await")
        )
        step = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key="retry-ready",
                reason_code="DEPENDENCIES_READY",
            )
        ).step
        step = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=1,
                next_state=StepState.RUNNING,
                idempotency_key="retry-running",
                reason_code="ACTION_STARTED",
            )
        ).step

        with self.assertRaises(RunStateServiceError) as reduced:
            service.transition_step(
                TransitionStep(
                    step_id=step.id,
                    expected_state=StepState.RUNNING,
                    expected_state_version=2,
                    next_state=StepState.ERROR,
                    idempotency_key="retry-reduced",
                    reason_code="ACTION_FAILED",
                    outcome_owner="TOOL",
                    attempts=0,
                )
            )
        self.assertEqual(reduced.exception.code, "ATTEMPT_COUNT_INVALID")

        completed = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.RUNNING,
                expected_state_version=2,
                next_state=StepState.PASSED,
                idempotency_key="retry-passed",
                reason_code="ACTION_COMPLETED",
                attempts=3,
            )
        ).step
        self.assertEqual(completed.attempts, 3)
        repository.close()

    def test_step_outcome_and_timeout_owners_are_enforced(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        step = service.create_step(
            CreateStepRun(run_id=run.id, step_key="assert", action="assert.equals")
        )
        service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key="ready",
                reason_code="READY",
            )
        )
        service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=1,
                next_state=StepState.RUNNING,
                idempotency_key="running",
                reason_code="RUNNING",
            )
        )

        with self.assertRaises(RunStateServiceError) as owner:
            service.transition_step(
                TransitionStep(
                    step_id=step.id,
                    expected_state=StepState.RUNNING,
                    expected_state_version=2,
                    next_state=StepState.FAILED,
                    idempotency_key="bad-owner",
                    reason_code="ORACLE_MISMATCH",
                    outcome_owner="TOOL",
                )
            )
        self.assertEqual(owner.exception.code, "OUTCOME_OWNER_INVALID")

        timed_out = service.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.RUNNING,
                expected_state_version=2,
                next_state=StepState.TIMED_OUT,
                idempotency_key="timeout",
                reason_code="DEADLINE_EXCEEDED",
                timeout_owner="EVIDENCE",
            )
        ).step
        self.assertEqual(timed_out.timeout_owner, "EVIDENCE")
        repository.close()

    def test_skipped_and_not_applicable_never_enter_running(self) -> None:
        repository, service = self._open()
        run = self._create_run(service)
        skipped = service.create_step(
            CreateStepRun(run_id=run.id, step_key="branch", action="branch")
        )
        not_applicable = service.create_step(
            CreateStepRun(run_id=run.id, step_key="unsupported", action="snmp.get")
        )

        skipped_result = service.transition_step(
            TransitionStep(
                step_id=skipped.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.SKIPPED,
                idempotency_key="skip",
                reason_code="BRANCH_FALSE",
            )
        ).step
        na_result = service.transition_step(
            TransitionStep(
                step_id=not_applicable.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.NOT_APPLICABLE,
                idempotency_key="not-applicable",
                reason_code="CAPABILITY_UNSUPPORTED",
            )
        ).step

        self.assertEqual(skipped_result.attempts, 0)
        self.assertEqual(na_result.attempts, 0)
        self.assertEqual(
            service.list_steps(run.id),
            (skipped_result, na_result),
        )
        repository.close()

    def test_step_parent_must_exist_in_same_run(self) -> None:
        repository, service = self._open()
        first_run = self._create_run(service)
        second_run = self._create_run(service)
        parent = service.create_step(
            CreateStepRun(run_id=first_run.id, step_key="parent", action="sequence")
        )

        with self.assertRaises(RunStateServiceError) as invalid:
            service.create_step(
                CreateStepRun(
                    run_id=second_run.id,
                    parent_id=parent.id,
                    step_key="child",
                    action="netconf.get",
                )
            )

        self.assertEqual(invalid.exception.code, "STEP_PARENT_INVALID")
        self.assertEqual(service.list_steps(second_run.id), ())
        repository.close()


if __name__ == "__main__":
    unittest.main()
