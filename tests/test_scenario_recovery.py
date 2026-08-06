from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    PlanRecoveryAction,
    RecoveryInspection,
    RecoveryServiceError,
    RepositoryRunStateService,
    ScenarioRecoveryCoordinator,
    TransitionRun,
    TransitionStep,
)
from netverify.storage import (
    ProjectRecord,
    RepositoryError,
    ScenarioRecoveryStore,
    SqliteRepository,
    new_uuid7,
)


class _SimulatedCrash(BaseException):
    pass


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_900_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._next = 1_720_900_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


class _ConvergingAdapter:
    def __init__(self, *, active: bool = True, crash_after_effect: bool = False) -> None:
        self.active = active
        self.crash_after_effect = crash_after_effect
        self.execute_calls = 0
        self.inspect_calls = 0

    async def inspect(self, request):
        self.inspect_calls += 1
        return RecoveryInspection(
            status="NEEDS_ACTION" if self.active else "CONVERGED",
            residual_resources=(
                ({"target": request.target, "state": "ACTIVE"},) if self.active else ()
            ),
            details={"active": self.active},
        )

    async def execute(self, request):
        self.execute_calls += 1
        self.active = False
        if self.crash_after_effect:
            self.crash_after_effect = False
            raise _SimulatedCrash()


class _UnknownAdapter:
    def __init__(self) -> None:
        self.execute_calls = 0

    async def inspect(self, request):
        return RecoveryInspection(
            status="UNKNOWN",
            residual_resources=({"target": request.target, "state": "UNKNOWN"},),
        )

    async def execute(self, request):
        self.execute_calls += 1


class _CrashOnceFlush:
    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, run_id):
        self.calls += 1
        if self.calls == 1:
            raise _SimulatedCrash()


class ScenarioRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = (
            Path(self._temporary_directory.name).resolve() / "scenario-recovery.sqlite3"
        )
        self.ids = _IdSequence()
        self.clock = _Clock()
        self.project_id = self.ids()
        self.scenario_version_id = self.ids()
        self.repository, self.states = self._open()
        self.assertIsInstance(self.repository, ScenarioRecoveryStore)

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def _open(self):
        repository = SqliteRepository(self.database_path)
        if repository.get_project(self.project_id) is None:
            repository.add_project(
                ProjectRecord(
                    id=self.project_id,
                    name="recovery-test",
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

    def _create_run(self, state: RunState = RunState.RUNNING):
        run = self.states.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=self.scenario_version_id,
                seed=42,
            )
        )
        if state is RunState.QUEUED:
            return run
        run = self.states.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=run.state_version,
                next_state=RunState.PREFLIGHT,
                idempotency_key=f"{run.id}:preflight",
                reason_code="DEQUEUED",
            )
        ).run
        if state is RunState.PREFLIGHT:
            return run
        if state is RunState.AWAITING_APPROVAL:
            return self.states.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.PREFLIGHT,
                    expected_state_version=run.state_version,
                    next_state=RunState.AWAITING_APPROVAL,
                    idempotency_key=f"{run.id}:approval",
                    reason_code="APPROVAL_REQUIRED",
                )
            ).run
        run = self.states.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=run.state_version,
                next_state=RunState.RUNNING,
                idempotency_key=f"{run.id}:running",
                reason_code="PREFLIGHT_PASSED",
            )
        ).run
        if state is RunState.CANCELLING:
            return self.states.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState.RUNNING,
                    expected_state_version=run.state_version,
                    next_state=RunState.CANCELLING,
                    idempotency_key=f"{run.id}:cancelling",
                    reason_code="USER_CANCELLED",
                )
            ).run
        return run

    def _coordinator(self, adapters=None, *, flush=None):
        options = {
            "adapters": adapters or {},
            "id_factory": self.ids,
            "clock_ns": self.clock,
        }
        if flush is not None:
            options["flush"] = flush
        return ScenarioRecoveryCoordinator(self.repository, **options)

    async def test_plan_is_durable_idempotent_and_hash_bound(self) -> None:
        run = self._create_run()
        coordinator = self._coordinator()
        command = PlanRecoveryAction(
            run_id=run.id,
            idempotency_key="stop-listener",
            action="resource.stop",
            target="listener-1",
            inputs={"force": True},
            mandatory=True,
            continue_on_error=True,
        )

        first = coordinator.plan_action(command)
        replay = coordinator.plan_action(command)

        self.assertEqual(first, replay)
        self.assertEqual(first.sequence, 1)
        with self.assertRaises(RecoveryServiceError) as conflict:
            coordinator.plan_action(
                PlanRecoveryAction(
                    run_id=run.id,
                    idempotency_key="stop-listener",
                    action="resource.delete",
                    target="listener-1",
                )
            )
        self.assertEqual(conflict.exception.code, "RECOVERY_IDEMPOTENCY_CONFLICT")

        self.repository.close()
        self.repository, self.states = self._open()
        self.assertEqual(self.repository.list_recovery_actions(run.id), (first,))

    async def test_each_nonterminal_run_state_recovers_without_new_persisted_state(self) -> None:
        runs = [
            self._create_run(state)
            for state in (
                RunState.QUEUED,
                RunState.PREFLIGHT,
                RunState.AWAITING_APPROVAL,
                RunState.RUNNING,
                RunState.CANCELLING,
            )
        ]

        results = await self._coordinator().recover_all()

        self.assertEqual(len(results), len(runs))
        self.assertEqual(
            {result.run.state for result in results},
            {RunState.ABORTED_ENGINE_CRASH.value},
        )
        self.assertEqual(
            {result.run.cleanup_status for result in results},
            {"SUCCEEDED"},
        )
        self.assertNotIn("RECOVERING", {result.run.state for result in results})

    async def test_crash_during_compensation_restarts_from_postcondition_without_resend(
        self,
    ) -> None:
        run = self._create_run()
        step = self.states.create_step(
            CreateStepRun(
                run_id=run.id,
                step_key="listener-start",
                action="resource.start",
            )
        )
        step = self.states.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.PENDING,
                expected_state_version=0,
                next_state=StepState.READY,
                idempotency_key=f"{step.id}:ready",
                reason_code="DEPENDENCIES_READY",
            )
        ).step
        step = self.states.transition_step(
            TransitionStep(
                step_id=step.id,
                expected_state=StepState.READY,
                expected_state_version=step.state_version,
                next_state=StepState.RUNNING,
                idempotency_key=f"{step.id}:running",
                reason_code="ACTION_STARTED",
            )
        ).step
        adapter = _ConvergingAdapter(crash_after_effect=True)
        coordinator = self._coordinator({"resource.stop": adapter})
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                step_id=step.id,
                idempotency_key="listener-stop",
                action="resource.stop",
                target="listener-1",
            )
        )

        with self.assertRaises(_SimulatedCrash):
            await coordinator.recover_run(run.id)
        interrupted = self.repository.list_recovery_actions(run.id)[0]
        self.assertEqual(interrupted.state, "EXECUTING")
        self.assertEqual(adapter.execute_calls, 1)

        self.repository.close()
        self.repository, self.states = self._open()
        resumed = self._coordinator({"resource.stop": adapter})
        result = await resumed.recover_run(run.id)

        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")
        self.assertEqual(result.actions[0].state, "SUCCEEDED")
        self.assertEqual(adapter.execute_calls, 1)
        recovered_step = self.states.get_step(step.id)
        self.assertIsNotNone(recovered_step)
        self.assertEqual(recovered_step.state, StepState.CANCELLED.value)
        replay = await resumed.recover_run(run.id)
        self.assertEqual(replay.run, result.run)
        self.assertEqual(adapter.execute_calls, 1)

    async def test_crash_during_flush_is_resumed_before_atomic_terminal_commit(self) -> None:
        run = self._create_run()
        flush = _CrashOnceFlush()
        coordinator = self._coordinator(flush=flush)

        with self.assertRaises(_SimulatedCrash):
            await coordinator.recover_run(run.id)
        self.assertEqual(self.states.get_run(run.id).state, RunState.RUNNING.value)

        self.repository.close()
        self.repository, self.states = self._open()
        result = await self._coordinator(flush=flush).recover_run(run.id)

        self.assertEqual(flush.calls, 2)
        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")

    async def test_cancel_uses_direct_or_cancelling_path_and_cleanup_controls_terminal(
        self,
    ) -> None:
        queued = self._create_run(RunState.QUEUED)
        direct_adapter = _ConvergingAdapter()
        direct_coordinator = ScenarioRecoveryCoordinator(
            self.repository,
            states=self.states,
            adapters={"resource.stop": direct_adapter},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        direct_coordinator.plan_action(
            PlanRecoveryAction(
                run_id=queued.id,
                idempotency_key="queued-cleanup-plan",
                action="resource.stop",
                target="not-started",
            )
        )
        direct = await direct_coordinator.cancel_run(queued.id)
        self.assertEqual(direct.run.state, RunState.CANCELLED.value)
        self.assertEqual(direct.run.cleanup_status, "SUCCEEDED")
        self.assertEqual(direct.actions[0].state, "SUCCEEDED")
        self.assertEqual(direct_adapter.execute_calls, 0)

        running = self._create_run(RunState.RUNNING)
        adapter = _ConvergingAdapter()
        coordinator = ScenarioRecoveryCoordinator(
            self.repository,
            states=self.states,
            adapters={"resource.stop": adapter},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=running.id,
                idempotency_key="cancel-stop",
                action="resource.stop",
                target="listener-1",
            )
        )
        cancelled = await coordinator.cancel_run(running.id)

        self.assertEqual(cancelled.run.state, RunState.CANCELLED.value)
        self.assertEqual(cancelled.run.terminal_reason_code, "USER_CANCELLED")
        self.assertEqual(adapter.execute_calls, 1)

        failing = self._create_run(RunState.RUNNING)
        unknown = _UnknownAdapter()
        failed_coordinator = ScenarioRecoveryCoordinator(
            self.repository,
            states=self.states,
            adapters={"resource.stop": unknown},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        failed_coordinator.plan_action(
            PlanRecoveryAction(
                run_id=failing.id,
                idempotency_key="cancel-unknown",
                action="resource.stop",
                target="listener-2",
            )
        )
        aborted = await failed_coordinator.cancel_run(failing.id)
        self.assertEqual(aborted.run.state, RunState.ABORTED.value)
        self.assertEqual(aborted.run.terminal_reason_code, "CANCEL_CLEANUP_FAILED")
        self.assertEqual(aborted.run.cleanup_status, "UNKNOWN")

    async def test_engine_crash_during_cancel_cleanup_keeps_crash_terminal_priority(
        self,
    ) -> None:
        run = self._create_run()
        adapter = _ConvergingAdapter(crash_after_effect=True)
        coordinator = ScenarioRecoveryCoordinator(
            self.repository,
            states=self.states,
            adapters={"resource.stop": adapter},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="cancel-crash-stop",
                action="resource.stop",
                target="listener-1",
            )
        )

        with self.assertRaises(_SimulatedCrash):
            await coordinator.cancel_run(run.id)
        self.assertEqual(self.states.get_run(run.id).state, RunState.CANCELLING.value)

        self.repository.close()
        self.repository, self.states = self._open()
        resumed = ScenarioRecoveryCoordinator(
            self.repository,
            states=self.states,
            adapters={"resource.stop": adapter},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        result = (await resumed.recover_all())[0]

        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")
        self.assertEqual(adapter.execute_calls, 1)

    async def test_unresolved_plan_is_never_dispatched_and_is_preserved_as_unknown(
        self,
    ) -> None:
        run = self._create_run()
        adapter = _ConvergingAdapter()
        coordinator = self._coordinator({"resource.stop": adapter})
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="unresolved-stop",
                action="resource.stop",
                target="${steps.start.output}",
                resolved=False,
            )
        )

        result = await coordinator.recover_run(run.id)

        self.assertEqual(result.run.cleanup_status, "UNKNOWN")
        self.assertEqual(result.actions[0].state, "UNKNOWN")
        self.assertEqual(adapter.execute_calls, 0)
        self.assertIn("RECOVERY_PLAN_UNRESOLVED", result.run.recovery_errors_json)

    async def test_unknown_mandatory_cleanup_stops_following_action_and_preserves_errors(
        self,
    ) -> None:
        run = self._create_run()
        later = _ConvergingAdapter()
        unknown = _UnknownAdapter()
        coordinator = self._coordinator(
            {
                "resource.stop": unknown,
                "lease.release": later,
            }
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="release-lease",
                action="lease.release",
                target="lease-1",
            )
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="stop-listener",
                action="resource.stop",
                target="listener-1",
                continue_on_error=False,
            )
        )

        result = await coordinator.recover_run(run.id)
        errors = json.loads(result.run.recovery_errors_json)
        residuals = json.loads(result.run.residual_resources_json)

        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)
        self.assertEqual(result.run.cleanup_status, "UNKNOWN")
        self.assertEqual(unknown.execute_calls, 0)
        self.assertEqual(later.execute_calls, 0)
        self.assertEqual({action.state for action in result.actions}, {"UNKNOWN"})
        self.assertGreaterEqual(len(errors), 2)
        self.assertGreaterEqual(len(residuals), 2)

    async def test_continue_on_error_runs_later_cleanup_without_converting_failure(
        self,
    ) -> None:
        run = self._create_run()
        unknown = _UnknownAdapter()
        later = _ConvergingAdapter()
        coordinator = self._coordinator(
            {
                "resource.stop": unknown,
                "lease.release": later,
            }
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="later-release",
                action="lease.release",
                target="lease-1",
            )
        )
        coordinator.plan_action(
            PlanRecoveryAction(
                run_id=run.id,
                idempotency_key="first-unknown",
                action="resource.stop",
                target="listener-1",
                continue_on_error=True,
            )
        )

        result = await coordinator.recover_run(run.id)
        by_action = {action.action: action for action in result.actions}

        self.assertEqual(later.execute_calls, 1)
        self.assertEqual(by_action["resource.stop"].state, "UNKNOWN")
        self.assertEqual(by_action["lease.release"].state, "SUCCEEDED")
        self.assertEqual(result.run.cleanup_status, "UNKNOWN")
        self.assertEqual(result.run.state, RunState.ABORTED_ENGINE_CRASH.value)

    async def test_stale_atomic_finalize_does_not_cancel_steps_or_mutate_run(self) -> None:
        run = self._create_run()
        step = self.states.create_step(
            CreateStepRun(run_id=run.id, step_key="active", action="resource.start")
        )
        self.repository.begin_run_recovery(run.id, now_ns=self.clock())

        with self.assertRaises(RepositoryError) as stale:
            self.repository.finalize_run_recovery(
                run.id,
                expected_state=run.state,
                expected_state_version=run.state_version - 1,
                cleanup_status="SUCCEEDED",
                residual_resources_json="[]",
                recovery_errors_json="[]",
                ended_at_ns=self.clock(),
                now_ns=self.clock(),
            )

        self.assertEqual(stale.exception.code, "REPOSITORY_VERSION_CONFLICT")
        self.assertEqual(self.states.get_run(run.id), run)
        self.assertEqual(self.states.get_step(step.id), step)


if __name__ == "__main__":
    unittest.main()
