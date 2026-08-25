"""Bounded Scenario execution with durable Run/Step state and evidence commit."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Protocol, runtime_checkable

from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    PlanRecoveryAction,
    RecoveryPlanner,
    RunStateService,
    TransitionRun,
    TransitionStep,
)
from netverify.evidence import (
    CommitRunEvidence,
    EvidenceService,
)
from netverify.storage import (
    EvidenceManifestRecord,
    RecoveryJournalRecord,
    RunRecord,
    StepRunRecord,
)

from .bounded_regex import BoundedRegexError
from .model import Condition, ScenarioDefinition, ScenarioStep
from .safety import (
    ScenarioApproval,
    ScenarioApprovalContext,
    scenario_requires_approval,
    validate_scenario_approval,
)
from .version_snapshot import ScenarioExecutionSnapshot, create_execution_snapshot

_STRUCTURAL_ACTIONS = frozenset({"sequence", "parallel", "branch", "for_each"})
_STEP_TERMINAL = frozenset(
    {
        StepState.PASSED,
        StepState.FAILED,
        StepState.INCONCLUSIVE,
        StepState.ERROR,
        StepState.TIMED_OUT,
        StepState.SKIPPED,
        StepState.NOT_APPLICABLE,
        StepState.CANCELLED,
    }
)
_FAILURE_PRIORITY = {
    StepState.ERROR: 5,
    StepState.TIMED_OUT: 4,
    StepState.FAILED: 3,
    StepState.INCONCLUSIVE: 2,
    StepState.NOT_APPLICABLE: 1,
    StepState.CANCELLED: 1,
    StepState.SKIPPED: 0,
    StepState.PASSED: 0,
}


class ScenarioRunnerError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ActionRequest:
    run_id: str
    step_id: str
    step_key: str
    action: str
    target: object | None
    inputs: Mapping[str, object]
    attempt: int
    idempotency_key: str
    seed: int


@dataclass(frozen=True, slots=True)
class ActionOutcome:
    state: StepState
    reason_code: str
    error_code: str | None = None
    outputs: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.state not in {
            StepState.PASSED,
            StepState.FAILED,
            StepState.INCONCLUSIVE,
            StepState.ERROR,
        }:
            raise ValueError("action outcome must be PASSED, FAILED, INCONCLUSIVE, or ERROR")
        if (
            not isinstance(self.reason_code, str)
            or not self.reason_code
            or self.reason_code != self.reason_code.strip()
        ):
            raise ValueError("action outcome reason_code must be non-empty and trimmed")
        if self.error_code is not None and (
            not isinstance(self.error_code, str) or not self.error_code
        ):
            raise ValueError("action outcome error_code must be non-empty")
        if not isinstance(self.outputs, Mapping):
            raise TypeError("action outcome outputs must be a mapping")


@runtime_checkable
class ActionAdapter(Protocol):
    async def execute(self, request: ActionRequest) -> ActionOutcome: ...


@dataclass(frozen=True, slots=True)
class RunScenario:
    project_id: str
    scenario_version_id: str
    test_case_id: str
    actor: str
    seed: int
    parameters: Mapping[str, object] = field(default_factory=dict)
    inventory_snapshot: Mapping[str, object] = field(default_factory=dict)
    effective_config_snapshot: Mapping[str, object] = field(default_factory=dict)
    policy_hash: str | None = None
    fixture_hash: str | None = None
    approval: ScenarioApproval | None = None


@dataclass(frozen=True, slots=True)
class ScenarioRunResult:
    run: RunRecord
    steps: tuple[StepRunRecord, ...]
    manifest: EvidenceManifestRecord
    snapshot: ScenarioExecutionSnapshot


@dataclass(slots=True)
class _Runtime:
    run: RunRecord
    definition: ScenarioDefinition
    command: RunScenario
    snapshot: ScenarioExecutionSnapshot
    records: dict[str, StepRunRecord]
    outputs: dict[str, Mapping[str, object]]
    recovery_records: dict[str, RecoveryJournalRecord]
    cleanup_keys: frozenset[str]
    cancelling: bool = False
    cleanup_phase: bool = False


class ScenarioRunner:
    """Execute a compiled Scenario without evaluating user-supplied code."""

    def __init__(
        self,
        states: RunStateService,
        evidence: EvidenceService,
        *,
        adapters: Mapping[str, ActionAdapter],
        recovery: RecoveryPlanner | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock_ns: Callable[[], int] = time.time_ns,
        run_started: Callable[[RunRecord], None] | None = None,
        cancel_requested: Callable[[str], bool] | None = None,
    ) -> None:
        if not isinstance(states, RunStateService):
            raise TypeError("states must implement RunStateService")
        if not isinstance(evidence, EvidenceService):
            raise TypeError("evidence must implement EvidenceService")
        if not callable(sleep):
            raise TypeError("sleep must be callable")
        if not callable(clock_ns):
            raise TypeError("clock_ns must be callable")
        if recovery is not None and not isinstance(recovery, RecoveryPlanner):
            raise TypeError("recovery must implement RecoveryPlanner")
        if run_started is not None and not callable(run_started):
            raise TypeError("run_started must be callable")
        if cancel_requested is not None and not callable(cancel_requested):
            raise TypeError("cancel_requested must be callable")
        self._states = states
        self._evidence = evidence
        self._adapters = dict(adapters)
        self._recovery = recovery
        self._sleep = sleep
        self._clock_ns = clock_ns
        self._run_started = run_started
        self._cancel_requested = cancel_requested

    async def run(
        self,
        definition: ScenarioDefinition,
        command: RunScenario,
    ) -> ScenarioRunResult:
        if not isinstance(definition, ScenarioDefinition):
            raise TypeError("definition must be ScenarioDefinition")
        if not isinstance(command, RunScenario):
            raise TypeError("command must be RunScenario")
        _require_text(command.project_id, "project_id")
        _require_text(command.scenario_version_id, "scenario_version_id")
        _require_text(command.test_case_id, "test_case_id")
        _require_text(command.actor, "actor")
        if isinstance(command.seed, bool) or not isinstance(command.seed, int):
            raise ScenarioRunnerError("SCENARIO_SEED_INVALID", "seed must be an integer")
        scenario = self._evidence.get_scenario_version(command.scenario_version_id)
        if scenario is None or scenario.project_id != command.project_id:
            raise ScenarioRunnerError(
                "SCENARIO_VERSION_NOT_FOUND",
                "Scenario version does not exist in the requested project",
            )
        if definition.source_sha256 is None:
            raise ScenarioRunnerError(
                "SCENARIO_SOURCE_UNBOUND",
                "compiled Scenario is not bound to canonical source",
            )
        if scenario.sha256 != definition.source_sha256:
            raise ScenarioRunnerError(
                "SCENARIO_VERSION_MISMATCH",
                "compiled Scenario does not match the immutable version",
            )
        definition = copy.deepcopy(definition)
        try:
            snapshot = create_execution_snapshot(
                definition,
                scenario_version_id=scenario.id,
                scenario_hash=scenario.sha256,
                seed=command.seed,
                parameters=command.parameters,
                inventory=command.inventory_snapshot,
                effective_config=command.effective_config_snapshot,
            )
        except (TypeError, ValueError) as cause:
            raise ScenarioRunnerError(
                "SCENARIO_INPUT_INVALID",
                "Scenario snapshots must contain canonical JSON values",
            ) from cause
        command = replace(
            command,
            parameters=snapshot.parameters,
            inventory_snapshot=snapshot.inventory,
            effective_config_snapshot=snapshot.effective_config,
        )
        approval_binding_hash: str | None = None
        if scenario_requires_approval(definition.derived_safety_classes) or (
            command.approval is not None
        ):
            context = ScenarioApprovalContext(
                scenario_hash=scenario.sha256,
                parameter_hash=snapshot.parameter_hash,
                inventory_hash=snapshot.inventory_hash,
                policy_hash=command.policy_hash,
                fixture_hash=command.fixture_hash,
                safety_classes=definition.derived_safety_classes,
            )
            approval_binding_hash = validate_scenario_approval(
                context,
                command.approval,
                now_ns=self._clock_ns(),
            )

        run = self._states.create_run(
            CreateRun(
                project_id=command.project_id,
                scenario_version_id=command.scenario_version_id,
                seed=command.seed,
                approval_binding_hash=approval_binding_hash,
                approval_policy_hash=(
                    command.policy_hash if approval_binding_hash is not None else None
                ),
                approval_expires_at_ns=(
                    command.approval.expires_at_ns if command.approval is not None else None
                ),
            )
        )
        runtime = _Runtime(
            run=run,
            definition=definition,
            command=command,
            snapshot=snapshot,
            records={},
            outputs={},
            recovery_records={},
            cleanup_keys=frozenset(
                item.key for step in definition.cleanup for item in _step_tree(step)
            ),
        )
        for group in (
            definition.setup,
            definition.steps,
            definition.assertions,
            definition.cleanup,
        ):
            for step in group:
                self._create_step_tree(runtime, step, parent_id=None)
        self._plan_cleanup(runtime)
        runtime.run = self._transition_run(
            runtime.run,
            RunState.PREFLIGHT,
            "SCENARIO_DEQUEUED",
        )

        unsupported_abort = tuple(
            step
            for step in definition.all_steps
            if step.action not in _STRUCTURAL_ACTIONS
            and not step.capability_supported
            and step.on_unsupported == "abort"
        )
        if unsupported_abort:
            self._terminalize_all(
                runtime,
                unsupported=frozenset(step.key for step in unsupported_abort),
                default_state=StepState.CANCELLED,
                default_reason="PREFLIGHT_ABORTED",
            )
            runtime.run = self._transition_run(
                runtime.run,
                RunState.ABORTED,
                "CAPABILITY_UNSUPPORTED",
                cleanup_status="NOT_STARTED",
            )
            return self._commit_result(runtime)

        unsupported_not_applicable = frozenset(
            step.key
            for step in definition.all_steps
            if step.action not in _STRUCTURAL_ACTIONS and not step.capability_supported
        )
        for key in unsupported_not_applicable:
            self._terminal_step(
                runtime,
                key,
                StepState.NOT_APPLICABLE,
                "CAPABILITY_UNSUPPORTED",
            )

        runtime.run = self._transition_run(
            runtime.run,
            RunState.RUNNING,
            "PREFLIGHT_PASSED",
        )
        if self._run_started is not None:
            self._run_started(runtime.run)
        main_states: list[StepState] = []
        run_timed_out = False
        try:
            async with asyncio.timeout(definition.run_timeout_ms / 1000):
                for group in (definition.setup, definition.steps, definition.assertions):
                    group_states = await self._execute_group(runtime, group)
                    main_states.extend(group_states)
                    if runtime.cancelling or _has_blocking_failure(group_states):
                        break
        except TimeoutError:
            run_timed_out = True
            self._terminalize_all(
                runtime,
                unsupported=unsupported_not_applicable,
                default_state=StepState.CANCELLED,
                default_reason="RUN_DEADLINE_EXCEEDED",
                include_cleanup=False,
            )

        if self._observe_cancellation(runtime):
            self._terminalize_all(
                runtime,
                unsupported=unsupported_not_applicable,
                default_state=StepState.CANCELLED,
                default_reason="RUN_CANCELLED",
                include_cleanup=False,
            )
        runtime.cleanup_phase = True
        cleanup_states = await self._execute_group(runtime, definition.cleanup, best_effort=True)
        self._terminalize_all(
            runtime,
            unsupported=unsupported_not_applicable,
            default_state=StepState.SKIPPED,
            default_reason="DEPENDENCY_NOT_RUN",
        )
        cleanup_failed = _has_blocking_failure(cleanup_states)
        runtime.run = self._current_run(runtime.run)
        if runtime.cancelling or RunState(runtime.run.state) is RunState.CANCELLING:
            if RunState(runtime.run.state) is not RunState.CANCELLING:
                runtime.run = self._transition_run(
                    runtime.run,
                    RunState.CANCELLING,
                    "RUN_CANCEL_REQUESTED",
                )
            runtime.run = self._transition_run(
                runtime.run,
                RunState.ABORTED if cleanup_failed else RunState.CANCELLED,
                "CANCELLATION_CLEANUP_FAILED" if cleanup_failed else "RUN_CANCELLED",
                cleanup_status="FAILED" if cleanup_failed else "SUCCEEDED",
            )
            return self._commit_result(runtime)
        terminal_state, reason = _run_outcome(
            main_states,
            cleanup_states,
            run_timed_out=run_timed_out,
            cleanup_failed=cleanup_failed,
        )
        runtime.run = self._transition_run(
            runtime.run,
            terminal_state,
            reason,
            cleanup_status="FAILED" if cleanup_failed else "SUCCEEDED",
        )
        return self._commit_result(runtime)

    def _create_step_tree(
        self,
        runtime: _Runtime,
        step: ScenarioStep,
        *,
        parent_id: str | None,
    ) -> None:
        record = self._states.create_step(
            CreateStepRun(
                run_id=runtime.run.id,
                parent_id=parent_id,
                step_key=step.key,
                action=step.action,
            )
        )
        runtime.records[step.key] = record
        for child in (*step.children, *step.alternate_children):
            self._create_step_tree(runtime, child, parent_id=record.id)

    async def _execute_group(
        self,
        runtime: _Runtime,
        steps: Sequence[ScenarioStep],
        *,
        best_effort: bool = False,
    ) -> list[StepState]:
        states: list[StepState] = []
        blocked = False
        for index, step in enumerate(steps):
            if not runtime.cleanup_phase and self._observe_cancellation(runtime):
                for remaining in steps[index:]:
                    self._cancel_tree(runtime, remaining)
                    states.append(StepState.CANCELLED)
                break
            if blocked and not best_effort:
                self._skip_tree(runtime, step, "DEPENDENCY_FAILED")
                states.append(StepState.SKIPPED)
                continue
            state = await self._execute_step(runtime, step)
            states.append(state)
            if _is_blocking_failure(state) and not step.continue_on_error and not best_effort:
                blocked = True
        return states

    async def _execute_step(self, runtime: _Runtime, step: ScenarioStep) -> StepState:
        current = runtime.records[step.key]
        current_state = StepState(current.state)
        if current_state in _STEP_TERMINAL:
            return current_state
        current = self._transition_step(runtime, step.key, StepState.READY, "DEPENDENCIES_READY")
        self._transition_step(runtime, step.key, StepState.RUNNING, "ACTION_STARTED")
        if step.action not in _STRUCTURAL_ACTIONS:
            return await self._execute_leaf(runtime, step)

        if step.action in {"sequence", "for_each"}:
            states = await self._execute_group(runtime, step.children)
        elif step.action == "parallel":
            states = list(
                await asyncio.gather(
                    *(self._execute_step(runtime, child) for child in step.children)
                )
            )
        else:
            try:
                selected, rejected = self._select_branch(runtime, step)
            except BoundedRegexError as cause:
                for child in (*step.children, *step.alternate_children):
                    self._skip_tree(runtime, child, cause.code)
                self._terminal_step(
                    runtime,
                    step.key,
                    StepState.ERROR,
                    cause.code,
                )
                return StepState.ERROR
            for child in rejected:
                self._skip_tree(runtime, child, "BRANCH_NOT_SELECTED")
            states = await self._execute_group(runtime, selected)
        outcome = _aggregate_structure(states)
        self._terminal_step(
            runtime,
            step.key,
            outcome,
            "STRUCTURE_COMPLETED" if outcome is StepState.PASSED else "STRUCTURE_CHILD_FAILED",
        )
        return outcome

    async def _execute_leaf(self, runtime: _Runtime, step: ScenarioStep) -> StepState:
        adapter = self._adapters.get(step.action)
        if adapter is None:
            self._terminal_step(
                runtime,
                step.key,
                StepState.ERROR,
                "ACTION_ADAPTER_MISSING",
                attempts=1,
            )
            self._record_cleanup_result(
                runtime,
                step,
                succeeded=False,
                reason_code="ACTION_ADAPTER_MISSING",
            )
            return StepState.ERROR
        try:
            target = _resolve_value(step.target, runtime, step)
            inputs = _resolve_value(dict(step.inputs), runtime, step)
        except ScenarioRunnerError:
            self._terminal_step(
                runtime,
                step.key,
                StepState.ERROR,
                "INPUT_RESOLUTION_FAILED",
                attempts=1,
            )
            self._record_cleanup_result(
                runtime,
                step,
                succeeded=False,
                reason_code="INPUT_RESOLUTION_FAILED",
            )
            return StepState.ERROR
        if step.compensation is not None and self._recovery is not None:
            self._recovery.plan_action(
                PlanRecoveryAction(
                    run_id=runtime.run.id,
                    step_id=runtime.records[step.key].id,
                    idempotency_key=(
                        f"{step.idempotency_key or f'{runtime.run.id}:{step.key}'}:compensation"
                    ),
                    action=step.compensation,
                    target=target,
                    inputs=inputs if isinstance(inputs, Mapping) else {},
                    mandatory=True,
                    continue_on_error=step.continue_on_error,
                )
            )
        self._record_cleanup_start(runtime, step)
        outcome: ActionOutcome | None = None
        for attempt in range(1, step.retry.max_attempts + 1):
            if not runtime.cleanup_phase and self._observe_cancellation(runtime):
                self._terminal_step(
                    runtime,
                    step.key,
                    StepState.CANCELLED,
                    "RUN_CANCELLED",
                    attempts=max(0, attempt - 1),
                )
                self._record_cleanup_result(
                    runtime,
                    step,
                    succeeded=False,
                    reason_code="RUN_CANCELLED",
                )
                return StepState.CANCELLED
            request = ActionRequest(
                run_id=runtime.run.id,
                step_id=runtime.records[step.key].id,
                step_key=step.key,
                action=step.action,
                target=target,
                inputs=inputs if isinstance(inputs, Mapping) else {},
                attempt=attempt,
                idempotency_key=step.idempotency_key or f"{runtime.run.id}:{step.key}",
                seed=runtime.command.seed,
            )
            try:
                outcome = await asyncio.wait_for(
                    adapter.execute(request),
                    timeout=step.timeout_ms / 1000,
                )
            except TimeoutError:
                self._terminal_step(
                    runtime,
                    step.key,
                    StepState.TIMED_OUT,
                    "STEP_DEADLINE_EXCEEDED",
                    timeout_owner="TOOL",
                    attempts=attempt,
                )
                self._record_cleanup_result(
                    runtime,
                    step,
                    succeeded=False,
                    reason_code="STEP_DEADLINE_EXCEEDED",
                )
                return StepState.TIMED_OUT
            except Exception:
                outcome = ActionOutcome(
                    state=StepState.ERROR,
                    reason_code="ACTION_ADAPTER_EXCEPTION",
                    error_code="ACTION_ADAPTER_EXCEPTION",
                )
            if (
                outcome.state is StepState.PASSED
                or outcome.error_code not in step.retry.error_codes
                or attempt >= step.retry.max_attempts
            ):
                break
            if not runtime.cleanup_phase and self._observe_cancellation(runtime):
                self._terminal_step(
                    runtime,
                    step.key,
                    StepState.CANCELLED,
                    "RUN_CANCELLED",
                    attempts=attempt,
                )
                self._record_cleanup_result(
                    runtime,
                    step,
                    succeeded=False,
                    reason_code="RUN_CANCELLED",
                )
                return StepState.CANCELLED
            delay_ms = step.retry.backoff_ms + _deterministic_jitter(
                runtime.command.seed,
                step.key,
                attempt,
                step.retry.jitter_ms,
            )
            if delay_ms:
                await self._sleep(delay_ms / 1000)
        assert outcome is not None
        runtime.outputs[step.key] = dict(outcome.outputs)
        self._terminal_step(
            runtime,
            step.key,
            outcome.state,
            outcome.reason_code,
            attempts=attempt,
        )
        self._record_cleanup_result(
            runtime,
            step,
            succeeded=outcome.state is StepState.PASSED,
            reason_code=outcome.reason_code,
        )
        return outcome.state

    def _plan_cleanup(self, runtime: _Runtime) -> None:
        if self._recovery is None:
            return
        leaves = [
            item
            for step in runtime.definition.cleanup
            for item in _step_tree(step)
            if item.action not in _STRUCTURAL_ACTIONS
        ]
        for step in reversed(leaves):
            resolved = True
            try:
                target = _resolve_value(step.target, runtime, step)
                inputs = _resolve_value(dict(step.inputs), runtime, step)
            except ScenarioRunnerError:
                resolved = False
                target = step.target
                inputs = dict(step.inputs)
            record = self._recovery.plan_action(
                PlanRecoveryAction(
                    run_id=runtime.run.id,
                    step_id=runtime.records[step.key].id,
                    idempotency_key=f"runner:{runtime.run.id}:cleanup:{step.key}",
                    action=step.action,
                    target=target,
                    inputs=inputs if isinstance(inputs, Mapping) else {},
                    resolved=resolved,
                    mandatory=True,
                    continue_on_error=step.continue_on_error,
                )
            )
            runtime.recovery_records[step.key] = record

    def _record_cleanup_start(self, runtime: _Runtime, step: ScenarioStep) -> None:
        if self._recovery is None or step.key not in runtime.cleanup_keys:
            return
        record = runtime.recovery_records.get(step.key)
        if record is not None:
            runtime.recovery_records[step.key] = self._recovery.record_normal_start(record)

    def _record_cleanup_result(
        self,
        runtime: _Runtime,
        step: ScenarioStep,
        *,
        succeeded: bool,
        reason_code: str,
    ) -> None:
        if self._recovery is None or step.key not in runtime.cleanup_keys:
            return
        record = runtime.recovery_records.get(step.key)
        if record is not None:
            runtime.recovery_records[step.key] = self._recovery.record_normal_result(
                record,
                succeeded=succeeded,
                reason_code=reason_code,
            )

    def _select_branch(
        self,
        runtime: _Runtime,
        step: ScenarioStep,
    ) -> tuple[tuple[ScenarioStep, ...], tuple[ScenarioStep, ...]]:
        if step.condition is None:
            raise ScenarioRunnerError(
                "SCENARIO_CONDITION_MISSING",
                f"branch {step.key} has no condition",
            )
        matched = _condition_matches(step.condition, runtime, step)
        if matched:
            return step.children, step.alternate_children
        return step.alternate_children, step.children

    def _transition_run(
        self,
        current: RunRecord,
        next_state: RunState,
        reason_code: str,
        *,
        cleanup_status: str | None = None,
    ) -> RunRecord:
        current = self._current_run(current)
        return self._states.transition_run(
            TransitionRun(
                run_id=current.id,
                expected_state=RunState(current.state),
                expected_state_version=current.state_version,
                next_state=next_state,
                idempotency_key=f"runner:{current.id}:run:{next_state.value}",
                reason_code=reason_code,
                cleanup_status=cleanup_status,
            )
        ).run

    def _current_run(self, fallback: RunRecord) -> RunRecord:
        getter = getattr(self._states, "get_run", None)
        current = getter(fallback.id) if callable(getter) else None
        return current if current is not None else fallback

    def _observe_cancellation(self, runtime: _Runtime) -> bool:
        runtime.run = self._current_run(runtime.run)
        if RunState(runtime.run.state) is RunState.CANCELLING:
            runtime.cancelling = True
            return True
        requested = (
            self._cancel_requested(runtime.run.id)
            if self._cancel_requested is not None
            else False
        )
        if requested:
            runtime.cancelling = True
            if RunState(runtime.run.state) in {
                RunState.PREFLIGHT,
                RunState.AWAITING_APPROVAL,
                RunState.RUNNING,
            }:
                runtime.run = self._transition_run(
                    runtime.run,
                    RunState.CANCELLING,
                    "RUN_CANCEL_REQUESTED",
                )
        return runtime.cancelling

    def _transition_step(
        self,
        runtime: _Runtime,
        key: str,
        next_state: StepState,
        reason_code: str,
        *,
        attempts: int | None = None,
        timeout_owner: str | None = None,
    ) -> StepRunRecord:
        current = runtime.records[key]
        outcome_owner = {
            StepState.FAILED: "DUT",
            StepState.INCONCLUSIVE: "EVIDENCE",
            StepState.ERROR: "TOOL",
        }.get(next_state)
        updated = self._states.transition_step(
            TransitionStep(
                step_id=current.id,
                expected_state=StepState(current.state),
                expected_state_version=current.state_version,
                next_state=next_state,
                idempotency_key=(
                    f"runner:{runtime.run.id}:step:{key}:{next_state.value}:{current.state_version}"
                ),
                reason_code=reason_code,
                outcome_owner=outcome_owner,
                timeout_owner=timeout_owner,
                attempts=attempts,
            )
        ).step
        runtime.records[key] = updated
        return updated

    def _terminal_step(
        self,
        runtime: _Runtime,
        key: str,
        state: StepState,
        reason_code: str,
        *,
        attempts: int | None = None,
        timeout_owner: str | None = None,
    ) -> None:
        current = runtime.records[key]
        if StepState(current.state) in _STEP_TERMINAL:
            return
        self._transition_step(
            runtime,
            key,
            state,
            reason_code,
            attempts=attempts,
            timeout_owner=timeout_owner,
        )

    def _skip_tree(self, runtime: _Runtime, step: ScenarioStep, reason_code: str) -> None:
        for child in (*step.children, *step.alternate_children):
            self._skip_tree(runtime, child, reason_code)
        self._terminal_step(runtime, step.key, StepState.SKIPPED, reason_code)

    def _cancel_tree(self, runtime: _Runtime, step: ScenarioStep) -> None:
        for child in (*step.children, *step.alternate_children):
            self._cancel_tree(runtime, child)
        self._terminal_step(runtime, step.key, StepState.CANCELLED, "RUN_CANCELLED")

    def _terminalize_all(
        self,
        runtime: _Runtime,
        *,
        unsupported: frozenset[str],
        default_state: StepState,
        default_reason: str,
        include_cleanup: bool = True,
    ) -> None:
        cleanup_keys = {
            item.key for step in runtime.definition.cleanup for item in _step_tree(step)
        }
        for step in runtime.definition.all_steps:
            if not include_cleanup and step.key in cleanup_keys:
                continue
            if step.key in unsupported:
                self._terminal_step(
                    runtime,
                    step.key,
                    StepState.NOT_APPLICABLE,
                    "CAPABILITY_UNSUPPORTED",
                )
            else:
                self._terminal_step(runtime, step.key, default_state, default_reason)

    def _commit_result(self, runtime: _Runtime) -> ScenarioRunResult:
        committed = self._evidence.commit_run_evidence(
            CommitRunEvidence(
                run_id=runtime.run.id,
                test_case_id=runtime.command.test_case_id,
                parameter_hash=runtime.snapshot.parameter_hash,
                inventory_snapshot=runtime.command.inventory_snapshot,
                effective_config_snapshot=runtime.command.effective_config_snapshot,
                response_snapshot=runtime.outputs,
                action_plan_hash=runtime.snapshot.action_plan_hash,
                oracle_hash=runtime.snapshot.oracle_hash,
                actor=runtime.command.actor,
                idempotency_key=f"runner:{runtime.run.id}:manifest",
            )
        )
        steps = tuple(
            sorted(
                runtime.records.values(),
                key=lambda record: (record.step_key, record.id),
            )
        )
        return ScenarioRunResult(
            run=runtime.run,
            steps=steps,
            manifest=committed.manifest,
            snapshot=runtime.snapshot,
        )


def _aggregate_structure(states: Sequence[StepState]) -> StepState:
    if not states:
        return StepState.PASSED
    worst = max(states, key=lambda state: _FAILURE_PRIORITY[state])
    if worst is StepState.TIMED_OUT:
        return StepState.ERROR
    if worst in {StepState.CANCELLED, StepState.SKIPPED}:
        return StepState.INCONCLUSIVE
    return worst


def _has_blocking_failure(states: Sequence[StepState]) -> bool:
    return any(_is_blocking_failure(state) for state in states)


def _is_blocking_failure(state: StepState) -> bool:
    return state in {
        StepState.FAILED,
        StepState.INCONCLUSIVE,
        StepState.ERROR,
        StepState.TIMED_OUT,
        StepState.CANCELLED,
    }


def _run_outcome(
    main_states: Sequence[StepState],
    cleanup_states: Sequence[StepState],
    *,
    run_timed_out: bool,
    cleanup_failed: bool,
) -> tuple[RunState, str]:
    if cleanup_failed:
        return RunState.ABORTED, "CLEANUP_FAILED"
    if run_timed_out:
        return RunState.ERROR, "RUN_DEADLINE_EXCEEDED"
    combined = (*main_states, *cleanup_states)
    if any(state in {StepState.ERROR, StepState.TIMED_OUT} for state in combined):
        return RunState.ERROR, "ACTION_ERROR"
    if StepState.FAILED in combined:
        return RunState.FAILED, "ASSERTION_OR_DUT_FAILURE"
    if any(
        state in {StepState.INCONCLUSIVE, StepState.NOT_APPLICABLE, StepState.CANCELLED}
        for state in combined
    ):
        return RunState.INCONCLUSIVE, "EVIDENCE_OR_CAPABILITY_INCONCLUSIVE"
    return RunState.PASSED, "SCENARIO_PASSED"


def _condition_matches(
    condition: Condition,
    runtime: _Runtime,
    step: ScenarioStep,
) -> bool:
    exists, actual = _lookup_path(condition.path, runtime, step)
    if condition.operator == "exists":
        return exists
    if condition.operator == "not_exists":
        return not exists
    if not exists:
        return False
    if condition.operator == "eq":
        return actual == condition.value
    if condition.operator == "matches":
        if not isinstance(actual, str) or condition.regex is None:
            return False
        return condition.regex.matches(actual)
    return actual != condition.value


def _resolve_value(value: object, runtime: _Runtime, step: ScenarioStep) -> object:
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        exists, resolved = _lookup_path(value[2:-1], runtime, step)
        if not exists:
            raise ScenarioRunnerError(
                "SCENARIO_VARIABLE_NOT_FOUND",
                f"variable {value} is unavailable",
            )
        return resolved
    if isinstance(value, Mapping):
        return {key: _resolve_value(item, runtime, step) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [_resolve_value(item, runtime, step) for item in value]
    return value


def _lookup_path(
    path: str,
    runtime: _Runtime,
    step: ScenarioStep,
) -> tuple[bool, object | None]:
    item_context: dict[str, object] = {
        "index": step.iteration_index,
        "value": step.iteration_item,
    }
    if isinstance(step.iteration_item, Mapping):
        item_context.update(step.iteration_item)
    roots: dict[str, object] = {
        "params": runtime.command.parameters,
        "inventory": runtime.command.inventory_snapshot,
        "steps": runtime.outputs,
        "item": item_context,
    }
    parts = path.split(".")
    current: object = roots
    for part in parts:
        if not isinstance(current, Mapping) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _deterministic_jitter(seed: int, step_key: str, attempt: int, maximum: int) -> int:
    if maximum == 0:
        return 0
    digest = hashlib.sha256(f"{seed}:{step_key}:{attempt}".encode()).digest()
    return int.from_bytes(digest[:8], "big") % (maximum + 1)


def _require_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ScenarioRunnerError("SCENARIO_INPUT_INVALID", f"{label} is required")
    return value


def _step_tree(step: ScenarioStep) -> tuple[ScenarioStep, ...]:
    result = [step]
    for child in (*step.children, *step.alternate_children):
        result.extend(_step_tree(child))
    return tuple(result)
