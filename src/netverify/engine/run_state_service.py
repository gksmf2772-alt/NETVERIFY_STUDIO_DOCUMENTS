"""Durable Run/Step state transitions for the Engine boundary."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from netverify.domain import RunState, StepState
from netverify.storage import (
    RepositoryError,
    RunApprovalRecord,
    RunRecord,
    RunStateChange,
    RunStateStore,
    StepRunRecord,
    StepStateChange,
    canonical_json,
    new_uuid7,
)

_RUN_TERMINAL = frozenset(
    {
        RunState.PASSED,
        RunState.FAILED,
        RunState.INCONCLUSIVE,
        RunState.ERROR,
        RunState.CANCELLED,
        RunState.ABORTED,
        RunState.ABORTED_ENGINE_CRASH,
    }
)
_RUN_TRANSITIONS = {
    RunState.QUEUED: frozenset(
        {
            RunState.PREFLIGHT,
            RunState.CANCELLED,
            RunState.ERROR,
            RunState.ABORTED_ENGINE_CRASH,
        }
    ),
    RunState.PREFLIGHT: frozenset(
        {
            RunState.RUNNING,
            RunState.AWAITING_APPROVAL,
            RunState.ABORTED,
            RunState.ERROR,
            RunState.CANCELLED,
            RunState.CANCELLING,
            RunState.ABORTED_ENGINE_CRASH,
        }
    ),
    RunState.AWAITING_APPROVAL: frozenset(
        {
            RunState.RUNNING,
            RunState.ABORTED,
            RunState.CANCELLED,
            RunState.CANCELLING,
            RunState.ABORTED_ENGINE_CRASH,
        }
    ),
    RunState.RUNNING: frozenset(
        {
            RunState.CANCELLING,
            RunState.PASSED,
            RunState.FAILED,
            RunState.INCONCLUSIVE,
            RunState.ERROR,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        }
    ),
    RunState.CANCELLING: frozenset(
        {
            RunState.CANCELLED,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        }
    ),
}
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
_STEP_TRANSITIONS = {
    StepState.PENDING: frozenset(
        {
            StepState.READY,
            StepState.SKIPPED,
            StepState.NOT_APPLICABLE,
            StepState.CANCELLED,
        }
    ),
    StepState.READY: frozenset(
        {
            StepState.RUNNING,
            StepState.SKIPPED,
            StepState.NOT_APPLICABLE,
            StepState.CANCELLED,
        }
    ),
    StepState.RUNNING: frozenset(
        {
            StepState.PASSED,
            StepState.FAILED,
            StepState.INCONCLUSIVE,
            StepState.ERROR,
            StepState.TIMED_OUT,
            StepState.CANCELLED,
        }
    ),
}
_OUTCOME_OWNER = {
    StepState.FAILED: "DUT",
    StepState.INCONCLUSIVE: "EVIDENCE",
    StepState.ERROR: "TOOL",
}
_TIMEOUT_OWNERS = frozenset({"DUT", "TOOL", "EVIDENCE"})
_RUN_NONTERMINAL_VALUES = tuple(state.value for state in RunState if state not in _RUN_TERMINAL)


class RunStateServiceError(RuntimeError):
    """Stable state-service error suitable for later API translation."""

    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class CreateRun:
    project_id: str
    scenario_version_id: str
    seed: int
    approval_binding_hash: str | None = None
    approval_policy_hash: str | None = None
    approval_expires_at_ns: int | None = None


@dataclass(frozen=True, slots=True)
class CreateStepRun:
    run_id: str
    step_key: str
    action: str
    parent_id: str | None = None


@dataclass(frozen=True, slots=True)
class TransitionRun:
    run_id: str
    expected_state: RunState
    expected_state_version: int
    next_state: RunState
    idempotency_key: str
    reason_code: str
    cleanup_status: str | None = None
    residual_resources: tuple[object, ...] = ()
    recovery_errors: tuple[object, ...] = ()


@dataclass(frozen=True, slots=True)
class TransitionStep:
    step_id: str
    expected_state: StepState
    expected_state_version: int
    next_state: StepState
    idempotency_key: str
    reason_code: str
    outcome_owner: str | None = None
    timeout_owner: str | None = None
    attempts: int | None = None


@dataclass(frozen=True, slots=True)
class RunTransitionResult:
    run: RunRecord
    replayed: bool


@dataclass(frozen=True, slots=True)
class StepTransitionResult:
    step: StepRunRecord
    replayed: bool


@runtime_checkable
class RunStateService(Protocol):
    def create_run(self, command: CreateRun) -> RunRecord: ...

    def create_step(self, command: CreateStepRun) -> StepRunRecord: ...

    def transition_run(self, command: TransitionRun) -> RunTransitionResult: ...

    def transition_run_with_approval(
        self,
        command: TransitionRun,
        approval: RunApprovalRecord,
    ) -> RunTransitionResult: ...

    def transition_step(self, command: TransitionStep) -> StepTransitionResult: ...


class RepositoryRunStateService(RunStateService):
    """Run/Step service using atomic repository compare-and-set operations."""

    def __init__(
        self,
        store: RunStateStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, RunStateStore):
            raise TypeError("store must implement RunStateStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("id_factory and clock_ns must be callable")
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def create_run(self, command: CreateRun) -> RunRecord:
        if not isinstance(command, CreateRun):
            raise TypeError("command must be CreateRun")
        record = RunRecord(
            id=self._id_factory(),
            project_id=command.project_id,
            scenario_version_id=command.scenario_version_id,
            state=RunState.QUEUED.value,
            state_version=0,
            seed=command.seed,
            approval_binding_hash=command.approval_binding_hash,
            approval_policy_hash=command.approval_policy_hash,
            approval_expires_at_ns=command.approval_expires_at_ns,
        )
        self._mutate(lambda: self._store.add_run(record))
        return record

    def create_step(self, command: CreateStepRun) -> StepRunRecord:
        if not isinstance(command, CreateStepRun):
            raise TypeError("command must be CreateStepRun")
        run = self.get_run(command.run_id)
        if run is None:
            raise RunStateServiceError("RUN_NOT_FOUND", "run does not exist")
        if RunState(run.state) in _RUN_TERMINAL:
            raise RunStateServiceError(
                "RUN_TERMINAL",
                "cannot add a step to a terminal run",
            )
        if command.parent_id is not None:
            parent = self.get_step(command.parent_id)
            if parent is None or parent.run_id != command.run_id:
                raise RunStateServiceError(
                    "STEP_PARENT_INVALID",
                    "parent step does not belong to the run",
                )
        record = StepRunRecord(
            id=self._id_factory(),
            run_id=command.run_id,
            parent_id=command.parent_id,
            step_key=command.step_key,
            action=command.action,
            state=StepState.PENDING.value,
            state_version=0,
        )
        self._mutate(
            lambda: self._store.add_step_run(
                record,
                allowed_run_states=_RUN_NONTERMINAL_VALUES,
            )
        )
        return record

    def get_run(self, run_id: str) -> RunRecord | None:
        return self._read(lambda: self._store.get_run(run_id))

    def list_runs(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[RunRecord, ...]:
        return self._read(
            lambda: self._store.list_runs(
                project_id,
                after_id=after_id,
                limit=limit,
            )
        )

    def get_step(self, step_id: str) -> StepRunRecord | None:
        return self._read(lambda: self._store.get_step_run(step_id))

    def list_steps(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[StepRunRecord, ...]:
        return self._read(
            lambda: self._store.list_step_runs(
                run_id,
                after_id=after_id,
                limit=limit,
            )
        )

    def transition_run(self, command: TransitionRun) -> RunTransitionResult:
        change = self._prepare_run_change(command)
        run, replayed = self._change_run(change)
        return RunTransitionResult(run=run, replayed=replayed)

    def transition_run_with_approval(
        self,
        command: TransitionRun,
        approval: RunApprovalRecord,
    ) -> RunTransitionResult:
        if not isinstance(approval, RunApprovalRecord):
            raise TypeError("approval must be RunApprovalRecord")
        change = self._prepare_run_change(command)
        try:
            run, replayed = self._store.change_run_state_with_approval(change, approval)
        except RepositoryError as cause:
            raise _translate_state_error(cause) from cause
        return RunTransitionResult(run=run, replayed=replayed)

    def _prepare_run_change(self, command: TransitionRun) -> RunStateChange:
        if not isinstance(command, TransitionRun):
            raise TypeError("command must be TransitionRun")
        self._validate_run_transition(command)
        current = self.get_run(command.run_id)
        if current is None:
            raise RunStateServiceError("RUN_NOT_FOUND", "run does not exist")
        now_ns = self._clock_ns()
        started_at_ns = current.started_at_ns
        ended_at_ns = current.ended_at_ns
        if command.next_state is RunState.RUNNING and started_at_ns is None:
            started_at_ns = now_ns
        if command.next_state in _RUN_TERMINAL and ended_at_ns is None:
            ended_at_ns = now_ns
        terminal_reason = command.reason_code if command.next_state in _RUN_TERMINAL else None
        command_payload = {
            "cleanup_status": command.cleanup_status,
            "expected_state": command.expected_state.value,
            "expected_state_version": command.expected_state_version,
            "idempotency_key": command.idempotency_key,
            "next_state": command.next_state.value,
            "reason_code": command.reason_code,
            "recovery_errors": list(command.recovery_errors),
            "residual_resources": list(command.residual_resources),
            "run_id": command.run_id,
        }
        change = RunStateChange(
            idempotency_key=command.idempotency_key,
            command_hash=_command_hash(command_payload),
            run_id=command.run_id,
            expected_state=command.expected_state.value,
            expected_state_version=command.expected_state_version,
            next_state=command.next_state.value,
            terminal_reason_code=terminal_reason,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
            cleanup_status=command.cleanup_status,
            residual_resources_json=_service_json(list(command.residual_resources)),
            recovery_errors_json=_service_json(list(command.recovery_errors)),
        )
        return change

    def transition_step(self, command: TransitionStep) -> StepTransitionResult:
        if not isinstance(command, TransitionStep):
            raise TypeError("command must be TransitionStep")
        self._validate_step_transition(command)
        current = self.get_step(command.step_id)
        if current is None:
            raise RunStateServiceError("STEP_NOT_FOUND", "step does not exist")
        attempts = self._step_attempts(command, current)
        command_payload = {
            "expected_state": command.expected_state.value,
            "expected_state_version": command.expected_state_version,
            "idempotency_key": command.idempotency_key,
            "next_state": command.next_state.value,
            "outcome_owner": command.outcome_owner,
            "reason_code": command.reason_code,
            "step_id": command.step_id,
            "timeout_owner": command.timeout_owner,
            "attempts": command.attempts,
        }
        change = StepStateChange(
            idempotency_key=command.idempotency_key,
            command_hash=_command_hash(command_payload),
            step_id=command.step_id,
            expected_state=command.expected_state.value,
            expected_state_version=command.expected_state_version,
            next_state=command.next_state.value,
            reason_code=command.reason_code,
            outcome_owner=command.outcome_owner,
            timeout_owner=command.timeout_owner,
            attempts=attempts,
        )
        step, replayed = self._change_step(change)
        return StepTransitionResult(step=step, replayed=replayed)

    @staticmethod
    def _validate_run_transition(command: TransitionRun) -> None:
        allowed = _RUN_TRANSITIONS.get(command.expected_state, frozenset())
        if command.next_state not in allowed:
            raise RunStateServiceError(
                "INVALID_STATE_TRANSITION",
                "requested Run state transition is not allowed",
            )
        _require_reason(command.reason_code)
        cleanup_must_succeed = command.next_state is RunState.PASSED or (
            command.expected_state is RunState.CANCELLING
            and command.next_state is RunState.CANCELLED
        )
        if cleanup_must_succeed and command.cleanup_status != "SUCCEEDED":
            raise RunStateServiceError(
                "CLEANUP_STATUS_REQUIRED",
                "requested terminal state requires successful cleanup",
            )
        if command.next_state is RunState.PASSED and (
            command.residual_resources or command.recovery_errors
        ):
            raise RunStateServiceError(
                "PASS_RESIDUAL_FORBIDDEN",
                "PASSED cannot retain residual resources or recovery errors",
            )

    @staticmethod
    def _validate_step_transition(command: TransitionStep) -> None:
        allowed = _STEP_TRANSITIONS.get(command.expected_state, frozenset())
        if command.next_state not in allowed:
            raise RunStateServiceError(
                "INVALID_STATE_TRANSITION",
                "requested Step state transition is not allowed",
            )
        _require_reason(command.reason_code)
        required_owner = _OUTCOME_OWNER.get(command.next_state)
        if required_owner is not None and command.outcome_owner != required_owner:
            raise RunStateServiceError(
                "OUTCOME_OWNER_INVALID",
                f"{command.next_state.value} requires outcome owner {required_owner}",
            )
        if required_owner is None and command.outcome_owner is not None:
            raise RunStateServiceError(
                "OUTCOME_OWNER_INVALID",
                "outcome owner is not valid for the requested Step state",
            )
        if command.next_state is StepState.TIMED_OUT:
            if command.timeout_owner not in _TIMEOUT_OWNERS:
                raise RunStateServiceError(
                    "TIMEOUT_OWNER_REQUIRED",
                    "TIMED_OUT requires DUT, TOOL, or EVIDENCE timeout owner",
                )
        elif command.timeout_owner is not None:
            raise RunStateServiceError(
                "TIMEOUT_OWNER_INVALID",
                "timeout owner is valid only for TIMED_OUT",
            )
        if command.attempts is not None and (
            isinstance(command.attempts, bool)
            or not isinstance(command.attempts, int)
            or command.attempts < 0
        ):
            raise RunStateServiceError(
                "ATTEMPT_COUNT_INVALID",
                "step attempts must be a non-negative integer",
            )

    @staticmethod
    def _step_attempts(command: TransitionStep, current: StepRunRecord) -> int:
        if command.next_state is StepState.RUNNING:
            expected = current.attempts + 1
            if command.attempts is not None and command.attempts != expected:
                raise RunStateServiceError(
                    "ATTEMPT_COUNT_INVALID",
                    "entering RUNNING must increment attempts exactly once",
                )
            return expected
        if command.attempts is None:
            return current.attempts
        if command.expected_state is not StepState.RUNNING or command.attempts < current.attempts:
            raise RunStateServiceError(
                "ATTEMPT_COUNT_INVALID",
                "only a terminal action result can increase attempts",
            )
        return command.attempts

    def _change_run(self, change: RunStateChange) -> tuple[RunRecord, bool]:
        try:
            return self._store.change_run_state(change)
        except RepositoryError as cause:
            raise _translate_state_error(cause) from cause

    def _change_step(self, change: StepStateChange) -> tuple[StepRunRecord, bool]:
        try:
            return self._store.change_step_state(change)
        except RepositoryError as cause:
            raise _translate_state_error(cause) from cause

    def _read[T](self, operation: Callable[[], T]) -> T:
        try:
            synchronize = getattr(self._store, "synchronized", None)
            context = synchronize() if callable(synchronize) else nullcontext()
            with context:
                return operation()
        except RepositoryError as cause:
            raise _translate_state_error(cause) from cause

    def _mutate(self, operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_state_error(cause) from cause


def _require_reason(value: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise RunStateServiceError(
            "REASON_REQUIRED",
            "state transition requires a non-empty trimmed reason code",
        )


def _command_hash(value: object) -> str:
    return hashlib.sha256(_service_json(value).encode()).hexdigest()


def _service_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise _translate_state_error(cause) from cause


def _translate_state_error(cause: RepositoryError) -> RunStateServiceError:
    mapping = {
        "REPOSITORY_VERSION_CONFLICT": (
            "VERSION_CONFLICT",
            "state version or expected state is stale",
        ),
        "REPOSITORY_IDEMPOTENCY_CONFLICT": (
            "IDEMPOTENCY_KEY_REUSED",
            "idempotency key was reused for another command",
        ),
        "REPOSITORY_REFERENCE_INVALID": (
            "STATE_REFERENCE_INVALID",
            "state record references a missing parent",
        ),
        "REPOSITORY_CONFLICT": (
            "STATE_CONFLICT",
            "state record identity already exists",
        ),
        "REPOSITORY_STATE_CONFLICT": (
            "INVALID_STATE_TRANSITION",
            "state changed before the command could be committed",
        ),
        "REPOSITORY_CLOSED": (
            "STATE_STORE_UNAVAILABLE",
            "state store is unavailable",
        ),
    }
    code, message = mapping.get(
        cause.code,
        ("STATE_INPUT_INVALID", "state command was rejected"),
    )
    return RunStateServiceError(code, message, cause_code=cause.code)
