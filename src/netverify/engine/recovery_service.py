"""Durable Scenario compensation planning and crash recovery coordination."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from netverify.domain import RunState
from netverify.storage import (
    RecoveryJournalRecord,
    RepositoryError,
    RunRecord,
    ScenarioRecoveryStore,
    canonical_json,
    new_uuid7,
)

from .run_state_service import RunStateService, TransitionRun

_ACTION_STATES = ("PLANNED", "EXECUTING", "FAILED", "UNKNOWN")


class RecoveryServiceError(RuntimeError):
    """Stable recovery failure without adapter payload or storage details."""

    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class PlanRecoveryAction:
    run_id: str
    idempotency_key: str
    action: str
    target: object | None
    inputs: Mapping[str, object] = field(default_factory=dict)
    step_id: str | None = None
    resolved: bool = True
    mandatory: bool = True
    continue_on_error: bool = False


@dataclass(frozen=True, slots=True)
class RecoveryRequest:
    run_id: str
    action_id: str
    step_id: str | None
    idempotency_key: str
    action: str
    target: object | None
    inputs: Mapping[str, object]
    attempt: int


@dataclass(frozen=True, slots=True)
class RecoveryInspection:
    status: str
    residual_resources: tuple[object, ...] = ()
    details: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in {"CONVERGED", "NEEDS_ACTION", "UNKNOWN"}:
            raise ValueError("recovery inspection status is unsupported")
        if not isinstance(self.residual_resources, tuple):
            raise TypeError("residual_resources must be a tuple")
        if not isinstance(self.details, Mapping):
            raise TypeError("inspection details must be a mapping")
        canonical_json(list(self.residual_resources))
        canonical_json(dict(self.details))


@runtime_checkable
class RecoveryAdapter(Protocol):
    async def inspect(self, request: RecoveryRequest) -> RecoveryInspection: ...

    async def execute(self, request: RecoveryRequest) -> None: ...


@runtime_checkable
class RecoveryPlanner(Protocol):
    def plan_action(self, command: PlanRecoveryAction) -> RecoveryJournalRecord: ...

    def record_normal_start(
        self,
        record: RecoveryJournalRecord,
    ) -> RecoveryJournalRecord: ...

    def record_normal_result(
        self,
        record: RecoveryJournalRecord,
        *,
        succeeded: bool,
        reason_code: str,
    ) -> RecoveryJournalRecord: ...


@dataclass(frozen=True, slots=True)
class RunRecoveryResult:
    run: RunRecord
    actions: tuple[RecoveryJournalRecord, ...]


async def _flush_noop(_: str) -> None:
    return None


class ScenarioRecoveryCoordinator(RecoveryPlanner):
    """Recover nonterminal Runs using durable plans and postcondition convergence."""

    def __init__(
        self,
        store: ScenarioRecoveryStore,
        *,
        adapters: Mapping[str, RecoveryAdapter],
        states: RunStateService | None = None,
        flush: Callable[[str], Awaitable[None]] = _flush_noop,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, ScenarioRecoveryStore):
            raise TypeError("store must implement ScenarioRecoveryStore")
        if not callable(flush) or not callable(id_factory) or not callable(clock_ns):
            raise TypeError("flush, id_factory and clock_ns must be callable")
        if states is not None and not isinstance(states, RunStateService):
            raise TypeError("states must implement RunStateService")
        selected = dict(adapters)
        if any(not isinstance(adapter, RecoveryAdapter) for adapter in selected.values()):
            raise TypeError("all recovery adapters must implement RecoveryAdapter")
        self._store = store
        self._states = states
        self._adapters = selected
        self._flush = flush
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def plan_action(self, command: PlanRecoveryAction) -> RecoveryJournalRecord:
        if not isinstance(command, PlanRecoveryAction):
            raise TypeError("command must be PlanRecoveryAction")
        for label, value in (
            ("run_id", command.run_id),
            ("idempotency_key", command.idempotency_key),
            ("action", command.action),
        ):
            _require_text(value, label)
        if not isinstance(command.inputs, Mapping):
            raise TypeError("recovery inputs must be a mapping")
        if (
            not isinstance(command.resolved, bool)
            or not isinstance(command.mandatory, bool)
            or not isinstance(command.continue_on_error, bool)
        ):
            raise TypeError("recovery flags must be booleans")
        target_json = canonical_json(command.target)
        inputs_json = canonical_json(dict(command.inputs))
        plan_payload = {
            "action": command.action,
            "continue_on_error": command.continue_on_error,
            "idempotency_key": command.idempotency_key,
            "inputs": json.loads(inputs_json),
            "mandatory": command.mandatory,
            "resolved": command.resolved,
            "run_id": command.run_id,
            "step_id": command.step_id,
            "target": json.loads(target_json),
        }
        now_ns = self._clock_ns()
        record = RecoveryJournalRecord(
            id=self._id_factory(),
            sequence=0,
            run_id=command.run_id,
            step_id=command.step_id,
            idempotency_key=command.idempotency_key,
            plan_hash=hashlib.sha256(canonical_json(plan_payload).encode()).hexdigest(),
            action=command.action,
            target_json=target_json,
            inputs_json=inputs_json,
            plan_resolved=command.resolved,
            mandatory=command.mandatory,
            continue_on_error=command.continue_on_error,
            state="PLANNED",
            attempt_count=0,
            postcondition_json="{}",
            error_json="{}",
            created_at_ns=now_ns,
            updated_at_ns=now_ns,
        )
        try:
            planned, _ = self._store.plan_recovery_action(record)
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause
        return planned

    def record_normal_start(
        self,
        record: RecoveryJournalRecord,
    ) -> RecoveryJournalRecord:
        if not isinstance(record, RecoveryJournalRecord):
            raise TypeError("record must be RecoveryJournalRecord")
        return self._change_action(
            record,
            expected_states=("PLANNED",),
            next_state="EXECUTING",
            attempt_count=record.attempt_count + 1,
            postcondition={"source": "normal_execution", "status": "STARTED"},
            error={},
        )

    def record_normal_result(
        self,
        record: RecoveryJournalRecord,
        *,
        succeeded: bool,
        reason_code: str,
    ) -> RecoveryJournalRecord:
        if not isinstance(record, RecoveryJournalRecord):
            raise TypeError("record must be RecoveryJournalRecord")
        if not isinstance(succeeded, bool):
            raise TypeError("succeeded must be bool")
        _require_text(reason_code, "reason_code")
        next_state = "SUCCEEDED" if succeeded else "FAILED"
        error = {} if succeeded else {"code": reason_code}
        return self._change_action(
            record,
            expected_states=_ACTION_STATES,
            next_state=next_state,
            attempt_count=max(1, record.attempt_count),
            postcondition={"source": "normal_execution", "reason_code": reason_code},
            error=error,
        )

    async def recover_all(self, *, limit: int = 200) -> tuple[RunRecoveryResult, ...]:
        try:
            runs = self._store.list_recoverable_runs(limit=limit)
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause
        results = []
        for run in runs:
            results.append(await self._converge_run(run.id, trigger="CRASH"))
        return tuple(results)

    async def recover_run(self, run_id: str) -> RunRecoveryResult:
        return await self._converge_run(run_id, trigger="CRASH")

    async def cancel_run(self, run_id: str) -> RunRecoveryResult:
        if self._states is None:
            raise RecoveryServiceError(
                "RECOVERY_STATE_SERVICE_REQUIRED",
                "cancellation requires a Run state service",
            )
        return await self._converge_run(run_id, trigger="CANCEL")

    async def _converge_run(
        self,
        run_id: str,
        *,
        trigger: str,
    ) -> RunRecoveryResult:
        _require_text(run_id, "run_id")
        try:
            run = self._store.get_run(run_id)
            if run is None:
                raise RecoveryServiceError("RECOVERY_RUN_NOT_FOUND", "run does not exist")
            if run.state in {"ABORTED_ENGINE_CRASH", "CANCELLED", "ABORTED"}:
                return RunRecoveryResult(
                    run=run,
                    actions=self._store.list_recovery_actions(run_id),
                )
            actions = list(self._store.list_recovery_actions(run_id))
            resource_may_exist = run.state in {"RUNNING", "CANCELLING"} or any(
                action.state != "PLANNED" for action in actions
            )
            if trigger == "CANCEL" and resource_may_exist:
                run = self._enter_cancelling(run)
            recovery = self._store.begin_run_recovery(
                run_id,
                trigger=trigger,
                now_ns=self._clock_ns(),
            )
            effective_trigger = recovery.trigger
            self._store.set_run_recovery_phase(
                run_id,
                phase="COMPENSATING",
                now_ns=self._clock_ns(),
            )
            actions = list(self._store.list_recovery_actions(run_id))
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause

        residual_resources: list[object] = []
        recovery_errors: list[object] = []
        mandatory_failed = False
        stop_after_failure = False
        if effective_trigger == "CANCEL" and not resource_may_exist:
            actions = [
                self._change_action(
                    record,
                    expected_states=("PLANNED",),
                    next_state="SUCCEEDED",
                    attempt_count=record.attempt_count,
                    postcondition={"status": "NOT_REQUIRED_NO_SIDE_EFFECT"},
                    error={},
                )
                for record in actions
            ]
        for index, record in enumerate(actions):
            if stop_after_failure:
                if record.state == "SUCCEEDED":
                    continue
                record = self._change_action(
                    record,
                    expected_states=_ACTION_STATES,
                    next_state="UNKNOWN",
                    attempt_count=record.attempt_count,
                    postcondition={"status": "NOT_ATTEMPTED"},
                    error={"code": "RECOVERY_PREVIOUS_ACTION_FAILED"},
                )
                actions[index] = record
                residual_resources.append(
                    {
                        "action": record.action,
                        "action_id": record.id,
                        "reason": "NOT_ATTEMPTED",
                    }
                )
                recovery_errors.append(
                    {
                        "action_id": record.id,
                        "code": "RECOVERY_PREVIOUS_ACTION_FAILED",
                    }
                )
                mandatory_failed = mandatory_failed or record.mandatory
                continue
            record, action_residuals, action_error = await self._recover_action(record)
            actions[index] = record
            residual_resources.extend(action_residuals)
            if action_error is not None:
                recovery_errors.append(action_error)
                mandatory_failed = mandatory_failed or record.mandatory
                stop_after_failure = not record.continue_on_error

        try:
            self._store.set_run_recovery_phase(
                run_id,
                phase="FLUSHING",
                now_ns=self._clock_ns(),
            )
            await self._flush(run_id)
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause
        except Exception:
            mandatory_failed = True
            recovery_errors.append({"code": "RECOVERY_FLUSH_FAILED"})

        try:
            current = self._store.get_run(run_id)
            if current is None:
                raise RecoveryServiceError("RECOVERY_RUN_NOT_FOUND", "run does not exist")
            self._store.set_run_recovery_phase(
                run_id,
                phase="COMMITTING",
                now_ns=self._clock_ns(),
            )
            mandatory_unknown = any(
                action.mandatory and action.state == "UNKNOWN" for action in actions
            )
            cleanup_status = (
                "UNKNOWN" if mandatory_unknown else "FAILED" if mandatory_failed else "SUCCEEDED"
            )
            if effective_trigger == "CRASH":
                terminal_state = "ABORTED_ENGINE_CRASH"
                terminal_reason = "ENGINE_ROOT_JOB_CRASH"
            elif mandatory_failed or mandatory_unknown:
                terminal_state = "ABORTED"
                terminal_reason = "CANCEL_CLEANUP_FAILED"
            else:
                terminal_state = "CANCELLED"
                terminal_reason = "USER_CANCELLED"
            recovered = self._store.finalize_run_recovery(
                run_id,
                expected_state=current.state,
                expected_state_version=current.state_version,
                terminal_state=terminal_state,
                terminal_reason_code=terminal_reason,
                cleanup_status=cleanup_status,
                residual_resources_json=canonical_json(residual_resources),
                recovery_errors_json=canonical_json(recovery_errors),
                ended_at_ns=self._clock_ns(),
                now_ns=self._clock_ns(),
            )
            committed_actions = self._store.list_recovery_actions(run_id)
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause
        return RunRecoveryResult(run=recovered, actions=committed_actions)

    def _enter_cancelling(self, run: RunRecord) -> RunRecord:
        if run.state == "CANCELLING":
            return run
        if self._states is None:
            raise RecoveryServiceError(
                "RECOVERY_STATE_SERVICE_REQUIRED",
                "cancellation requires a Run state service",
            )
        try:
            return self._states.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=RunState(run.state),
                    expected_state_version=run.state_version,
                    next_state=RunState.CANCELLING,
                    idempotency_key=f"recovery:{run.id}:cancel",
                    reason_code="USER_CANCELLED",
                )
            ).run
        except Exception as cause:
            code = getattr(cause, "code", "RECOVERY_CANCEL_TRANSITION_FAILED")
            raise RecoveryServiceError(
                "RECOVERY_CANCEL_TRANSITION_FAILED",
                "run could not enter cancelling",
                cause_code=code,
            ) from cause

    async def _recover_action(
        self,
        record: RecoveryJournalRecord,
    ) -> tuple[RecoveryJournalRecord, tuple[object, ...], object | None]:
        if record.state == "SUCCEEDED":
            return record, (), None
        if not record.plan_resolved:
            updated = self._change_action(
                record,
                expected_states=_ACTION_STATES,
                next_state="UNKNOWN",
                attempt_count=record.attempt_count,
                postcondition={"status": "UNKNOWN"},
                error={"code": "RECOVERY_PLAN_UNRESOLVED"},
            )
            residual = (
                {
                    "action": record.action,
                    "action_id": record.id,
                    "reason": "PLAN_UNRESOLVED",
                },
            )
            return (
                updated,
                residual,
                {
                    "action_id": record.id,
                    "code": "RECOVERY_PLAN_UNRESOLVED",
                },
            )
        adapter = self._adapters.get(record.action)
        if adapter is None:
            updated = self._change_action(
                record,
                expected_states=_ACTION_STATES,
                next_state="UNKNOWN",
                attempt_count=record.attempt_count,
                postcondition={"status": "UNKNOWN"},
                error={"code": "RECOVERY_ADAPTER_MISSING"},
            )
            residual = (
                {
                    "action": record.action,
                    "action_id": record.id,
                    "reason": "ADAPTER_MISSING",
                },
            )
            return (
                updated,
                residual,
                {
                    "action_id": record.id,
                    "code": "RECOVERY_ADAPTER_MISSING",
                },
            )

        request = _request_from_record(record, attempt=record.attempt_count + 1)
        inspection = await self._inspect(adapter, request)
        if inspection.status == "CONVERGED":
            updated = self._change_action(
                record,
                expected_states=_ACTION_STATES,
                next_state="SUCCEEDED",
                attempt_count=record.attempt_count,
                postcondition=_inspection_json(inspection),
                error={},
            )
            return updated, (), None
        if inspection.status == "UNKNOWN":
            updated = self._change_action(
                record,
                expected_states=_ACTION_STATES,
                next_state="UNKNOWN",
                attempt_count=record.attempt_count,
                postcondition=_inspection_json(inspection),
                error={"code": "RECOVERY_POSTCONDITION_UNKNOWN"},
            )
            return (
                updated,
                inspection.residual_resources,
                {
                    "action_id": record.id,
                    "code": "RECOVERY_POSTCONDITION_UNKNOWN",
                },
            )

        executing = self._change_action(
            record,
            expected_states=_ACTION_STATES,
            next_state="EXECUTING",
            attempt_count=record.attempt_count + 1,
            postcondition=_inspection_json(inspection),
            error={},
        )
        request = _request_from_record(executing, attempt=executing.attempt_count)
        execution_failed = False
        try:
            await adapter.execute(request)
        except Exception:
            execution_failed = True
        final_inspection = await self._inspect(adapter, request)
        if final_inspection.status == "CONVERGED":
            updated = self._change_action(
                executing,
                expected_states=("EXECUTING",),
                next_state="SUCCEEDED",
                attempt_count=executing.attempt_count,
                postcondition=_inspection_json(final_inspection),
                error={},
            )
            return updated, (), None
        code = (
            "RECOVERY_POSTCONDITION_UNKNOWN"
            if final_inspection.status == "UNKNOWN"
            else "RECOVERY_ACTION_FAILED"
            if execution_failed
            else "RECOVERY_POSTCONDITION_NOT_CONVERGED"
        )
        next_state = "UNKNOWN" if final_inspection.status == "UNKNOWN" else "FAILED"
        updated = self._change_action(
            executing,
            expected_states=("EXECUTING",),
            next_state=next_state,
            attempt_count=executing.attempt_count,
            postcondition=_inspection_json(final_inspection),
            error={"code": code},
        )
        return (
            updated,
            final_inspection.residual_resources,
            {
                "action_id": record.id,
                "code": code,
            },
        )

    @staticmethod
    async def _inspect(
        adapter: RecoveryAdapter,
        request: RecoveryRequest,
    ) -> RecoveryInspection:
        try:
            inspection = await adapter.inspect(request)
        except Exception:
            return RecoveryInspection(
                status="UNKNOWN",
                details={"code": "RECOVERY_INSPECTION_FAILED"},
            )
        if not isinstance(inspection, RecoveryInspection):
            return RecoveryInspection(
                status="UNKNOWN",
                details={"code": "RECOVERY_INSPECTION_INVALID"},
            )
        return inspection

    def _change_action(
        self,
        record: RecoveryJournalRecord,
        *,
        expected_states: tuple[str, ...],
        next_state: str,
        attempt_count: int,
        postcondition: Mapping[str, object],
        error: Mapping[str, object],
    ) -> RecoveryJournalRecord:
        try:
            return self._store.change_recovery_action(
                record.id,
                expected_states=expected_states,
                next_state=next_state,
                attempt_count=attempt_count,
                postcondition_json=canonical_json(dict(postcondition)),
                error_json=canonical_json(dict(error)),
                updated_at_ns=self._clock_ns(),
            )
        except RepositoryError as cause:
            raise _translate_recovery_error(cause) from cause


def _request_from_record(record: RecoveryJournalRecord, *, attempt: int) -> RecoveryRequest:
    inputs = json.loads(record.inputs_json)
    if not isinstance(inputs, dict):
        raise RecoveryServiceError(
            "RECOVERY_PLAN_INVALID",
            "recovery inputs are not an object",
        )
    return RecoveryRequest(
        run_id=record.run_id,
        action_id=record.id,
        step_id=record.step_id,
        idempotency_key=record.idempotency_key,
        action=record.action,
        target=json.loads(record.target_json),
        inputs=inputs,
        attempt=attempt,
    )


def _inspection_json(inspection: RecoveryInspection) -> dict[str, object]:
    return {
        "details": dict(inspection.details),
        "residual_resources": list(inspection.residual_resources),
        "status": inspection.status,
    }


def _require_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise RecoveryServiceError("RECOVERY_INPUT_INVALID", f"{label} is required")
    return value


def _translate_recovery_error(cause: RepositoryError) -> RecoveryServiceError:
    mapping = {
        "REPOSITORY_REFERENCE_INVALID": (
            "RECOVERY_REFERENCE_INVALID",
            "recovery references a missing record",
        ),
        "REPOSITORY_IDEMPOTENCY_CONFLICT": (
            "RECOVERY_IDEMPOTENCY_CONFLICT",
            "recovery idempotency key was reused",
        ),
        "REPOSITORY_STATE_CONFLICT": (
            "RECOVERY_STATE_CONFLICT",
            "recovery state changed before commit",
        ),
        "REPOSITORY_VERSION_CONFLICT": (
            "RECOVERY_VERSION_CONFLICT",
            "run state changed before recovery commit",
        ),
        "REPOSITORY_CLOSED": (
            "RECOVERY_STORE_UNAVAILABLE",
            "recovery store is unavailable",
        ),
    }
    code, message = mapping.get(
        cause.code,
        ("RECOVERY_INPUT_INVALID", "recovery command was rejected"),
    )
    return RecoveryServiceError(code, message, cause_code=cause.code)
