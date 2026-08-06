"""Immutable Run evidence manifest generation and live API comparison."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from netverify.domain import RunState, StepState
from netverify.evidence.completeness import (
    CompletenessError,
    CompletenessVerdict,
    completeness_verdict_from_payload,
    completeness_verdict_to_payload,
)
from netverify.evidence.counter_profile import (
    CounterEvidenceError,
    CounterEvidenceSnapshot,
    counter_snapshot_from_payload,
    counter_snapshot_to_payload,
)
from netverify.evidence.environment_snapshot import (
    EnvironmentSnapshot,
    EnvironmentSnapshotError,
    environment_snapshot_from_payload,
    environment_snapshot_to_payload,
)
from netverify.evidence.runtime_clock import (
    RuntimeClockError,
    RuntimeClockEvidence,
    runtime_clock_from_payload,
    runtime_clock_to_payload,
)
from netverify.storage import (
    EvidenceManifestRecord,
    RepositoryError,
    RunRecord,
    RunStateStore,
    ScenarioEvidenceStore,
    ScenarioVersionRecord,
    StepRunRecord,
    canonical_json,
    new_uuid7,
)

_RUN_TERMINAL = frozenset(
    {
        RunState.PASSED.value,
        RunState.FAILED.value,
        RunState.INCONCLUSIVE.value,
        RunState.ERROR.value,
        RunState.CANCELLED.value,
        RunState.ABORTED.value,
        RunState.ABORTED_ENGINE_CRASH.value,
    }
)
_STEP_TERMINAL = frozenset(
    {
        StepState.PASSED.value,
        StepState.FAILED.value,
        StepState.INCONCLUSIVE.value,
        StepState.ERROR.value,
        StepState.TIMED_OUT.value,
        StepState.SKIPPED.value,
        StepState.NOT_APPLICABLE.value,
        StepState.CANCELLED.value,
    }
)
_HASH_CHARACTERS = frozenset("0123456789abcdef")


class EvidenceServiceError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SaveScenarioVersion:
    project_id: str
    scenario_id: str
    schema_version: str
    canonical_yaml: str
    created_by: str


@dataclass(frozen=True, slots=True)
class CommitRunEvidence:
    run_id: str
    test_case_id: str
    parameter_hash: str
    inventory_snapshot: Mapping[str, object]
    actor: str
    idempotency_key: str
    effective_config_snapshot: Mapping[str, object] = field(default_factory=dict)
    response_snapshot: Mapping[str, object] = field(default_factory=dict)
    action_plan_hash: str | None = None
    oracle_hash: str | None = None
    runtime_clock: RuntimeClockEvidence | None = None
    counter_evidence: CounterEvidenceSnapshot | None = None
    environment_snapshot: EnvironmentSnapshot | None = None
    completeness_verdict: CompletenessVerdict | None = None


@dataclass(frozen=True, slots=True)
class ManifestCommitResult:
    manifest: EvidenceManifestRecord
    replayed: bool


@dataclass(frozen=True, slots=True)
class EvidenceVerification:
    manifest: EvidenceManifestRecord
    valid: bool
    issues: tuple[str, ...]


@runtime_checkable
class EvidenceService(Protocol):
    def save_scenario_version(
        self,
        command: SaveScenarioVersion,
    ) -> ScenarioVersionRecord: ...

    def get_scenario_version(
        self,
        scenario_version_id: str,
    ) -> ScenarioVersionRecord | None: ...

    def commit_run_evidence(
        self,
        command: CommitRunEvidence,
    ) -> ManifestCommitResult: ...

    def get_manifest(self, run_id: str) -> EvidenceManifestRecord | None: ...

    def verify_manifest(self, run_id: str) -> EvidenceVerification: ...


class RepositoryEvidenceService(EvidenceService):
    """Build immutable manifests from the same Run/Step records served by the API."""

    def __init__(
        self,
        store: ScenarioEvidenceStore,
        state_store: RunStateStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, ScenarioEvidenceStore):
            raise TypeError("store must implement ScenarioEvidenceStore")
        if not isinstance(state_store, RunStateStore):
            raise TypeError("state_store must implement RunStateStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("evidence factories must be callable")
        self._store = store
        self._state_store = state_store
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def save_scenario_version(
        self,
        command: SaveScenarioVersion,
    ) -> ScenarioVersionRecord:
        if not isinstance(command, SaveScenarioVersion):
            raise TypeError("command must be SaveScenarioVersion")
        _required_text(command.project_id, "project_id")
        _required_text(command.scenario_id, "scenario_id")
        _required_text(command.schema_version, "schema_version")
        _required_text(command.created_by, "created_by")
        if not isinstance(command.canonical_yaml, str) or not command.canonical_yaml:
            raise EvidenceServiceError(
                "SCENARIO_SOURCE_REQUIRED",
                "canonical scenario YAML is required",
            )
        record = ScenarioVersionRecord(
            id=self._id_factory(),
            project_id=command.project_id,
            scenario_id=command.scenario_id,
            schema_version=command.schema_version,
            content_yaml=command.canonical_yaml,
            sha256=hashlib.sha256(command.canonical_yaml.encode()).hexdigest(),
            created_by=command.created_by,
            created_at_ns=self._clock_ns(),
        )
        self._mutate(lambda: self._store.add_scenario_version(record))
        return record

    def get_scenario_version(
        self,
        scenario_version_id: str,
    ) -> ScenarioVersionRecord | None:
        return self._read(lambda: self._store.get_scenario_version(scenario_version_id))

    def commit_run_evidence(
        self,
        command: CommitRunEvidence,
    ) -> ManifestCommitResult:
        if not isinstance(command, CommitRunEvidence):
            raise TypeError("command must be CommitRunEvidence")
        _required_text(command.test_case_id, "test_case_id")
        _required_text(command.actor, "actor")
        _required_text(command.idempotency_key, "idempotency_key")
        _require_hash(command.parameter_hash, "parameter_hash")
        if (command.action_plan_hash is None) != (command.oracle_hash is None):
            raise EvidenceServiceError(
                "EXECUTION_HASH_PAIR_REQUIRED",
                "action plan and oracle hashes must be supplied together",
            )
        if command.action_plan_hash is not None:
            _require_hash(command.action_plan_hash, "action_plan_hash")
            _require_hash(command.oracle_hash, "oracle_hash")
        inventory_json = _service_json(dict(command.inventory_snapshot))
        inventory_hash = hashlib.sha256(inventory_json.encode()).hexdigest()
        effective_config_json = _service_json(dict(command.effective_config_snapshot))
        effective_config_hash = hashlib.sha256(effective_config_json.encode()).hexdigest()
        response_json = _service_json(dict(command.response_snapshot))
        response_hash = hashlib.sha256(response_json.encode()).hexdigest()
        runtime_clock_payload = (
            None
            if command.runtime_clock is None
            else runtime_clock_to_payload(command.runtime_clock)
        )
        counter_evidence_payload = (
            None
            if command.counter_evidence is None
            else counter_snapshot_to_payload(command.counter_evidence)
        )
        environment_snapshot_payload = (
            None
            if command.environment_snapshot is None
            else environment_snapshot_to_payload(command.environment_snapshot)
        )
        completeness_verdict_payload = (
            None
            if command.completeness_verdict is None
            else completeness_verdict_to_payload(command.completeness_verdict)
        )
        run = self._read(lambda: self._state_store.get_run(command.run_id))
        if run is None:
            raise EvidenceServiceError("RUN_NOT_FOUND", "run does not exist")
        if run.state not in _RUN_TERMINAL:
            raise EvidenceServiceError(
                "RUN_NOT_TERMINAL",
                "evidence manifest can be committed only for a terminal run",
            )
        if (
            command.completeness_verdict is not None
            and command.completeness_verdict.final_state.value != run.state
        ):
            raise EvidenceServiceError(
                "RUN_COMPLETENESS_VERDICT_MISMATCH",
                "Run terminal state must match the completeness verdict final state",
            )
        scenario = self._read(lambda: self._store.get_scenario_version(run.scenario_version_id))
        if scenario is None or scenario.project_id != run.project_id:
            raise EvidenceServiceError(
                "SCENARIO_VERSION_NOT_FOUND",
                "run scenario version does not exist in its project",
            )
        steps = self._all_steps(run.id)
        if any(step.state not in _STEP_TERMINAL for step in steps):
            raise EvidenceServiceError(
                "STEP_NOT_TERMINAL",
                "all Run steps must be terminal before manifest commit",
            )
        command_hash = hashlib.sha256(
            _service_json(
                {
                    "actor": command.actor,
                    "action_plan_hash": command.action_plan_hash,
                    "counter_evidence": counter_evidence_payload,
                    "completeness_verdict": completeness_verdict_payload,
                    "effective_config_hash": effective_config_hash,
                    "environment_snapshot": environment_snapshot_payload,
                    "idempotency_key": command.idempotency_key,
                    "inventory_snapshot_hash": inventory_hash,
                    "oracle_hash": command.oracle_hash,
                    "parameter_hash": command.parameter_hash,
                    "response_snapshot_hash": response_hash,
                    "run_id": command.run_id,
                    "runtime_clock": runtime_clock_payload,
                    "test_case_id": command.test_case_id,
                }
            ).encode()
        ).hexdigest()
        existing = self.get_manifest(run.id)
        if existing is not None:
            existing_payload = _manifest_payload(existing)
            commit = existing_payload.get("commit")
            if not isinstance(commit, dict) or (
                commit.get("idempotency_key") != command.idempotency_key
                or commit.get("command_hash") != command_hash
            ):
                raise EvidenceServiceError(
                    "EVIDENCE_IDEMPOTENCY_CONFLICT",
                    "Run evidence was already committed by another command",
                )
            return ManifestCommitResult(manifest=existing, replayed=True)

        committed_at_ns = self._clock_ns()
        payload = {
            "commit": {
                "command_hash": command_hash,
                "committed_at_ns": committed_at_ns,
                "generation": 1,
                "idempotency_key": command.idempotency_key,
            },
            "completeness": {
                "completeness_verdict": (
                    "known" if completeness_verdict_payload is not None else "unknown"
                ),
                "counter_evidence": (
                    "known" if counter_evidence_payload is not None else "unknown"
                ),
                "effective_config_snapshot": "known",
                "environment_snapshot": (
                    "known" if environment_snapshot_payload is not None else "unknown"
                ),
                "inventory_snapshot": "known",
                "run_record": "known",
                "response_snapshot": "known",
                "runtime_clock": ("known" if runtime_clock_payload is not None else "unknown"),
                "scenario_version": "known",
                "step_records": "known",
            },
            "inputs": {
                "action_plan_hash": command.action_plan_hash,
                "actor": command.actor,
                "effective_config_hash": effective_config_hash,
                "effective_config_snapshot": json.loads(effective_config_json),
                "inventory_snapshot": json.loads(inventory_json),
                "inventory_snapshot_hash": inventory_hash,
                "oracle_hash": command.oracle_hash,
                "parameter_hash": command.parameter_hash,
                "test_case_id": command.test_case_id,
            },
            "counter_evidence": counter_evidence_payload,
            "completeness_verdict": completeness_verdict_payload,
            "environment_snapshot": environment_snapshot_payload,
            "observations": {
                "response_snapshot": json.loads(response_json),
                "response_snapshot_hash": response_hash,
            },
            "run": _run_payload(run),
            "runtime_clock": runtime_clock_payload,
            "scenario": _scenario_payload(scenario),
            "schema_version": "evidence-manifest/v1",
            "steps": [_step_payload(step) for step in steps],
        }
        manifest_json = _service_json(payload)
        record = EvidenceManifestRecord(
            id=self._id_factory(),
            run_id=run.id,
            schema_version=1,
            generation=1,
            manifest_json=manifest_json,
            manifest_sha256=hashlib.sha256(manifest_json.encode()).hexdigest(),
            committed_at_ns=committed_at_ns,
        )
        self._mutate(lambda: self._store.add_evidence_manifest(record))
        return ManifestCommitResult(manifest=record, replayed=False)

    def get_manifest(self, run_id: str) -> EvidenceManifestRecord | None:
        return self._read(lambda: self._store.get_evidence_manifest(run_id))

    def verify_manifest(self, run_id: str) -> EvidenceVerification:
        manifest = self.get_manifest(run_id)
        if manifest is None:
            raise EvidenceServiceError(
                "EVIDENCE_MANIFEST_NOT_FOUND",
                "Run evidence manifest does not exist",
            )
        issues: list[str] = []
        expected_hash = hashlib.sha256(manifest.manifest_json.encode()).hexdigest()
        if manifest.manifest_sha256 != expected_hash:
            issues.append("MANIFEST_HASH_MISMATCH")
        payload = _manifest_payload(manifest)
        run = self._read(lambda: self._state_store.get_run(run_id))
        if run is None or payload.get("run") != _run_payload(run):
            issues.append("RUN_RECORD_MISMATCH")
        scenario = (
            None
            if run is None
            else self._read(lambda: self._store.get_scenario_version(run.scenario_version_id))
        )
        if scenario is None or payload.get("scenario") != _scenario_payload(scenario):
            issues.append("SCENARIO_VERSION_MISMATCH")
        steps = () if run is None else self._all_steps(run.id)
        if payload.get("steps") != [_step_payload(step) for step in steps]:
            issues.append("STEP_RECORD_MISMATCH")
        inputs = payload.get("inputs")
        if not isinstance(inputs, dict):
            issues.append("INPUT_SNAPSHOT_INVALID")
        else:
            inventory = inputs.get("inventory_snapshot")
            try:
                inventory_json = _service_json(inventory)
            except EvidenceServiceError:
                issues.append("INVENTORY_SNAPSHOT_INVALID")
            else:
                if (
                    inputs.get("inventory_snapshot_hash")
                    != hashlib.sha256(inventory_json.encode()).hexdigest()
                ):
                    issues.append("INVENTORY_SNAPSHOT_HASH_MISMATCH")
            effective_config = inputs.get("effective_config_snapshot")
            try:
                effective_config_json = _service_json(effective_config)
            except EvidenceServiceError:
                issues.append("EFFECTIVE_CONFIG_SNAPSHOT_INVALID")
            else:
                if (
                    inputs.get("effective_config_hash")
                    != hashlib.sha256(effective_config_json.encode()).hexdigest()
                ):
                    issues.append("EFFECTIVE_CONFIG_SNAPSHOT_HASH_MISMATCH")
            action_plan_hash = inputs.get("action_plan_hash")
            oracle_hash = inputs.get("oracle_hash")
            if (action_plan_hash is None) != (oracle_hash is None):
                issues.append("EXECUTION_HASH_PAIR_INVALID")
            elif action_plan_hash is not None and (
                not _is_hash(action_plan_hash) or not _is_hash(oracle_hash)
            ):
                issues.append("EXECUTION_HASH_INVALID")
        observations = payload.get("observations")
        if not isinstance(observations, dict):
            issues.append("OBSERVATION_SNAPSHOT_INVALID")
        else:
            response_snapshot = observations.get("response_snapshot")
            try:
                response_json = _service_json(response_snapshot)
            except EvidenceServiceError:
                issues.append("RESPONSE_SNAPSHOT_INVALID")
            else:
                if (
                    observations.get("response_snapshot_hash")
                    != hashlib.sha256(response_json.encode()).hexdigest()
                ):
                    issues.append("RESPONSE_SNAPSHOT_HASH_MISMATCH")
        runtime_clock_payload = payload.get("runtime_clock")
        completeness = payload.get("completeness")
        expected_clock_status = "unknown" if runtime_clock_payload is None else "known"
        if (
            not isinstance(completeness, dict)
            or completeness.get("runtime_clock") != expected_clock_status
        ):
            issues.append("RUNTIME_CLOCK_COMPLETENESS_INVALID")
        if runtime_clock_payload is not None:
            try:
                runtime_clock_from_payload(runtime_clock_payload)
            except (RuntimeClockError, TypeError):
                issues.append("RUNTIME_CLOCK_INVALID")
        counter_evidence_payload = payload.get("counter_evidence")
        expected_counter_status = "unknown" if counter_evidence_payload is None else "known"
        if (
            not isinstance(completeness, dict)
            or completeness.get("counter_evidence") != expected_counter_status
        ):
            issues.append("COUNTER_EVIDENCE_COMPLETENESS_INVALID")
        if counter_evidence_payload is not None:
            try:
                counter_snapshot_from_payload(counter_evidence_payload)
            except (CounterEvidenceError, TypeError):
                issues.append("COUNTER_EVIDENCE_INVALID")
        completeness_verdict_payload = payload.get("completeness_verdict")
        expected_verdict_status = "unknown" if completeness_verdict_payload is None else "known"
        if (
            not isinstance(completeness, dict)
            or completeness.get("completeness_verdict") != expected_verdict_status
        ):
            issues.append("COMPLETENESS_VERDICT_STATUS_INVALID")
        if completeness_verdict_payload is not None:
            try:
                verdict = completeness_verdict_from_payload(completeness_verdict_payload)
            except (CompletenessError, TypeError):
                issues.append("COMPLETENESS_VERDICT_INVALID")
            else:
                if run is None or verdict.final_state.value != run.state:
                    issues.append("COMPLETENESS_VERDICT_RUN_STATE_MISMATCH")
        environment_snapshot_payload = payload.get("environment_snapshot")
        expected_environment_status = "unknown" if environment_snapshot_payload is None else "known"
        if (
            not isinstance(completeness, dict)
            or completeness.get("environment_snapshot") != expected_environment_status
        ):
            issues.append("ENVIRONMENT_SNAPSHOT_COMPLETENESS_INVALID")
        if environment_snapshot_payload is not None:
            try:
                environment_snapshot_from_payload(environment_snapshot_payload)
            except (EnvironmentSnapshotError, TypeError):
                issues.append("ENVIRONMENT_SNAPSHOT_INVALID")
        return EvidenceVerification(
            manifest=manifest,
            valid=not issues,
            issues=tuple(issues),
        )

    def _all_steps(self, run_id: str) -> tuple[StepRunRecord, ...]:
        records: list[StepRunRecord] = []
        cursor: str | None = None
        while True:
            page_cursor = cursor
            page = self._read(
                lambda after_id=page_cursor: self._state_store.list_step_runs(
                    run_id,
                    after_id=after_id,
                    limit=200,
                )
            )
            records.extend(page)
            if len(page) < 200:
                return tuple(records)
            cursor = page[-1].id

    def _read[T](self, operation: Callable[[], T]) -> T:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause

    def _mutate(self, operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause


def _run_payload(record: RunRecord) -> dict[str, object]:
    return {
        "cleanup_status": record.cleanup_status,
        "ended_at_ns": record.ended_at_ns,
        "id": record.id,
        "project_id": record.project_id,
        "recovery_errors": json.loads(record.recovery_errors_json),
        "residual_resources": json.loads(record.residual_resources_json),
        "scenario_version_id": record.scenario_version_id,
        "seed": record.seed,
        "started_at_ns": record.started_at_ns,
        "state": record.state,
        "state_version": record.state_version,
        "terminal_reason_code": record.terminal_reason_code,
    }


def _step_payload(record: StepRunRecord) -> dict[str, object]:
    return {
        "action": record.action,
        "attempts": record.attempts,
        "id": record.id,
        "outcome_owner": record.outcome_owner,
        "parent_id": record.parent_id,
        "reason_code": record.reason_code,
        "run_id": record.run_id,
        "state": record.state,
        "state_version": record.state_version,
        "step_key": record.step_key,
        "timeout_owner": record.timeout_owner,
    }


def _scenario_payload(record: ScenarioVersionRecord) -> dict[str, object]:
    return {
        "created_at_ns": record.created_at_ns,
        "created_by": record.created_by,
        "id": record.id,
        "project_id": record.project_id,
        "scenario_id": record.scenario_id,
        "schema_version": record.schema_version,
        "sha256": record.sha256,
    }


def _manifest_payload(record: EvidenceManifestRecord) -> dict[str, object]:
    try:
        payload = json.loads(record.manifest_json)
    except json.JSONDecodeError as cause:
        raise EvidenceServiceError(
            "EVIDENCE_MANIFEST_CORRUPT",
            "stored evidence manifest is not valid JSON",
        ) from cause
    if not isinstance(payload, dict):
        raise EvidenceServiceError(
            "EVIDENCE_MANIFEST_CORRUPT",
            "stored evidence manifest root is invalid",
        )
    return payload


def _required_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise EvidenceServiceError(
            "EVIDENCE_INPUT_INVALID",
            f"{label} is required",
        )
    return value


def _require_hash(value: str, label: str) -> str:
    if not _is_hash(value):
        raise EvidenceServiceError(
            "EVIDENCE_HASH_INVALID",
            f"{label} must be a lowercase SHA-256",
        )
    return value


def _is_hash(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _HASH_CHARACTERS for character in value)
    )


def _service_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise _translate_repository_error(cause) from cause


def _translate_repository_error(cause: RepositoryError) -> EvidenceServiceError:
    mapping = {
        "REPOSITORY_CLOSED": (
            "EVIDENCE_STORE_UNAVAILABLE",
            "evidence store is unavailable",
        ),
        "REPOSITORY_CONFLICT": (
            "EVIDENCE_CONFLICT",
            "evidence identity already exists",
        ),
        "REPOSITORY_REFERENCE_INVALID": (
            "EVIDENCE_REFERENCE_INVALID",
            "evidence references a missing record",
        ),
    }
    code, message = mapping.get(
        cause.code,
        ("EVIDENCE_INPUT_INVALID", "evidence mutation was rejected"),
    )
    return EvidenceServiceError(code, message, cause_code=cause.code)
