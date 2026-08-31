"""Typed repository boundaries with a local SQLite E1 implementation."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import astuple, dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

_RUN_TERMINAL_STATES = (
    "PASSED",
    "FAILED",
    "INCONCLUSIVE",
    "ERROR",
    "CANCELLED",
    "ABORTED",
    "ABORTED_ENGINE_CRASH",
)
_STEP_TERMINAL_STATES = (
    "PASSED",
    "FAILED",
    "INCONCLUSIVE",
    "ERROR",
    "TIMED_OUT",
    "SKIPPED",
    "NOT_APPLICABLE",
    "CANCELLED",
)


class RepositoryError(RuntimeError):
    """Stable storage boundary failure without SQL or row contents."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class RepositoryLimits:
    """Hard limits applied before SQLite mutation."""

    busy_timeout_ms: int = 5000
    max_page_size: int = 200
    max_json_bytes: int = 1024 * 1024
    max_bulk_batch: int = 1000
    max_text_bytes: int = 4096

    def __post_init__(self) -> None:
        for value in (
            self.busy_timeout_ms,
            self.max_page_size,
            self.max_json_bytes,
            self.max_bulk_batch,
            self.max_text_bytes,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("repository limits must be positive integers")


@dataclass(frozen=True, slots=True)
class ProjectRecord:
    id: str
    name: str
    owner: str
    timezone: str
    tags_json: str = "[]"
    safety_policy_json: str = "{}"
    retention_json: str = "{}"
    schema_version: int = 1
    state_version: int = 0


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    id: str
    project_id: str
    name: str
    mgmt_host: str
    resolved_ip: str | None = None
    vendor: str | None = None
    product: str | None = None
    os: str | None = None
    release: str | None = None
    cli_mode: str | None = None
    tags_json: str = "[]"


@dataclass(frozen=True, slots=True)
class EndpointRecord:
    id: str
    device_id: str
    protocol: str
    role: str
    host: str
    port: int
    transport: str
    address_family: str
    timeout_ms: int
    scope_id: str | None = None
    trust_policy_json: str = "{}"
    credential_ref_id: str | None = None


@dataclass(frozen=True, slots=True)
class BulkObservation:
    id: str
    project_id: str
    protocol: str
    schema_version: int
    received_at_ns: int
    payload_json: str


@dataclass(frozen=True, slots=True)
class ScenarioVersionRecord:
    id: str
    project_id: str
    scenario_id: str
    schema_version: str
    content_yaml: str
    sha256: str
    created_by: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class EvidenceManifestRecord:
    id: str
    run_id: str
    schema_version: int
    generation: int
    manifest_json: str
    manifest_sha256: str
    committed_at_ns: int


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    id: str
    kind: str
    path: str
    media_type: str
    schema_version: str
    size_bytes: int
    hash_kind: str
    content_sha256: str
    classification: str
    encryption_json: str | None
    redaction_state: str
    provenance_json: str
    state: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class ArtifactLinkRecord:
    artifact_id: str
    owner_kind: str
    owner_id: str
    relation: str
    segment_id: str | None = None
    row_id: str | None = None


@dataclass(frozen=True, slots=True)
class CounterProfileRecord:
    profile_id: str
    schema_version: str
    profile_json: str
    profile_sha256: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class CounterSampleRecord:
    id: str
    run_id: str
    profile_id: str
    stage: str
    chain: str
    host_id: str
    measurement_window_id: str
    window_sequence: int
    unit: str
    status: str
    envelope_json: str
    envelope_sha256: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class ApiCommandRecord:
    idempotency_key: str
    command_hash: str
    state: str
    response_status: int | None
    response_body_json: str | None
    response_headers_json: str | None
    created_at_ns: int
    completed_at_ns: int | None


@dataclass(frozen=True, slots=True)
class ApiAuditRecord:
    id: str
    request_id: str
    actor: str
    action: str
    target: str
    outcome: str
    status: int
    error_code: str | None
    details_redacted_json: str
    timestamp_ns: int
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True, slots=True)
class ApiEventRecord:
    id: str
    sequence: int
    event_class: str
    kind: str
    payload_json: str
    created_at_ns: int


@dataclass(frozen=True, slots=True)
class RecoveryJournalRecord:
    id: str
    sequence: int
    run_id: str
    step_id: str | None
    idempotency_key: str
    plan_hash: str
    action: str
    target_json: str
    inputs_json: str
    plan_resolved: bool
    mandatory: bool
    continue_on_error: bool
    state: str
    attempt_count: int
    postcondition_json: str
    error_json: str
    created_at_ns: int
    updated_at_ns: int


@dataclass(frozen=True, slots=True)
class RunRecoveryRecord:
    run_id: str
    trigger: str
    phase: str
    started_at_ns: int
    updated_at_ns: int
    completed_at_ns: int | None


@dataclass(frozen=True, slots=True)
class InventoryImportRecord:
    id: str
    project_id: str
    source_format: str
    input_sha256: str
    preview_hash: str
    base_project_version: int
    plan_json: str
    status: str
    created_at_ns: int
    committed_at_ns: int | None = None


@dataclass(frozen=True, slots=True)
class ListenerRecord:
    id: str
    owner_kind: str
    owner_run_id: str | None
    owner_manual_session_id: str | None
    protocol: str
    bind_host: str
    port: int
    transport: str
    lease_id: str
    lease_expires_at_ns: int
    worker_id: str | None
    worker_generation: int
    readiness_json: str
    state: str
    state_version: int
    created_at_ns: int
    updated_at_ns: int


@dataclass(frozen=True, slots=True)
class SessionRecord:
    id: str
    project_id: str
    run_id: str | None
    device_id: str
    protocol: str
    transport_session_id: str | None
    worker_generation: int
    state: str
    state_version: int
    created_at_ns: int
    updated_at_ns: int


@dataclass(frozen=True, slots=True)
class RunApprovalRecord:
    id: str
    run_id: str
    binding_hash: str
    decision: str
    approver: str
    issued_at_ns: int
    expires_at_ns: int
    expected_run_state_version: int
    policy_hash: str
    audit_id: str | None


@dataclass(frozen=True, slots=True)
class EventMatchRecord:
    id: str
    run_id: str
    step_id: str
    source: str
    window_start_ns: int
    window_end_ns: int
    collector_health: str
    health_required: int
    min_count: int
    max_count: int
    expected_sequence_json: str
    within_ns: int | None
    matched_count: int
    matched_event_ids_json: str
    observed_sequence_json: str
    duplicate_count: int
    wrong_source_count: int
    out_of_window_count: int
    verdict: str
    reason_code: str
    evaluated_at_ns: int


@dataclass(frozen=True, slots=True)
class RunRecord:
    id: str
    project_id: str
    scenario_version_id: str
    state: str
    state_version: int
    seed: int
    terminal_reason_code: str | None = None
    started_at_ns: int | None = None
    ended_at_ns: int | None = None
    cleanup_status: str | None = None
    residual_resources_json: str = "[]"
    recovery_errors_json: str = "[]"
    approval_binding_hash: str | None = None
    approval_policy_hash: str | None = None
    approval_expires_at_ns: int | None = None


@dataclass(frozen=True, slots=True)
class StepRunRecord:
    id: str
    run_id: str
    step_key: str
    action: str
    state: str
    state_version: int
    parent_id: str | None = None
    reason_code: str | None = None
    outcome_owner: str | None = None
    timeout_owner: str | None = None
    attempts: int = 0


@dataclass(frozen=True, slots=True)
class RunStateChange:
    idempotency_key: str
    command_hash: str
    run_id: str
    expected_state: str
    expected_state_version: int
    next_state: str
    terminal_reason_code: str | None
    started_at_ns: int | None
    ended_at_ns: int | None
    cleanup_status: str | None
    residual_resources_json: str
    recovery_errors_json: str


@dataclass(frozen=True, slots=True)
class StepStateChange:
    idempotency_key: str
    command_hash: str
    step_id: str
    expected_state: str
    expected_state_version: int
    next_state: str
    reason_code: str
    outcome_owner: str | None
    timeout_owner: str | None
    attempts: int


@dataclass(frozen=True, slots=True)
class RepositoryDiagnostics:
    schema_version: int
    journal_mode: str
    foreign_keys: bool
    busy_timeout_ms: int


@runtime_checkable
class Repository(Protocol):
    """Metadata access contract used by Engine/API code."""

    def add_project(self, record: ProjectRecord) -> None: ...

    def get_project(self, project_id: str) -> ProjectRecord | None: ...

    def list_projects(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ProjectRecord, ...]: ...

    def add_device(self, record: DeviceRecord) -> None: ...

    def get_device(self, device_id: str) -> DeviceRecord | None: ...

    def list_devices(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[DeviceRecord, ...]: ...

    def delete_device(self, device_id: str) -> bool: ...

    def add_endpoint(self, record: EndpointRecord) -> None: ...

    def get_endpoint(self, endpoint_id: str) -> EndpointRecord | None: ...

    def list_endpoints(
        self,
        device_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EndpointRecord, ...]: ...


@runtime_checkable
class BulkObservationStore(Protocol):
    """Replaceable low-rate observation boundary for the E1 SQLite phase."""

    def append_observations(self, observations: Iterable[BulkObservation]) -> None: ...

    def list_observations(
        self,
        project_id: str,
        *,
        protocol: str | None = None,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[BulkObservation, ...]: ...

    def delete_observations(self, project_id: str, *, protocol: str) -> int: ...


@runtime_checkable
class RunStateStore(Protocol):
    """Durable Run/Step state and compare-and-set contract."""

    def add_run(self, record: RunRecord) -> None: ...

    def get_run(self, run_id: str) -> RunRecord | None: ...

    def list_runs(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[RunRecord, ...]: ...

    def add_step_run(
        self,
        record: StepRunRecord,
        *,
        allowed_run_states: tuple[str, ...],
    ) -> None: ...

    def get_step_run(self, step_id: str) -> StepRunRecord | None: ...

    def list_step_runs(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[StepRunRecord, ...]: ...

    def change_run_state(self, change: RunStateChange) -> tuple[RunRecord, bool]: ...

    def change_run_state_with_approval(
        self,
        change: RunStateChange,
        approval: RunApprovalRecord,
    ) -> tuple[RunRecord, bool]: ...

    def change_step_state(
        self,
        change: StepStateChange,
    ) -> tuple[StepRunRecord, bool]: ...


@runtime_checkable
class ScenarioEvidenceStore(Protocol):
    """Immutable Scenario versions and one committed manifest per Run."""

    def add_scenario_version(self, record: ScenarioVersionRecord) -> None: ...

    def get_scenario_version(
        self,
        scenario_version_id: str,
    ) -> ScenarioVersionRecord | None: ...

    def list_scenario_versions(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ScenarioVersionRecord, ...]: ...

    def add_evidence_manifest(self, record: EvidenceManifestRecord) -> None: ...

    def get_evidence_manifest(self, run_id: str) -> EvidenceManifestRecord | None: ...


@runtime_checkable
class ArtifactIndexStore(Protocol):
    """Durable artifact metadata and polymorphic provenance links."""

    def add_artifact_index(
        self,
        record: ArtifactRecord,
        links: tuple[ArtifactLinkRecord, ...],
    ) -> None: ...

    def get_artifact(self, artifact_id: str) -> ArtifactRecord | None: ...

    def list_artifacts(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ArtifactRecord, ...]: ...

    def list_artifact_links(
        self,
        artifact_id: str,
    ) -> tuple[ArtifactLinkRecord, ...]: ...


@runtime_checkable
class CounterEvidenceStore(Protocol):
    """Durable stage-counter profiles and lossless envelope snapshots."""

    def add_counter_snapshot(
        self,
        profile: CounterProfileRecord,
        samples: tuple[CounterSampleRecord, ...],
    ) -> None: ...

    def get_counter_profile(self, profile_id: str) -> CounterProfileRecord | None: ...

    def list_counter_samples(
        self,
        run_id: str,
        profile_id: str,
        measurement_window_id: str,
        window_sequence: int,
    ) -> tuple[CounterSampleRecord, ...]: ...


@runtime_checkable
class ApiRuntimeStore(Protocol):
    """Durable Local API commands, hash-chain audit and stream events."""

    def reserve_api_command(
        self,
        record: ApiCommandRecord,
    ) -> tuple[ApiCommandRecord, bool]: ...

    def complete_api_command(self, record: ApiCommandRecord) -> ApiCommandRecord: ...

    def get_api_command(self, idempotency_key: str) -> ApiCommandRecord | None: ...

    def append_api_audit(self, record: ApiAuditRecord) -> None: ...

    def get_latest_api_audit(self) -> ApiAuditRecord | None: ...

    def list_api_audit(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ApiAuditRecord, ...]: ...

    def append_api_event(self, record: ApiEventRecord) -> ApiEventRecord: ...

    def list_api_events(
        self,
        *,
        after_sequence: int = 0,
        event_classes: tuple[str, ...] | None = None,
        limit: int = 200,
    ) -> tuple[ApiEventRecord, ...]: ...


@runtime_checkable
class ScenarioRecoveryStore(Protocol):
    """Durable compensation decisions and atomic crash finalization."""

    def get_run(self, run_id: str) -> RunRecord | None: ...

    def plan_recovery_action(
        self,
        record: RecoveryJournalRecord,
    ) -> tuple[RecoveryJournalRecord, bool]: ...

    def list_recovery_actions(
        self,
        run_id: str,
    ) -> tuple[RecoveryJournalRecord, ...]: ...

    def change_recovery_action(
        self,
        action_id: str,
        *,
        expected_states: tuple[str, ...],
        next_state: str,
        attempt_count: int,
        postcondition_json: str,
        error_json: str,
        updated_at_ns: int,
    ) -> RecoveryJournalRecord: ...

    def begin_run_recovery(
        self,
        run_id: str,
        *,
        trigger: str = "CRASH",
        now_ns: int,
    ) -> RunRecoveryRecord: ...

    def set_run_recovery_phase(
        self,
        run_id: str,
        *,
        phase: str,
        now_ns: int,
    ) -> RunRecoveryRecord: ...

    def list_recoverable_runs(self, *, limit: int = 200) -> tuple[RunRecord, ...]: ...

    def finalize_run_recovery(
        self,
        run_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        terminal_state: str,
        terminal_reason_code: str,
        cleanup_status: str,
        residual_resources_json: str,
        recovery_errors_json: str,
        ended_at_ns: int,
        now_ns: int,
    ) -> RunRecord: ...


@runtime_checkable
class ControlStore(Protocol):
    """Inventory import and API-owned listener/session resources."""

    def add_inventory_import(self, record: InventoryImportRecord) -> None: ...

    def get_inventory_import(self, import_id: str) -> InventoryImportRecord | None: ...

    def commit_inventory_import(
        self,
        import_id: str,
        *,
        preview_hash: str,
        expected_project_version: int,
        devices: tuple[DeviceRecord, ...],
        endpoints: tuple[EndpointRecord, ...],
        committed_at_ns: int,
    ) -> tuple[InventoryImportRecord, ProjectRecord]: ...

    def add_listener(self, record: ListenerRecord) -> None: ...

    def get_listener(self, listener_id: str) -> ListenerRecord | None: ...

    def list_listeners(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ListenerRecord, ...]: ...

    def change_listener_state(
        self,
        listener_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        next_state: str,
        worker_id: str | None,
        worker_generation: int,
        readiness_json: str,
        updated_at_ns: int,
    ) -> ListenerRecord: ...

    def add_session(self, record: SessionRecord) -> None: ...

    def get_session(self, session_id: str) -> SessionRecord | None: ...

    def list_sessions(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[SessionRecord, ...]: ...

    def change_session_state(
        self,
        session_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        next_state: str,
        transport_session_id: str | None,
        worker_generation: int,
        updated_at_ns: int,
    ) -> SessionRecord: ...

    def has_active_run_resources(self, run_id: str) -> bool: ...

    def has_active_session_listeners(self, session_id: str) -> bool: ...


@runtime_checkable
class EventMatchStore(Protocol):
    """Durable event matcher criteria, health, observations and verdicts."""

    def add_event_match(self, record: EventMatchRecord) -> None: ...

    def get_event_match(self, match_id: str) -> EventMatchRecord | None: ...

    def list_event_matches(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EventMatchRecord, ...]: ...

    def add_run_approval(self, record: RunApprovalRecord) -> None: ...


def canonical_json(value: object) -> str:
    """Return deterministic JSON or fail before repository mutation."""

    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as cause:
        raise RepositoryError(
            "REPOSITORY_JSON_INVALID",
            "repository JSON value is not canonically serializable",
        ) from cause


def _recovery_journal_from_row(row: sqlite3.Row) -> RecoveryJournalRecord:
    values = dict(row)
    values["plan_resolved"] = bool(values["plan_resolved"])
    values["mandatory"] = bool(values["mandatory"])
    values["continue_on_error"] = bool(values["continue_on_error"])
    return RecoveryJournalRecord(**values)


def new_uuid7(*, unix_ms: int | None = None, random_bits: int | None = None) -> str:
    """Generate a UUIDv7 string using a caller-injectable deterministic source."""

    timestamp = time.time_ns() // 1_000_000 if unix_ms is None else unix_ms
    randomness = secrets.randbits(74) if random_bits is None else random_bits
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 0
        or timestamp >= 1 << 48
    ):
        raise ValueError("UUIDv7 unix_ms must fit in 48 unsigned bits")
    if (
        isinstance(randomness, bool)
        or not isinstance(randomness, int)
        or randomness < 0
        or randomness >= 1 << 74
    ):
        raise ValueError("UUIDv7 random_bits must fit in 74 unsigned bits")
    random_a = randomness >> 62
    random_b = randomness & ((1 << 62) - 1)
    value = (timestamp << 80) | (0x7 << 76) | (random_a << 64) | (0b10 << 62) | random_b
    return str(uuid.UUID(int=value))


def _validate_uuid7(value: str, *, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be str")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as cause:
        raise RepositoryError(
            "REPOSITORY_ID_INVALID",
            f"{label} must be a canonical UUIDv7",
        ) from cause
    if parsed.version != 7 or str(parsed) != value:
        raise RepositoryError(
            "REPOSITORY_ID_INVALID",
            f"{label} must be a canonical UUIDv7",
        )
    return value


def _validate_text(
    value: str,
    *,
    label: str,
    max_bytes: int,
    optional: bool = False,
) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{label} must be str")
    if not value or value != value.strip() or len(value.encode()) > max_bytes:
        raise RepositoryError(
            "REPOSITORY_TEXT_INVALID",
            f"{label} must be non-empty, trimmed, and within its byte limit",
        )
    return value


def _validate_json_text(
    value: str,
    *,
    label: str,
    max_bytes: int,
    expected_type: type,
) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be str")
    if len(value.encode()) > max_bytes:
        raise RepositoryError(
            "REPOSITORY_JSON_SIZE_LIMIT",
            f"{label} exceeds its configured byte limit",
        )
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as cause:
        raise RepositoryError(
            "REPOSITORY_JSON_INVALID",
            f"{label} must be valid JSON",
        ) from cause
    if not isinstance(parsed, expected_type) or canonical_json(parsed) != value:
        raise RepositoryError(
            "REPOSITORY_JSON_NOT_CANONICAL",
            f"{label} must use canonical JSON with the required root type",
        )
    return value


def _validate_sha256(value: str, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise RepositoryError(
            "REPOSITORY_HASH_INVALID",
            f"{label} must be a lowercase SHA-256",
        )
    return value


class SqliteRepository(
    Repository,
    BulkObservationStore,
    RunStateStore,
    ScenarioEvidenceStore,
    ArtifactIndexStore,
    CounterEvidenceStore,
    ApiRuntimeStore,
    ScenarioRecoveryStore,
    ControlStore,
    EventMatchStore,
):
    """SQLite implementation hidden behind repository contracts."""

    _SCHEMA_VERSION = 9

    def __init__(
        self,
        path: Path | str,
        *,
        limits: RepositoryLimits | None = None,
    ) -> None:
        self._limits = limits or RepositoryLimits()
        self._path = Path(path)
        if str(path) == ":memory:" or not self._path.is_absolute():
            raise RepositoryError(
                "REPOSITORY_PATH_INVALID",
                "SQLite repository path must be an absolute filesystem path",
            )
        if not self._path.parent.is_dir():
            raise RepositoryError(
                "REPOSITORY_PARENT_REQUIRED",
                "SQLite repository parent directory must already exist",
            )
        try:
            self._connection = sqlite3.connect(
                self._path,
                check_same_thread=False,
                isolation_level=None,
                timeout=self._limits.busy_timeout_ms / 1000,
            )
        except sqlite3.Error as cause:
            raise RepositoryError(
                "REPOSITORY_OPEN_FAILED",
                "SQLite repository could not be opened",
            ) from cause
        self._connection.row_factory = sqlite3.Row
        self._transaction_lock = threading.RLock()
        self._closed = False
        try:
            self._configure()
            self._initialize_schema()
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    @property
    def path(self) -> Path:
        return self._path

    @property
    def diagnostics(self) -> RepositoryDiagnostics:
        self._require_open()
        journal_mode = str(self._connection.execute("PRAGMA journal_mode").fetchone()[0])
        foreign_keys = bool(self._connection.execute("PRAGMA foreign_keys").fetchone()[0])
        busy_timeout = int(self._connection.execute("PRAGMA busy_timeout").fetchone()[0])
        schema_version = int(
            self._connection.execute(
                "SELECT version FROM repository_schema WHERE singleton = 1"
            ).fetchone()[0]
        )
        return RepositoryDiagnostics(
            schema_version=schema_version,
            journal_mode=journal_mode.lower(),
            foreign_keys=foreign_keys,
            busy_timeout_ms=busy_timeout,
        )

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            self._connection.close()
            self._closed = True

    def __enter__(self) -> SqliteRepository:
        self._require_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def add_project(self, record: ProjectRecord) -> None:
        self._validate_project(record)
        self._insert(
            """
            INSERT INTO project (
                id, name, owner, timezone, tags_json, safety_policy_json,
                retention_json, schema_version, state_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.name,
                record.owner,
                record.timezone,
                record.tags_json,
                record.safety_policy_json,
                record.retention_json,
                record.schema_version,
                record.state_version,
            ),
        )

    def get_project(self, project_id: str) -> ProjectRecord | None:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        row = self._connection.execute(
            "SELECT * FROM project WHERE id = ?",
            (project_id,),
        ).fetchone()
        return ProjectRecord(**dict(row)) if row is not None else None

    def list_projects(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ProjectRecord, ...]:
        self._require_open()
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM project
            WHERE id > ?
            ORDER BY id
            LIMIT ?
            """,
            (cursor, page_size),
        ).fetchall()
        return tuple(ProjectRecord(**dict(row)) for row in rows)

    def add_device(self, record: DeviceRecord) -> None:
        self._validate_device(record)
        self._insert(
            """
            INSERT INTO device (
                id, project_id, name, mgmt_host, resolved_ip, vendor, product,
                os, release, cli_mode, tags_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.project_id,
                record.name,
                record.mgmt_host,
                record.resolved_ip,
                record.vendor,
                record.product,
                record.os,
                record.release,
                record.cli_mode,
                record.tags_json,
            ),
        )

    def get_device(self, device_id: str) -> DeviceRecord | None:
        self._require_open()
        _validate_uuid7(device_id, label="device id")
        row = self._connection.execute(
            "SELECT * FROM device WHERE id = ?",
            (device_id,),
        ).fetchone()
        return DeviceRecord(**dict(row)) if row is not None else None

    def list_devices(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[DeviceRecord, ...]:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM device
            WHERE project_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (project_id, cursor, page_size),
        ).fetchall()
        return tuple(DeviceRecord(**dict(row)) for row in rows)

    def delete_device(self, device_id: str) -> bool:
        self._require_open()
        _validate_uuid7(device_id, label="device id")
        try:
            with self._transaction():
                exists = self._connection.execute(
                    "SELECT 1 FROM device WHERE id = ?", (device_id,)
                ).fetchone()
                if exists is None:
                    return False
                self._connection.execute("DELETE FROM endpoint WHERE device_id = ?", (device_id,))
                self._connection.execute("DELETE FROM device WHERE id = ?", (device_id,))
                return True
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)
        return False

    def add_endpoint(self, record: EndpointRecord) -> None:
        self._validate_endpoint(record)
        self._insert(
            """
            INSERT INTO endpoint (
                id, device_id, protocol, role, host, port, transport,
                address_family, scope_id, timeout_ms, trust_policy_json,
                credential_ref_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.device_id,
                record.protocol,
                record.role,
                record.host,
                record.port,
                record.transport,
                record.address_family,
                record.scope_id,
                record.timeout_ms,
                record.trust_policy_json,
                record.credential_ref_id,
            ),
        )

    def get_endpoint(self, endpoint_id: str) -> EndpointRecord | None:
        self._require_open()
        _validate_uuid7(endpoint_id, label="endpoint id")
        row = self._connection.execute(
            "SELECT * FROM endpoint WHERE id = ?",
            (endpoint_id,),
        ).fetchone()
        return EndpointRecord(**dict(row)) if row is not None else None

    def list_endpoints(
        self,
        device_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EndpointRecord, ...]:
        self._require_open()
        _validate_uuid7(device_id, label="device id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM endpoint
            WHERE device_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (device_id, cursor, page_size),
        ).fetchall()
        return tuple(EndpointRecord(**dict(row)) for row in rows)

    def add_inventory_import(self, record: InventoryImportRecord) -> None:
        self._validate_inventory_import(record)
        self._insert(
            """
            INSERT INTO inventory_import (
                id, project_id, source_format, input_sha256, preview_hash,
                base_project_version, plan_json, status, created_at_ns, committed_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.project_id,
                record.source_format,
                record.input_sha256,
                record.preview_hash,
                record.base_project_version,
                record.plan_json,
                record.status,
                record.created_at_ns,
                record.committed_at_ns,
            ),
        )

    def get_inventory_import(self, import_id: str) -> InventoryImportRecord | None:
        self._require_open()
        _validate_uuid7(import_id, label="inventory import id")
        row = self._connection.execute(
            "SELECT * FROM inventory_import WHERE id = ?",
            (import_id,),
        ).fetchone()
        return InventoryImportRecord(**dict(row)) if row is not None else None

    def commit_inventory_import(
        self,
        import_id: str,
        *,
        preview_hash: str,
        expected_project_version: int,
        devices: tuple[DeviceRecord, ...],
        endpoints: tuple[EndpointRecord, ...],
        committed_at_ns: int,
    ) -> tuple[InventoryImportRecord, ProjectRecord]:
        self._require_open()
        _validate_uuid7(import_id, label="inventory import id")
        _validate_sha256(preview_hash, label="inventory preview hash")
        self._validate_non_negative(
            expected_project_version,
            label="expected project version",
        )
        self._validate_non_negative(committed_at_ns, label="inventory committed time")
        for record in devices:
            self._validate_device(record)
        for record in endpoints:
            self._validate_endpoint(record)
        device_ids = {record.id for record in devices}
        if any(record.device_id not in device_ids for record in endpoints):
            raise RepositoryError(
                "REPOSITORY_REFERENCE_INVALID",
                "inventory endpoint is not owned by an imported device",
            )
        try:
            with self._transaction():
                row = self._connection.execute(
                    "SELECT * FROM inventory_import WHERE id = ?",
                    (import_id,),
                ).fetchone()
                if row is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "inventory preview does not exist",
                    )
                preview = InventoryImportRecord(**dict(row))
                if preview.status != "DRY_RUN":
                    raise RepositoryError(
                        "REPOSITORY_VERSION_CONFLICT",
                        "inventory preview has already been committed",
                    )
                if (
                    preview.preview_hash != preview_hash
                    or preview.base_project_version != expected_project_version
                ):
                    raise RepositoryError(
                        "REPOSITORY_VERSION_CONFLICT",
                        "inventory preview hash or base project version is stale",
                    )
                project_row = self._connection.execute(
                    "SELECT * FROM project WHERE id = ?",
                    (preview.project_id,),
                ).fetchone()
                if project_row is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "inventory project does not exist",
                    )
                if int(project_row["state_version"]) != expected_project_version:
                    raise RepositoryError(
                        "REPOSITORY_VERSION_CONFLICT",
                        "project inventory version is stale",
                    )
                if any(record.project_id != preview.project_id for record in devices):
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "imported device belongs to another project",
                    )
                for device in devices:
                    self._connection.execute(
                        """
                        INSERT INTO device (
                            id, project_id, name, mgmt_host, resolved_ip, vendor,
                            product, os, release, cli_mode, tags_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            name=excluded.name, mgmt_host=excluded.mgmt_host,
                            resolved_ip=excluded.resolved_ip, vendor=excluded.vendor,
                            product=excluded.product, os=excluded.os,
                            release=excluded.release, cli_mode=excluded.cli_mode,
                            tags_json=excluded.tags_json
                        """,
                        (
                            device.id,
                            device.project_id,
                            device.name,
                            device.mgmt_host,
                            device.resolved_ip,
                            device.vendor,
                            device.product,
                            device.os,
                            device.release,
                            device.cli_mode,
                            device.tags_json,
                        ),
                    )
                    self._connection.execute(
                        "DELETE FROM endpoint WHERE device_id = ?",
                        (device.id,),
                    )
                for endpoint in endpoints:
                    self._connection.execute(
                        """
                        INSERT INTO endpoint (
                            id, device_id, protocol, role, host, port, transport,
                            address_family, scope_id, timeout_ms, trust_policy_json,
                            credential_ref_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            endpoint.id,
                            endpoint.device_id,
                            endpoint.protocol,
                            endpoint.role,
                            endpoint.host,
                            endpoint.port,
                            endpoint.transport,
                            endpoint.address_family,
                            endpoint.scope_id,
                            endpoint.timeout_ms,
                            endpoint.trust_policy_json,
                            endpoint.credential_ref_id,
                        ),
                    )
                cursor = self._connection.execute(
                    """
                    UPDATE project
                    SET state_version = state_version + 1
                    WHERE id = ? AND state_version = ?
                    """,
                    (preview.project_id, expected_project_version),
                )
                if cursor.rowcount != 1:
                    raise RepositoryError(
                        "REPOSITORY_VERSION_CONFLICT",
                        "project inventory version changed during commit",
                    )
                self._connection.execute(
                    """
                    UPDATE inventory_import
                    SET status = 'COMMITTED', committed_at_ns = ?
                    WHERE id = ? AND status = 'DRY_RUN'
                    """,
                    (committed_at_ns, import_id),
                )
                committed_row = self._connection.execute(
                    "SELECT * FROM inventory_import WHERE id = ?",
                    (import_id,),
                ).fetchone()
                updated_project_row = self._connection.execute(
                    "SELECT * FROM project WHERE id = ?",
                    (preview.project_id,),
                ).fetchone()
                assert committed_row is not None and updated_project_row is not None
                return (
                    InventoryImportRecord(**dict(committed_row)),
                    ProjectRecord(**dict(updated_project_row)),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def add_listener(self, record: ListenerRecord) -> None:
        self._validate_listener(record)
        self._insert(
            """
            INSERT INTO api_listener (
                id, owner_kind, owner_run_id, owner_manual_session_id, protocol,
                bind_host, port, transport, lease_id, lease_expires_at_ns,
                worker_id, worker_generation, readiness_json, state,
                state_version, created_at_ns, updated_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            astuple(record),
        )

    def get_listener(self, listener_id: str) -> ListenerRecord | None:
        return self._get_control_record("api_listener", listener_id, ListenerRecord)

    def list_listeners(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ListenerRecord, ...]:
        return self._list_control_records("api_listener", after_id, limit, ListenerRecord)

    def change_listener_state(
        self,
        listener_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        next_state: str,
        worker_id: str | None,
        worker_generation: int,
        readiness_json: str,
        updated_at_ns: int,
    ) -> ListenerRecord:
        self._require_open()
        _validate_uuid7(listener_id, label="listener id")
        _validate_json_text(
            readiness_json,
            label="listener readiness",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE api_listener
                SET state = ?, state_version = state_version + 1,
                    worker_id = ?, worker_generation = ?, readiness_json = ?,
                    updated_at_ns = ?
                WHERE id = ? AND state = ? AND state_version = ?
                """,
                (
                    next_state,
                    worker_id,
                    worker_generation,
                    readiness_json,
                    updated_at_ns,
                    listener_id,
                    expected_state,
                    expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                self._raise_control_cas_failure("api_listener", listener_id)
            row = self._connection.execute(
                "SELECT * FROM api_listener WHERE id = ?",
                (listener_id,),
            ).fetchone()
            assert row is not None
            return ListenerRecord(**dict(row))

    def add_session(self, record: SessionRecord) -> None:
        self._validate_session(record)
        self._insert(
            """
            INSERT INTO api_session (
                id, project_id, run_id, device_id, protocol,
                transport_session_id, worker_generation, state, state_version,
                created_at_ns, updated_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            astuple(record),
        )

    def get_session(self, session_id: str) -> SessionRecord | None:
        return self._get_control_record("api_session", session_id, SessionRecord)

    def list_sessions(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[SessionRecord, ...]:
        return self._list_control_records("api_session", after_id, limit, SessionRecord)

    def change_session_state(
        self,
        session_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        next_state: str,
        transport_session_id: str | None,
        worker_generation: int,
        updated_at_ns: int,
    ) -> SessionRecord:
        self._require_open()
        _validate_uuid7(session_id, label="session id")
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE api_session
                SET state = ?, state_version = state_version + 1,
                    transport_session_id = ?, worker_generation = ?, updated_at_ns = ?
                WHERE id = ? AND state = ? AND state_version = ?
                """,
                (
                    next_state,
                    transport_session_id,
                    worker_generation,
                    updated_at_ns,
                    session_id,
                    expected_state,
                    expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                self._raise_control_cas_failure("api_session", session_id)
            row = self._connection.execute(
                "SELECT * FROM api_session WHERE id = ?",
                (session_id,),
            ).fetchone()
            assert row is not None
            return SessionRecord(**dict(row))

    def has_active_run_resources(self, run_id: str) -> bool:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        session = self._connection.execute(
            """
            SELECT 1 FROM api_session
            WHERE run_id = ? AND state NOT IN ('CLOSED', 'ERROR')
            LIMIT 1
            """,
            (run_id,),
        ).fetchone()
        listener = self._connection.execute(
            """
            SELECT 1 FROM api_listener
            WHERE owner_run_id = ? AND state NOT IN ('STOPPED', 'ERROR')
            LIMIT 1
            """,
            (run_id,),
        ).fetchone()
        return session is not None or listener is not None

    def has_active_session_listeners(self, session_id: str) -> bool:
        self._require_open()
        _validate_uuid7(session_id, label="session id")
        row = self._connection.execute(
            """
            SELECT 1 FROM api_listener
            WHERE owner_manual_session_id = ? AND state NOT IN ('STOPPED', 'ERROR')
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
        return row is not None

    def add_run_approval(self, record: RunApprovalRecord) -> None:
        self._validate_run_approval(record)
        self._insert(
            """
            INSERT INTO run_approval (
                id, run_id, binding_hash, decision, approver, issued_at_ns,
                expires_at_ns, expected_run_state_version, policy_hash, audit_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            astuple(record),
        )

    def add_scenario_version(self, record: ScenarioVersionRecord) -> None:
        self._validate_scenario_version(record)
        self._insert(
            """
            INSERT INTO scenario_version (
                id, project_id, scenario_id, schema_version, content_yaml,
                sha256, created_by, created_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.project_id,
                record.scenario_id,
                record.schema_version,
                record.content_yaml,
                record.sha256,
                record.created_by,
                record.created_at_ns,
            ),
        )

    def get_scenario_version(
        self,
        scenario_version_id: str,
    ) -> ScenarioVersionRecord | None:
        self._require_open()
        _validate_uuid7(scenario_version_id, label="scenario version id")
        row = self._connection.execute(
            "SELECT * FROM scenario_version WHERE id = ?",
            (scenario_version_id,),
        ).fetchone()
        return ScenarioVersionRecord(**dict(row)) if row is not None else None

    def list_scenario_versions(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ScenarioVersionRecord, ...]:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM scenario_version
            WHERE project_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (project_id, cursor, page_size),
        ).fetchall()
        return tuple(ScenarioVersionRecord(**dict(row)) for row in rows)

    def add_evidence_manifest(self, record: EvidenceManifestRecord) -> None:
        self._validate_evidence_manifest(record)
        self._insert(
            """
            INSERT INTO evidence_manifest (
                id, run_id, schema_version, generation, manifest_json,
                manifest_sha256, committed_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.run_id,
                record.schema_version,
                record.generation,
                record.manifest_json,
                record.manifest_sha256,
                record.committed_at_ns,
            ),
        )

    def get_evidence_manifest(self, run_id: str) -> EvidenceManifestRecord | None:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        row = self._connection.execute(
            "SELECT * FROM evidence_manifest WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return EvidenceManifestRecord(**dict(row)) if row is not None else None

    def add_artifact_index(
        self,
        record: ArtifactRecord,
        links: tuple[ArtifactLinkRecord, ...],
    ) -> None:
        self._validate_artifact(record)
        if not isinstance(links, tuple) or not links:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_LINK_REQUIRED",
                "artifact index requires at least one owner link",
            )
        if len(links) > self._limits.max_bulk_batch:
            raise RepositoryError(
                "REPOSITORY_BULK_BATCH_LIMIT",
                "artifact link count exceeds the configured batch limit",
            )
        for link in links:
            self._validate_artifact_link(link, artifact_id=record.id)
        owner_links = [
            link
            for link in links
            if link.owner_kind == "RUN"
            and link.relation == "OWNER"
            and link.segment_id is None
            and link.row_id is None
        ]
        if len(owner_links) != 1:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_OWNER_INVALID",
                "artifact index requires exactly one Run owner link",
            )
        try:
            with self._transaction():
                for link in links:
                    owner_table = "run" if link.owner_kind == "RUN" else "step_run"
                    owner = self._connection.execute(
                        f"SELECT id FROM {owner_table} WHERE id = ?",
                        (link.owner_id,),
                    ).fetchone()
                    if owner is None:
                        raise RepositoryError(
                            "REPOSITORY_REFERENCE_INVALID",
                            "artifact owner reference does not exist",
                        )
                self._connection.execute(
                    """
                    INSERT INTO artifact (
                        id, kind, path, media_type, schema_version, size_bytes,
                        hash_kind, content_sha256, classification, encryption_json,
                        redaction_state, provenance_json, state, created_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    astuple(record),
                )
                self._connection.executemany(
                    """
                    INSERT INTO artifact_link (
                        artifact_id, owner_kind, owner_id, relation, segment_id, row_id
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (astuple(link) for link in links),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def get_artifact(self, artifact_id: str) -> ArtifactRecord | None:
        self._require_open()
        _validate_uuid7(artifact_id, label="artifact id")
        row = self._connection.execute(
            "SELECT * FROM artifact WHERE id = ?",
            (artifact_id,),
        ).fetchone()
        return ArtifactRecord(**dict(row)) if row is not None else None

    def list_artifacts(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ArtifactRecord, ...]:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT artifact.*
            FROM artifact
            JOIN artifact_link ON artifact_link.artifact_id = artifact.id
            WHERE artifact_link.owner_kind = 'RUN'
              AND artifact_link.owner_id = ?
              AND artifact_link.relation = 'OWNER'
              AND artifact.id > ?
            ORDER BY artifact.id
            LIMIT ?
            """,
            (run_id, cursor, page_size),
        ).fetchall()
        return tuple(ArtifactRecord(**dict(row)) for row in rows)

    def list_artifact_links(
        self,
        artifact_id: str,
    ) -> tuple[ArtifactLinkRecord, ...]:
        self._require_open()
        _validate_uuid7(artifact_id, label="artifact id")
        rows = self._connection.execute(
            """
            SELECT artifact_id, owner_kind, owner_id, relation, segment_id, row_id
            FROM artifact_link
            WHERE artifact_id = ?
            ORDER BY owner_kind, owner_id, relation, segment_id, row_id
            """,
            (artifact_id,),
        ).fetchall()
        return tuple(ArtifactLinkRecord(**dict(row)) for row in rows)

    def add_counter_snapshot(
        self,
        profile: CounterProfileRecord,
        samples: tuple[CounterSampleRecord, ...],
    ) -> None:
        self._validate_counter_profile(profile)
        if not isinstance(samples, tuple) or not samples:
            raise RepositoryError(
                "REPOSITORY_COUNTER_SAMPLE_REQUIRED",
                "counter snapshot requires at least one sample",
            )
        if len(samples) > self._limits.max_bulk_batch:
            raise RepositoryError(
                "REPOSITORY_BULK_BATCH_LIMIT",
                "counter sample count exceeds the configured batch limit",
            )
        for sample in samples:
            self._validate_counter_sample(sample, profile_id=profile.profile_id)
        windows = {
            (
                sample.run_id,
                sample.measurement_window_id,
                sample.window_sequence,
            )
            for sample in samples
        }
        stages = {sample.stage for sample in samples}
        if len(windows) != 1 or len(stages) != len(samples):
            raise RepositoryError(
                "REPOSITORY_COUNTER_SNAPSHOT_INVALID",
                "counter snapshot requires one window and unique stages",
            )
        try:
            with self._transaction():
                existing_row = self._connection.execute(
                    "SELECT * FROM counter_profile WHERE profile_id = ?",
                    (profile.profile_id,),
                ).fetchone()
                if existing_row is None:
                    self._connection.execute(
                        """
                        INSERT INTO counter_profile (
                            profile_id, schema_version, profile_json,
                            profile_sha256, created_at_ns
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        astuple(profile),
                    )
                else:
                    existing = CounterProfileRecord(**dict(existing_row))
                    if (
                        existing.schema_version != profile.schema_version
                        or existing.profile_json != profile.profile_json
                        or existing.profile_sha256 != profile.profile_sha256
                    ):
                        raise RepositoryError(
                            "REPOSITORY_CONFLICT",
                            "counter profile identity is already bound to other content",
                        )
                self._connection.executemany(
                    """
                    INSERT INTO counter_sample (
                        id, run_id, profile_id, stage, chain, host_id,
                        measurement_window_id, window_sequence, unit, status,
                        envelope_json, envelope_sha256, created_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (astuple(sample) for sample in samples),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def get_counter_profile(self, profile_id: str) -> CounterProfileRecord | None:
        self._require_open()
        _validate_text(
            profile_id,
            label="counter profile id",
            max_bytes=self._limits.max_text_bytes,
        )
        row = self._connection.execute(
            "SELECT * FROM counter_profile WHERE profile_id = ?",
            (profile_id,),
        ).fetchone()
        return CounterProfileRecord(**dict(row)) if row is not None else None

    def list_counter_samples(
        self,
        run_id: str,
        profile_id: str,
        measurement_window_id: str,
        window_sequence: int,
    ) -> tuple[CounterSampleRecord, ...]:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        _validate_text(
            profile_id,
            label="counter profile id",
            max_bytes=self._limits.max_text_bytes,
        )
        _validate_uuid7(measurement_window_id, label="measurement window id")
        self._validate_positive(window_sequence, label="window sequence")
        rows = self._connection.execute(
            """
            SELECT * FROM counter_sample
            WHERE run_id = ? AND profile_id = ?
              AND measurement_window_id = ? AND window_sequence = ?
            ORDER BY stage
            """,
            (run_id, profile_id, measurement_window_id, window_sequence),
        ).fetchall()
        return tuple(CounterSampleRecord(**dict(row)) for row in rows)

    def reserve_api_command(
        self,
        record: ApiCommandRecord,
    ) -> tuple[ApiCommandRecord, bool]:
        self._validate_api_command(record, expected_state="IN_PROGRESS")
        try:
            with self._transaction():
                row = self._connection.execute(
                    "SELECT * FROM api_command WHERE idempotency_key = ?",
                    (record.idempotency_key,),
                ).fetchone()
                if row is not None:
                    return ApiCommandRecord(**dict(row)), True
                self._connection.execute(
                    """
                    INSERT INTO api_command (
                        idempotency_key, command_hash, state, response_status,
                        response_body_json, response_headers_json,
                        created_at_ns, completed_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.idempotency_key,
                        record.command_hash,
                        record.state,
                        record.response_status,
                        record.response_body_json,
                        record.response_headers_json,
                        record.created_at_ns,
                        record.completed_at_ns,
                    ),
                )
                return record, False
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def complete_api_command(self, record: ApiCommandRecord) -> ApiCommandRecord:
        self._validate_api_command(record, expected_state="COMPLETED")
        try:
            with self._transaction():
                cursor = self._connection.execute(
                    """
                    UPDATE api_command
                    SET state = ?, response_status = ?, response_body_json = ?,
                        response_headers_json = ?, completed_at_ns = ?
                    WHERE idempotency_key = ? AND command_hash = ?
                      AND state = 'IN_PROGRESS'
                    """,
                    (
                        record.state,
                        record.response_status,
                        record.response_body_json,
                        record.response_headers_json,
                        record.completed_at_ns,
                        record.idempotency_key,
                        record.command_hash,
                    ),
                )
                if cursor.rowcount == 1:
                    return record
                row = self._connection.execute(
                    "SELECT * FROM api_command WHERE idempotency_key = ?",
                    (record.idempotency_key,),
                ).fetchone()
                if row is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "API command reservation does not exist",
                    )
                existing = ApiCommandRecord(**dict(row))
                if existing == record:
                    return existing
                raise RepositoryError(
                    "REPOSITORY_STATE_CONFLICT",
                    "API command reservation cannot be completed",
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def get_api_command(self, idempotency_key: str) -> ApiCommandRecord | None:
        self._require_open()
        selected = _validate_text(
            idempotency_key,
            label="API idempotency key",
            max_bytes=256,
        )
        row = self._connection.execute(
            "SELECT * FROM api_command WHERE idempotency_key = ?",
            (selected,),
        ).fetchone()
        return ApiCommandRecord(**dict(row)) if row is not None else None

    def append_api_audit(self, record: ApiAuditRecord) -> None:
        self._validate_api_audit(record)
        try:
            with self._transaction():
                previous = self._connection.execute(
                    "SELECT entry_hash FROM api_audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                expected_previous = "0" * 64 if previous is None else str(previous["entry_hash"])
                if record.prev_hash != expected_previous:
                    raise RepositoryError(
                        "REPOSITORY_AUDIT_CHAIN_CONFLICT",
                        "API audit previous hash is stale",
                    )
                self._connection.execute(
                    """
                    INSERT INTO api_audit (
                        id, request_id, actor, action, target, outcome,
                        status, error_code, details_redacted_json,
                        timestamp_ns, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.request_id,
                        record.actor,
                        record.action,
                        record.target,
                        record.outcome,
                        record.status,
                        record.error_code,
                        record.details_redacted_json,
                        record.timestamp_ns,
                        record.prev_hash,
                        record.entry_hash,
                    ),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def get_latest_api_audit(self) -> ApiAuditRecord | None:
        self._require_open()
        row = self._connection.execute(
            "SELECT * FROM api_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return ApiAuditRecord(**dict(row)) if row is not None else None

    def list_api_audit(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ApiAuditRecord, ...]:
        self._require_open()
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM api_audit
            WHERE id > ?
            ORDER BY id
            LIMIT ?
            """,
            (cursor, page_size),
        ).fetchall()
        return tuple(ApiAuditRecord(**dict(row)) for row in rows)

    def append_api_event(self, record: ApiEventRecord) -> ApiEventRecord:
        self._validate_api_event(record, pending=True)
        try:
            with self._transaction():
                cursor = self._connection.execute(
                    """
                    INSERT INTO api_event (
                        id, event_class, kind, payload_json, created_at_ns
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.event_class,
                        record.kind,
                        record.payload_json,
                        record.created_at_ns,
                    ),
                )
                sequence = int(cursor.lastrowid)
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)
        return replace(record, sequence=sequence)

    def list_api_events(
        self,
        *,
        after_sequence: int = 0,
        event_classes: tuple[str, ...] | None = None,
        limit: int = 200,
    ) -> tuple[ApiEventRecord, ...]:
        self._require_open()
        self._validate_non_negative(after_sequence, label="event sequence")
        page_size = self._validated_limit(limit)
        if event_classes is None:
            rows = self._connection.execute(
                """
                SELECT * FROM api_event
                WHERE sequence > ?
                ORDER BY sequence
                LIMIT ?
                """,
                (after_sequence, page_size),
            ).fetchall()
        else:
            if not event_classes:
                return ()
            selected = tuple(
                _validate_text(
                    value,
                    label="event class",
                    max_bytes=self._limits.max_text_bytes,
                )
                for value in event_classes
            )
            placeholders = ",".join("?" for _ in selected)
            rows = self._connection.execute(
                f"""
                SELECT * FROM api_event
                WHERE sequence > ? AND event_class IN ({placeholders})
                ORDER BY sequence
                LIMIT ?
                """,
                (after_sequence, *selected, page_size),
            ).fetchall()
        return tuple(ApiEventRecord(**dict(row)) for row in rows)

    def plan_recovery_action(
        self,
        record: RecoveryJournalRecord,
    ) -> tuple[RecoveryJournalRecord, bool]:
        self._validate_recovery_journal(record, pending=True)
        try:
            with self._transaction():
                run = self._select_run(record.run_id)
                if run is None or run.state in _RUN_TERMINAL_STATES:
                    raise RepositoryError(
                        "REPOSITORY_STATE_CONFLICT",
                        "recovery actions require a nonterminal run",
                    )
                if record.step_id is not None:
                    step = self._select_step(record.step_id)
                    if step is None or step.run_id != record.run_id:
                        raise RepositoryError(
                            "REPOSITORY_REFERENCE_INVALID",
                            "recovery step does not belong to the run",
                        )
                existing_row = self._connection.execute(
                    """
                    SELECT * FROM recovery_journal
                    WHERE run_id = ? AND idempotency_key = ?
                    """,
                    (record.run_id, record.idempotency_key),
                ).fetchone()
                if existing_row is not None:
                    existing = _recovery_journal_from_row(existing_row)
                    if existing.plan_hash != record.plan_hash:
                        raise RepositoryError(
                            "REPOSITORY_IDEMPOTENCY_CONFLICT",
                            "recovery idempotency key was reused for another plan",
                        )
                    return existing, True
                cursor = self._connection.execute(
                    """
                    INSERT INTO recovery_journal (
                        id, run_id, step_id, idempotency_key, plan_hash,
                        action, target_json, inputs_json, plan_resolved, mandatory,
                        continue_on_error, state, attempt_count,
                        postcondition_json, error_json, created_at_ns,
                        updated_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.run_id,
                        record.step_id,
                        record.idempotency_key,
                        record.plan_hash,
                        record.action,
                        record.target_json,
                        record.inputs_json,
                        int(record.plan_resolved),
                        int(record.mandatory),
                        int(record.continue_on_error),
                        record.state,
                        record.attempt_count,
                        record.postcondition_json,
                        record.error_json,
                        record.created_at_ns,
                        record.updated_at_ns,
                    ),
                )
                inserted = replace(record, sequence=int(cursor.lastrowid))
                return inserted, False
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def list_recovery_actions(
        self,
        run_id: str,
    ) -> tuple[RecoveryJournalRecord, ...]:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        rows = self._connection.execute(
            """
            SELECT * FROM recovery_journal
            WHERE run_id = ?
            ORDER BY sequence DESC
            """,
            (run_id,),
        ).fetchall()
        return tuple(_recovery_journal_from_row(row) for row in rows)

    def change_recovery_action(
        self,
        action_id: str,
        *,
        expected_states: tuple[str, ...],
        next_state: str,
        attempt_count: int,
        postcondition_json: str,
        error_json: str,
        updated_at_ns: int,
    ) -> RecoveryJournalRecord:
        _validate_uuid7(action_id, label="recovery action id")
        if not expected_states:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery action expected states must not be empty",
            )
        for state in (*expected_states, next_state):
            _validate_text(
                state,
                label="recovery action state",
                max_bytes=self._limits.max_text_bytes,
            )
        if next_state not in {"PLANNED", "EXECUTING", "SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery action state is unsupported",
            )
        self._validate_non_negative(attempt_count, label="recovery attempt count")
        self._validate_non_negative(updated_at_ns, label="recovery update time")
        _validate_json_text(
            postcondition_json,
            label="recovery postcondition",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        _validate_json_text(
            error_json,
            label="recovery error",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        placeholders = ",".join("?" for _ in expected_states)
        with self._transaction():
            cursor = self._connection.execute(
                f"""
                UPDATE recovery_journal
                SET state = ?, attempt_count = ?, postcondition_json = ?,
                    error_json = ?, updated_at_ns = ?
                WHERE id = ? AND state IN ({placeholders})
                """,
                (
                    next_state,
                    attempt_count,
                    postcondition_json,
                    error_json,
                    updated_at_ns,
                    action_id,
                    *expected_states,
                ),
            )
            row = self._connection.execute(
                "SELECT * FROM recovery_journal WHERE id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise RepositoryError(
                    "REPOSITORY_REFERENCE_INVALID",
                    "recovery action does not exist",
                )
            current = _recovery_journal_from_row(row)
            if cursor.rowcount == 1:
                return current
            if (
                current.state == next_state
                and current.attempt_count == attempt_count
                and current.postcondition_json == postcondition_json
                and current.error_json == error_json
            ):
                return current
            raise RepositoryError(
                "REPOSITORY_STATE_CONFLICT",
                "recovery action changed before the update could be committed",
            )

    def begin_run_recovery(
        self,
        run_id: str,
        *,
        trigger: str = "CRASH",
        now_ns: int,
    ) -> RunRecoveryRecord:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        self._validate_non_negative(now_ns, label="recovery start time")
        selected_trigger = _validate_text(
            trigger,
            label="recovery trigger",
            max_bytes=self._limits.max_text_bytes,
        )
        if selected_trigger not in {"CRASH", "CANCEL"}:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery trigger is unsupported",
            )
        with self._transaction():
            run = self._select_run(run_id)
            if run is None:
                raise RepositoryError(
                    "REPOSITORY_REFERENCE_INVALID",
                    "recovery run does not exist",
                )
            existing = self._connection.execute(
                "SELECT * FROM run_recovery WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if existing is not None:
                if selected_trigger == "CRASH" and existing["trigger"] == "CANCEL":
                    self._connection.execute(
                        """
                        UPDATE run_recovery
                        SET trigger = 'CRASH', updated_at_ns = ?
                        WHERE run_id = ? AND completed_at_ns IS NULL
                        """,
                        (now_ns, run_id),
                    )
                    existing = self._connection.execute(
                        "SELECT * FROM run_recovery WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                return RunRecoveryRecord(**dict(existing))
            if run.state in _RUN_TERMINAL_STATES:
                raise RepositoryError(
                    "REPOSITORY_STATE_CONFLICT",
                    "terminal run cannot enter recovery",
                )
            self._connection.execute(
                """
                INSERT INTO run_recovery (
                    run_id, trigger, phase, started_at_ns,
                    updated_at_ns, completed_at_ns
                ) VALUES (?, ?, 'DETECTED', ?, ?, NULL)
                """,
                (run_id, selected_trigger, now_ns, now_ns),
            )
            return RunRecoveryRecord(
                run_id=run_id,
                trigger=selected_trigger,
                phase="DETECTED",
                started_at_ns=now_ns,
                updated_at_ns=now_ns,
                completed_at_ns=None,
            )

    def set_run_recovery_phase(
        self,
        run_id: str,
        *,
        phase: str,
        now_ns: int,
    ) -> RunRecoveryRecord:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        selected_phase = _validate_text(
            phase,
            label="recovery phase",
            max_bytes=self._limits.max_text_bytes,
        )
        if selected_phase not in {"DETECTED", "COMPENSATING", "FLUSHING", "COMMITTING"}:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery phase is unsupported",
            )
        self._validate_non_negative(now_ns, label="recovery phase time")
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE run_recovery
                SET phase = ?, updated_at_ns = ?
                WHERE run_id = ? AND completed_at_ns IS NULL
                """,
                (selected_phase, now_ns, run_id),
            )
            row = self._connection.execute(
                "SELECT * FROM run_recovery WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                raise RepositoryError(
                    "REPOSITORY_REFERENCE_INVALID",
                    "run recovery has not started",
                )
            if cursor.rowcount != 1:
                raise RepositoryError(
                    "REPOSITORY_STATE_CONFLICT",
                    "completed run recovery cannot change phase",
                )
            return RunRecoveryRecord(**dict(row))

    def list_recoverable_runs(self, *, limit: int = 200) -> tuple[RunRecord, ...]:
        self._require_open()
        page_size = self._validated_limit(limit)
        placeholders = ",".join("?" for _ in _RUN_TERMINAL_STATES)
        rows = self._connection.execute(
            f"""
            SELECT * FROM run
            WHERE state NOT IN ({placeholders})
            ORDER BY id
            LIMIT ?
            """,
            (*_RUN_TERMINAL_STATES, page_size),
        ).fetchall()
        return tuple(RunRecord(**dict(row)) for row in rows)

    def finalize_run_recovery(
        self,
        run_id: str,
        *,
        expected_state: str,
        expected_state_version: int,
        terminal_state: str = "ABORTED_ENGINE_CRASH",
        terminal_reason_code: str = "ENGINE_ROOT_JOB_CRASH",
        cleanup_status: str,
        residual_resources_json: str,
        recovery_errors_json: str,
        ended_at_ns: int,
        now_ns: int,
    ) -> RunRecord:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        for label, value in (
            ("expected run state", expected_state),
            ("terminal run state", terminal_state),
            ("terminal reason", terminal_reason_code),
            ("cleanup status", cleanup_status),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        if cleanup_status not in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery cleanup status is unsupported",
            )
        if terminal_state not in {
            "CANCELLED",
            "ABORTED",
            "ABORTED_ENGINE_CRASH",
        }:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery terminal state is unsupported",
            )
        self._validate_non_negative(
            expected_state_version,
            label="expected run state version",
        )
        self._validate_non_negative(ended_at_ns, label="recovery end time")
        self._validate_non_negative(now_ns, label="recovery commit time")
        for label, value in (
            ("residual resources", residual_resources_json),
            ("recovery errors", recovery_errors_json),
        ):
            _validate_json_text(
                value,
                label=label,
                max_bytes=self._limits.max_json_bytes,
                expected_type=list,
            )
        with self._transaction():
            recovery_row = self._connection.execute(
                "SELECT * FROM run_recovery WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if recovery_row is None:
                raise RepositoryError(
                    "REPOSITORY_REFERENCE_INVALID",
                    "run recovery has not started",
                )
            current = self._select_run(run_id)
            if current is None:
                raise RepositoryError(
                    "REPOSITORY_REFERENCE_INVALID",
                    "recovery run does not exist",
                )
            if recovery_row["completed_at_ns"] is not None:
                if current.state != terminal_state:
                    raise RepositoryError(
                        "REPOSITORY_STATE_CORRUPT",
                        "completed recovery has a nonterminal run",
                    )
                return current
            self._connection.execute(
                f"""
                UPDATE step_run
                SET state = 'CANCELLED', state_version = state_version + 1,
                    reason_code = ?,
                    outcome_owner = NULL, timeout_owner = NULL
                WHERE run_id = ? AND state NOT IN (
                    {",".join("?" for _ in _STEP_TERMINAL_STATES)}
                )
                """,
                (
                    "ENGINE_CRASH_RECOVERY"
                    if terminal_state == "ABORTED_ENGINE_CRASH"
                    else "USER_CANCELLED_RECOVERY",
                    run_id,
                    *_STEP_TERMINAL_STATES,
                ),
            )
            cursor = self._connection.execute(
                """
                UPDATE run
                SET state = ?,
                    state_version = state_version + 1,
                    terminal_reason_code = ?,
                    ended_at_ns = ?, cleanup_status = ?,
                    residual_resources_json = ?, recovery_errors_json = ?
                WHERE id = ? AND state = ? AND state_version = ?
                """,
                (
                    terminal_state,
                    terminal_reason_code,
                    ended_at_ns,
                    cleanup_status,
                    residual_resources_json,
                    recovery_errors_json,
                    run_id,
                    expected_state,
                    expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                self._raise_state_cas_failure(run_id, table="run")
            self._connection.execute(
                """
                UPDATE run_recovery
                SET phase = 'COMPLETED', updated_at_ns = ?, completed_at_ns = ?
                WHERE run_id = ? AND completed_at_ns IS NULL
                """,
                (now_ns, now_ns, run_id),
            )
            updated = self._select_run(run_id)
            if updated is None:
                raise RepositoryError(
                    "REPOSITORY_STATE_CORRUPT",
                    "recovered run could not be read",
                )
            return updated

    def add_run(self, record: RunRecord) -> None:
        self._validate_run(record)
        self._insert(
            """
            INSERT INTO run (
                id, project_id, scenario_version_id, state, state_version, seed,
                terminal_reason_code, started_at_ns, ended_at_ns, cleanup_status,
                residual_resources_json, recovery_errors_json,
                approval_binding_hash, approval_policy_hash, approval_expires_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.project_id,
                record.scenario_version_id,
                record.state,
                record.state_version,
                record.seed,
                record.terminal_reason_code,
                record.started_at_ns,
                record.ended_at_ns,
                record.cleanup_status,
                record.residual_resources_json,
                record.recovery_errors_json,
                record.approval_binding_hash,
                record.approval_policy_hash,
                record.approval_expires_at_ns,
            ),
        )

    def get_run(self, run_id: str) -> RunRecord | None:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        row = self._connection.execute(
            "SELECT * FROM run WHERE id = ?",
            (run_id,),
        ).fetchone()
        return RunRecord(**dict(row)) if row is not None else None

    def list_runs(
        self,
        project_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[RunRecord, ...]:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM run
            WHERE project_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (project_id, cursor, page_size),
        ).fetchall()
        return tuple(RunRecord(**dict(row)) for row in rows)

    def add_step_run(
        self,
        record: StepRunRecord,
        *,
        allowed_run_states: tuple[str, ...],
    ) -> None:
        self._validate_step_run(record)
        if not allowed_run_states:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "step creation requires at least one allowed run state",
            )
        for state in allowed_run_states:
            _validate_text(
                state,
                label="allowed run state",
                max_bytes=self._limits.max_text_bytes,
            )
        try:
            with self._transaction():
                run_row = self._connection.execute(
                    "SELECT state FROM run WHERE id = ?",
                    (record.run_id,),
                ).fetchone()
                if run_row is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "step references a missing run",
                    )
                if str(run_row["state"]) not in allowed_run_states:
                    raise RepositoryError(
                        "REPOSITORY_STATE_CONFLICT",
                        "step cannot be added in the current run state",
                    )
                self._connection.execute(
                    """
                    INSERT INTO step_run (
                        id, run_id, parent_id, step_key, action, state, state_version,
                        reason_code, outcome_owner, timeout_owner, attempts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.run_id,
                        record.parent_id,
                        record.step_key,
                        record.action,
                        record.state,
                        record.state_version,
                        record.reason_code,
                        record.outcome_owner,
                        record.timeout_owner,
                        record.attempts,
                    ),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def get_step_run(self, step_id: str) -> StepRunRecord | None:
        self._require_open()
        _validate_uuid7(step_id, label="step id")
        row = self._connection.execute(
            "SELECT * FROM step_run WHERE id = ?",
            (step_id,),
        ).fetchone()
        return StepRunRecord(**dict(row)) if row is not None else None

    def list_step_runs(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[StepRunRecord, ...]:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM step_run
            WHERE run_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (run_id, cursor, page_size),
        ).fetchall()
        return tuple(StepRunRecord(**dict(row)) for row in rows)

    def change_run_state(self, change: RunStateChange) -> tuple[RunRecord, bool]:
        self._validate_run_change(change)
        with self._transaction():
            replayed = self._check_state_command(
                owner_kind="RUN",
                owner_id=change.run_id,
                idempotency_key=change.idempotency_key,
                command_hash=change.command_hash,
                expected_state_version=change.expected_state_version,
                next_state=change.next_state,
            )
            if replayed:
                current = self._select_run(change.run_id)
                if current is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "run state command references a missing run",
                    )
                return current, True
            cursor = self._connection.execute(
                """
                UPDATE run
                SET state = ?, state_version = state_version + 1,
                    terminal_reason_code = ?, started_at_ns = ?, ended_at_ns = ?,
                    cleanup_status = ?, residual_resources_json = ?,
                    recovery_errors_json = ?
                WHERE id = ? AND state = ? AND state_version = ?
                """,
                (
                    change.next_state,
                    change.terminal_reason_code,
                    change.started_at_ns,
                    change.ended_at_ns,
                    change.cleanup_status,
                    change.residual_resources_json,
                    change.recovery_errors_json,
                    change.run_id,
                    change.expected_state,
                    change.expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                self._raise_state_cas_failure(change.run_id, table="run")
            self._insert_state_command(
                owner_kind="RUN",
                owner_id=change.run_id,
                idempotency_key=change.idempotency_key,
                command_hash=change.command_hash,
                expected_state_version=change.expected_state_version,
                next_state=change.next_state,
            )
            updated = self._select_run(change.run_id)
            if updated is None:
                raise RepositoryError(
                    "REPOSITORY_STATE_CORRUPT",
                    "updated run state could not be read",
                )
            return updated, False

    def change_run_state_with_approval(
        self,
        change: RunStateChange,
        approval: RunApprovalRecord,
    ) -> tuple[RunRecord, bool]:
        self._validate_run_change(change)
        self._validate_run_approval(approval)
        if (
            approval.run_id != change.run_id
            or approval.expected_run_state_version != change.expected_state_version
            or change.expected_state != "AWAITING_APPROVAL"
            or change.next_state != ("RUNNING" if approval.decision == "APPROVED" else "ABORTED")
        ):
            raise RepositoryError(
                "REPOSITORY_STATE_CONFLICT",
                "approval and Run transition do not match",
            )
        try:
            with self._transaction():
                replayed = self._check_state_command(
                    owner_kind="RUN",
                    owner_id=change.run_id,
                    idempotency_key=change.idempotency_key,
                    command_hash=change.command_hash,
                    expected_state_version=change.expected_state_version,
                    next_state=change.next_state,
                )
                if replayed:
                    current = self._select_run(change.run_id)
                    if current is None:
                        raise RepositoryError(
                            "REPOSITORY_REFERENCE_INVALID",
                            "approval command references a missing Run",
                        )
                    existing = self._connection.execute(
                        """
                        SELECT * FROM run_approval
                        WHERE run_id = ? AND expected_run_state_version = ?
                        """,
                        (approval.run_id, approval.expected_run_state_version),
                    ).fetchone()
                    if existing is None:
                        raise RepositoryError(
                            "REPOSITORY_STATE_CORRUPT",
                            "replayed approval record is missing",
                        )
                    return current, True
                current = self._select_run(change.run_id)
                if current is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "approval command references a missing Run",
                    )
                if (
                    current.state != change.expected_state
                    or current.state_version != change.expected_state_version
                    or current.approval_binding_hash != approval.binding_hash
                    or current.approval_policy_hash != approval.policy_hash
                    or current.approval_expires_at_ns != approval.expires_at_ns
                    or approval.issued_at_ns >= approval.expires_at_ns
                ):
                    raise RepositoryError(
                        "REPOSITORY_VERSION_CONFLICT",
                        "approval binding or Run version is stale",
                    )
                self._connection.execute(
                    """
                    INSERT INTO run_approval (
                        id, run_id, binding_hash, decision, approver, issued_at_ns,
                        expires_at_ns, expected_run_state_version, policy_hash, audit_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    astuple(approval),
                )
                cursor = self._connection.execute(
                    """
                    UPDATE run
                    SET state = ?, state_version = state_version + 1,
                        terminal_reason_code = ?, started_at_ns = ?, ended_at_ns = ?,
                        cleanup_status = ?, residual_resources_json = ?,
                        recovery_errors_json = ?
                    WHERE id = ? AND state = ? AND state_version = ?
                    """,
                    (
                        change.next_state,
                        change.terminal_reason_code,
                        change.started_at_ns,
                        change.ended_at_ns,
                        change.cleanup_status,
                        change.residual_resources_json,
                        change.recovery_errors_json,
                        change.run_id,
                        change.expected_state,
                        change.expected_state_version,
                    ),
                )
                if cursor.rowcount != 1:
                    self._raise_state_cas_failure(change.run_id, table="run")
                self._insert_state_command(
                    owner_kind="RUN",
                    owner_id=change.run_id,
                    idempotency_key=change.idempotency_key,
                    command_hash=change.command_hash,
                    expected_state_version=change.expected_state_version,
                    next_state=change.next_state,
                )
                updated = self._select_run(change.run_id)
                if updated is None:
                    raise RepositoryError(
                        "REPOSITORY_STATE_CORRUPT",
                        "approved Run state could not be read",
                    )
                return updated, False
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def change_step_state(
        self,
        change: StepStateChange,
    ) -> tuple[StepRunRecord, bool]:
        self._validate_step_change(change)
        with self._transaction():
            replayed = self._check_state_command(
                owner_kind="STEP",
                owner_id=change.step_id,
                idempotency_key=change.idempotency_key,
                command_hash=change.command_hash,
                expected_state_version=change.expected_state_version,
                next_state=change.next_state,
            )
            if replayed:
                current = self._select_step(change.step_id)
                if current is None:
                    raise RepositoryError(
                        "REPOSITORY_REFERENCE_INVALID",
                        "step state command references a missing step",
                    )
                return current, True
            cursor = self._connection.execute(
                """
                UPDATE step_run
                SET state = ?, state_version = state_version + 1,
                    reason_code = ?, outcome_owner = ?, timeout_owner = ?,
                    attempts = ?
                WHERE id = ? AND state = ? AND state_version = ?
                """,
                (
                    change.next_state,
                    change.reason_code,
                    change.outcome_owner,
                    change.timeout_owner,
                    change.attempts,
                    change.step_id,
                    change.expected_state,
                    change.expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                self._raise_state_cas_failure(change.step_id, table="step_run")
            self._insert_state_command(
                owner_kind="STEP",
                owner_id=change.step_id,
                idempotency_key=change.idempotency_key,
                command_hash=change.command_hash,
                expected_state_version=change.expected_state_version,
                next_state=change.next_state,
            )
            updated = self._select_step(change.step_id)
            if updated is None:
                raise RepositoryError(
                    "REPOSITORY_STATE_CORRUPT",
                    "updated step state could not be read",
                )
            return updated, False

    def append_observations(self, observations: Iterable[BulkObservation]) -> None:
        self._require_open()
        if isinstance(observations, str | bytes):
            raise TypeError("observations must be an iterable of BulkObservation")
        records = tuple(observations)
        if not records or len(records) > self._limits.max_bulk_batch:
            raise RepositoryError(
                "REPOSITORY_BULK_BATCH_LIMIT",
                "observation batch must be non-empty and within its configured limit",
            )
        for record in records:
            self._validate_observation(record)
        try:
            with self._transaction():
                self._connection.executemany(
                    """
                    INSERT INTO bulk_observation (
                        id, project_id, protocol, schema_version,
                        received_at_ns, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        (
                            record.id,
                            record.project_id,
                            record.protocol,
                            record.schema_version,
                            record.received_at_ns,
                            record.payload_json,
                        )
                        for record in records
                    ),
                )
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    def list_observations(
        self,
        project_id: str,
        *,
        protocol: str | None = None,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[BulkObservation, ...]:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        if protocol is None:
            rows = self._connection.execute(
                """
                SELECT * FROM bulk_observation
                WHERE project_id = ? AND id > ?
                ORDER BY id
                LIMIT ?
                """,
                (project_id, cursor, page_size),
            ).fetchall()
        else:
            selected_protocol = _validate_text(
                protocol,
                label="observation protocol",
                max_bytes=self._limits.max_text_bytes,
            )
            rows = self._connection.execute(
                """
                SELECT * FROM bulk_observation
                WHERE project_id = ? AND protocol = ? AND id > ?
                ORDER BY id
                LIMIT ?
                """,
                (project_id, selected_protocol, cursor, page_size),
            ).fetchall()
        return tuple(BulkObservation(**dict(row)) for row in rows)

    def delete_observations(self, project_id: str, *, protocol: str) -> int:
        self._require_open()
        _validate_uuid7(project_id, label="project id")
        selected_protocol = _validate_text(
            protocol,
            label="observation protocol",
            max_bytes=self._limits.max_text_bytes,
        )
        with self._transaction():
            cursor = self._connection.execute(
                "DELETE FROM bulk_observation WHERE project_id = ? AND protocol = ?",
                (project_id, selected_protocol),
            )
            return max(0, int(cursor.rowcount))

    def add_event_match(self, record: EventMatchRecord) -> None:
        self._validate_event_match(record)
        self._insert(
            """
            INSERT INTO event_match_result (
                id, run_id, step_id, source, window_start_ns, window_end_ns,
                collector_health, health_required, min_count, max_count,
                expected_sequence_json, within_ns, matched_count,
                matched_event_ids_json, observed_sequence_json, duplicate_count,
                wrong_source_count, out_of_window_count, verdict, reason_code,
                evaluated_at_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            astuple(record),
        )

    def get_event_match(self, match_id: str) -> EventMatchRecord | None:
        self._require_open()
        _validate_uuid7(match_id, label="event match id")
        row = self._connection.execute(
            "SELECT * FROM event_match_result WHERE id = ?",
            (match_id,),
        ).fetchone()
        return EventMatchRecord(**dict(row)) if row is not None else None

    def list_event_matches(
        self,
        run_id: str,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[EventMatchRecord, ...]:
        self._require_open()
        _validate_uuid7(run_id, label="run id")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            """
            SELECT * FROM event_match_result
            WHERE run_id = ? AND id > ?
            ORDER BY id
            LIMIT ?
            """,
            (run_id, cursor, page_size),
        ).fetchall()
        return tuple(EventMatchRecord(**dict(row)) for row in rows)

    def _configure(self) -> None:
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA foreign_keys=ON")
        self._connection.execute(f"PRAGMA busy_timeout={self._limits.busy_timeout_ms}")
        self._connection.execute("PRAGMA synchronous=FULL")

    def _initialize_schema(self) -> None:
        try:
            self._connection.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS repository_schema (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    version INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO repository_schema (singleton, version)
                VALUES (1, 1);

                CREATE TABLE IF NOT EXISTS project (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    safety_policy_json TEXT NOT NULL,
                    retention_json TEXT NOT NULL,
                    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
                    state_version INTEGER NOT NULL DEFAULT 0 CHECK (state_version >= 0)
                );

                CREATE TABLE IF NOT EXISTS device (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    name TEXT NOT NULL,
                    mgmt_host TEXT NOT NULL,
                    resolved_ip TEXT,
                    vendor TEXT,
                    product TEXT,
                    os TEXT,
                    release TEXT,
                    cli_mode TEXT,
                    tags_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_device_project
                ON device(project_id, id);

                CREATE TABLE IF NOT EXISTS endpoint (
                    id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL REFERENCES device(id) ON DELETE RESTRICT,
                    protocol TEXT NOT NULL,
                    role TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                    transport TEXT NOT NULL,
                    address_family TEXT NOT NULL,
                    scope_id TEXT,
                    timeout_ms INTEGER NOT NULL CHECK (timeout_ms > 0),
                    trust_policy_json TEXT NOT NULL,
                    credential_ref_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_device
                ON endpoint(device_id, id);

                CREATE TABLE IF NOT EXISTS scenario_version (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    scenario_id TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    content_yaml TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    UNIQUE (scenario_id, sha256)
                );
                CREATE INDEX IF NOT EXISTS idx_scenario_version_project
                ON scenario_version(project_id, id);

                CREATE TABLE IF NOT EXISTS run (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    scenario_version_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    state_version INTEGER NOT NULL CHECK (state_version >= 0),
                    seed INTEGER NOT NULL,
                    terminal_reason_code TEXT,
                    started_at_ns INTEGER CHECK (
                        started_at_ns IS NULL OR started_at_ns >= 0
                    ),
                    ended_at_ns INTEGER CHECK (
                        ended_at_ns IS NULL OR ended_at_ns >= 0
                    ),
                    cleanup_status TEXT,
                    residual_resources_json TEXT NOT NULL,
                    recovery_errors_json TEXT NOT NULL,
                    approval_binding_hash TEXT,
                    approval_policy_hash TEXT,
                    approval_expires_at_ns INTEGER CHECK (
                        approval_expires_at_ns IS NULL OR approval_expires_at_ns >= 0
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_run_project
                ON run(project_id, id);

                CREATE TABLE IF NOT EXISTS step_run (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES run(id) ON DELETE RESTRICT,
                    parent_id TEXT REFERENCES step_run(id) ON DELETE RESTRICT,
                    step_key TEXT NOT NULL,
                    action TEXT NOT NULL,
                    state TEXT NOT NULL,
                    state_version INTEGER NOT NULL CHECK (state_version >= 0),
                    reason_code TEXT,
                    outcome_owner TEXT,
                    timeout_owner TEXT,
                    attempts INTEGER NOT NULL CHECK (attempts >= 0),
                    UNIQUE (run_id, step_key)
                );
                CREATE INDEX IF NOT EXISTS idx_step_run
                ON step_run(run_id, id);

                CREATE TABLE IF NOT EXISTS evidence_manifest (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL UNIQUE REFERENCES run(id) ON DELETE RESTRICT,
                    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
                    generation INTEGER NOT NULL CHECK (generation > 0),
                    manifest_json TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    committed_at_ns INTEGER NOT NULL CHECK (committed_at_ns >= 0)
                );

                CREATE TABLE IF NOT EXISTS state_command (
                    owner_kind TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    command_hash TEXT NOT NULL,
                    expected_state_version INTEGER NOT NULL,
                    next_state TEXT NOT NULL,
                    PRIMARY KEY (owner_kind, owner_id, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS bulk_observation (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    protocol TEXT NOT NULL,
                    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
                    received_at_ns INTEGER NOT NULL CHECK (received_at_ns >= 0),
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_observation_project
                ON bulk_observation(project_id, id);
                CREATE INDEX IF NOT EXISTS idx_observation_protocol
                ON bulk_observation(project_id, protocol, id);
                CREATE TABLE IF NOT EXISTS api_command (
                    idempotency_key TEXT PRIMARY KEY,
                    command_hash TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),
                    response_status INTEGER,
                    response_body_json TEXT,
                    response_headers_json TEXT,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    completed_at_ns INTEGER CHECK (
                        completed_at_ns IS NULL OR completed_at_ns >= 0
                    ),
                    CHECK (
                        (
                            state = 'IN_PROGRESS'
                            AND response_status IS NULL
                            AND response_body_json IS NULL
                            AND response_headers_json IS NULL
                            AND completed_at_ns IS NULL
                        )
                        OR
                        (
                            state = 'COMPLETED'
                            AND response_status IS NOT NULL
                            AND response_body_json IS NOT NULL
                            AND response_headers_json IS NOT NULL
                            AND completed_at_ns IS NOT NULL
                        )
                    )
                );

                CREATE TABLE IF NOT EXISTS api_audit (
                    id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    status INTEGER NOT NULL CHECK (status BETWEEN 100 AND 599),
                    error_code TEXT,
                    details_redacted_json TEXT NOT NULL,
                    timestamp_ns INTEGER NOT NULL CHECK (timestamp_ns >= 0),
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_api_audit_request
                ON api_audit(request_id, id);

                CREATE TABLE IF NOT EXISTS api_event (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    event_class TEXT NOT NULL CHECK (
                        event_class IN ('control', 'error', 'assertion', 'bulk')
                    ),
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0)
                );
                CREATE INDEX IF NOT EXISTS idx_api_event_class
                ON api_event(event_class, sequence);

                CREATE TABLE IF NOT EXISTS recovery_journal (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    run_id TEXT NOT NULL REFERENCES run(id) ON DELETE RESTRICT,
                    step_id TEXT REFERENCES step_run(id) ON DELETE RESTRICT,
                    idempotency_key TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    inputs_json TEXT NOT NULL,
                    plan_resolved INTEGER NOT NULL CHECK (plan_resolved IN (0, 1)),
                    mandatory INTEGER NOT NULL CHECK (mandatory IN (0, 1)),
                    continue_on_error INTEGER NOT NULL CHECK (
                        continue_on_error IN (0, 1)
                    ),
                    state TEXT NOT NULL CHECK (
                        state IN (
                            'PLANNED', 'EXECUTING', 'SUCCEEDED',
                            'FAILED', 'UNKNOWN'
                        )
                    ),
                    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0),
                    postcondition_json TEXT NOT NULL,
                    error_json TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    updated_at_ns INTEGER NOT NULL CHECK (updated_at_ns >= 0),
                    UNIQUE (run_id, idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS idx_recovery_journal_run
                ON recovery_journal(run_id, sequence);

                CREATE TABLE IF NOT EXISTS run_recovery (
                    run_id TEXT PRIMARY KEY REFERENCES run(id) ON DELETE RESTRICT,
                    trigger TEXT NOT NULL CHECK (trigger IN ('CRASH', 'CANCEL')),
                    phase TEXT NOT NULL CHECK (
                        phase IN (
                            'DETECTED', 'COMPENSATING', 'FLUSHING',
                            'COMMITTING', 'COMPLETED'
                        )
                    ),
                    started_at_ns INTEGER NOT NULL CHECK (started_at_ns >= 0),
                    updated_at_ns INTEGER NOT NULL CHECK (updated_at_ns >= 0),
                    completed_at_ns INTEGER CHECK (
                        completed_at_ns IS NULL OR completed_at_ns >= 0
                    )
                );

                CREATE TABLE IF NOT EXISTS inventory_import (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    source_format TEXT NOT NULL CHECK (source_format IN ('csv', 'json')),
                    input_sha256 TEXT NOT NULL,
                    preview_hash TEXT NOT NULL,
                    base_project_version INTEGER NOT NULL CHECK (base_project_version >= 0),
                    plan_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('DRY_RUN', 'COMMITTED')),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    committed_at_ns INTEGER CHECK (
                        committed_at_ns IS NULL OR committed_at_ns >= 0
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_inventory_import_project
                ON inventory_import(project_id, id);

                CREATE TABLE IF NOT EXISTS api_session (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES project(id) ON DELETE RESTRICT,
                    run_id TEXT REFERENCES run(id) ON DELETE RESTRICT,
                    device_id TEXT NOT NULL REFERENCES device(id) ON DELETE RESTRICT,
                    protocol TEXT NOT NULL,
                    transport_session_id TEXT,
                    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
                    state TEXT NOT NULL CHECK (
                        state IN ('OPENING', 'READY', 'CLOSING', 'CLOSED', 'ERROR')
                    ),
                    state_version INTEGER NOT NULL CHECK (state_version >= 0),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    updated_at_ns INTEGER NOT NULL CHECK (updated_at_ns >= 0)
                );
                CREATE INDEX IF NOT EXISTS idx_api_session_list
                ON api_session(id);
                CREATE INDEX IF NOT EXISTS idx_api_session_run
                ON api_session(run_id, state);

                CREATE TABLE IF NOT EXISTS api_listener (
                    id TEXT PRIMARY KEY,
                    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('RUN', 'MANUAL_SESSION')),
                    owner_run_id TEXT REFERENCES run(id) ON DELETE RESTRICT,
                    owner_manual_session_id TEXT REFERENCES api_session(id) ON DELETE RESTRICT,
                    protocol TEXT NOT NULL,
                    bind_host TEXT NOT NULL,
                    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                    transport TEXT NOT NULL,
                    lease_id TEXT NOT NULL,
                    lease_expires_at_ns INTEGER NOT NULL CHECK (lease_expires_at_ns >= 0),
                    worker_id TEXT,
                    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
                    readiness_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (
                        state IN ('CREATED', 'STARTING', 'READY', 'STOPPING', 'STOPPED', 'ERROR')
                    ),
                    state_version INTEGER NOT NULL CHECK (state_version >= 0),
                    created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                    updated_at_ns INTEGER NOT NULL CHECK (updated_at_ns >= 0),
                    CHECK (
                        (
                            owner_kind = 'RUN'
                            AND owner_run_id IS NOT NULL
                            AND owner_manual_session_id IS NULL
                        )
                        OR
                        (
                            owner_kind = 'MANUAL_SESSION'
                            AND owner_run_id IS NULL
                            AND owner_manual_session_id IS NOT NULL
                        )
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_api_listener_list
                ON api_listener(id);
                CREATE INDEX IF NOT EXISTS idx_api_listener_run
                ON api_listener(owner_run_id, state);

                CREATE TABLE IF NOT EXISTS run_approval (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES run(id) ON DELETE RESTRICT,
                    binding_hash TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
                    approver TEXT NOT NULL,
                    issued_at_ns INTEGER NOT NULL CHECK (issued_at_ns >= 0),
                    expires_at_ns INTEGER NOT NULL CHECK (expires_at_ns > issued_at_ns),
                    expected_run_state_version INTEGER NOT NULL CHECK (
                        expected_run_state_version >= 0
                    ),
                    policy_hash TEXT NOT NULL,
                    audit_id TEXT,
                    UNIQUE (run_id, expected_run_state_version)
                );
                UPDATE repository_schema
                SET version = 2
                WHERE singleton = 1 AND version = 1;
                UPDATE repository_schema
                SET version = 3
                WHERE singleton = 1 AND version = 2;
                UPDATE repository_schema
                SET version = 4
                WHERE singleton = 1 AND version = 3;
                UPDATE repository_schema
                SET version = 5
                WHERE singleton = 1 AND version = 4;
                COMMIT;
                """
            )
        except sqlite3.Error as cause:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise RepositoryError(
                "REPOSITORY_SCHEMA_INIT_FAILED",
                "SQLite repository schema could not be initialized",
            ) from cause
        self._migrate_schema_v6()
        self._migrate_schema_v7()
        self._migrate_schema_v8()
        self._migrate_schema_v9()
        row = self._connection.execute(
            "SELECT version FROM repository_schema WHERE singleton = 1"
        ).fetchone()
        if row is None or int(row[0]) != self._SCHEMA_VERSION:
            raise RepositoryError(
                "REPOSITORY_SCHEMA_UNSUPPORTED",
                "SQLite repository schema version is unsupported",
            )

    def _migrate_schema_v6(self) -> None:
        row = self._connection.execute(
            "SELECT version FROM repository_schema WHERE singleton = 1"
        ).fetchone()
        if row is None or int(row[0]) == self._SCHEMA_VERSION:
            return
        if int(row[0]) != 5:
            return
        project_columns = {
            str(item["name"])
            for item in self._connection.execute("PRAGMA table_info(project)").fetchall()
        }
        run_columns = {
            str(item["name"])
            for item in self._connection.execute("PRAGMA table_info(run)").fetchall()
        }
        try:
            with self._transaction():
                if "state_version" not in project_columns:
                    self._connection.execute(
                        "ALTER TABLE project ADD COLUMN state_version INTEGER NOT NULL DEFAULT 0"
                    )
                if "approval_binding_hash" not in run_columns:
                    self._connection.execute(
                        "ALTER TABLE run ADD COLUMN approval_binding_hash TEXT"
                    )
                if "approval_policy_hash" not in run_columns:
                    self._connection.execute("ALTER TABLE run ADD COLUMN approval_policy_hash TEXT")
                if "approval_expires_at_ns" not in run_columns:
                    self._connection.execute(
                        "ALTER TABLE run ADD COLUMN approval_expires_at_ns INTEGER"
                    )
                self._connection.execute(
                    "UPDATE repository_schema SET version = 6 WHERE singleton = 1 AND version = 5"
                )
        except sqlite3.Error as cause:
            raise RepositoryError(
                "REPOSITORY_SCHEMA_INIT_FAILED",
                "SQLite repository schema v6 migration failed",
            ) from cause

    def _migrate_schema_v7(self) -> None:
        row = self._connection.execute(
            "SELECT version FROM repository_schema WHERE singleton = 1"
        ).fetchone()
        if row is None or int(row[0]) == self._SCHEMA_VERSION:
            return
        if int(row[0]) != 6:
            return
        try:
            with self._transaction():
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS event_match_result (
                        id TEXT PRIMARY KEY,
                        run_id TEXT NOT NULL REFERENCES run(id) ON DELETE RESTRICT,
                        step_id TEXT NOT NULL REFERENCES step_run(id) ON DELETE RESTRICT,
                        source TEXT NOT NULL,
                        window_start_ns INTEGER NOT NULL CHECK (window_start_ns >= 0),
                        window_end_ns INTEGER NOT NULL CHECK (
                            window_end_ns > window_start_ns
                        ),
                        collector_health TEXT NOT NULL CHECK (
                            collector_health IN ('HEALTHY', 'UNHEALTHY', 'UNKNOWN')
                        ),
                        health_required INTEGER NOT NULL CHECK (
                            health_required IN (0, 1)
                        ),
                        min_count INTEGER NOT NULL CHECK (min_count >= 0),
                        max_count INTEGER NOT NULL CHECK (max_count >= min_count),
                        expected_sequence_json TEXT NOT NULL,
                        within_ns INTEGER CHECK (within_ns IS NULL OR within_ns > 0),
                        matched_count INTEGER NOT NULL CHECK (matched_count >= 0),
                        matched_event_ids_json TEXT NOT NULL,
                        observed_sequence_json TEXT NOT NULL,
                        duplicate_count INTEGER NOT NULL CHECK (duplicate_count >= 0),
                        wrong_source_count INTEGER NOT NULL CHECK (wrong_source_count >= 0),
                        out_of_window_count INTEGER NOT NULL CHECK (
                            out_of_window_count >= 0
                        ),
                        verdict TEXT NOT NULL CHECK (
                            verdict IN ('PASSED', 'FAILED', 'INCONCLUSIVE')
                        ),
                        reason_code TEXT NOT NULL,
                        evaluated_at_ns INTEGER NOT NULL CHECK (evaluated_at_ns >= 0)
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_event_match_run
                    ON event_match_result(run_id, id)
                    """
                )
                self._connection.execute(
                    """
                    UPDATE repository_schema
                    SET version = 7
                    WHERE singleton = 1 AND version = 6
                    """
                )
        except sqlite3.Error as cause:
            raise RepositoryError(
                "REPOSITORY_SCHEMA_INIT_FAILED",
                "SQLite repository schema v7 migration failed",
            ) from cause

    def _migrate_schema_v8(self) -> None:
        row = self._connection.execute(
            "SELECT version FROM repository_schema WHERE singleton = 1"
        ).fetchone()
        if row is None or int(row[0]) == self._SCHEMA_VERSION:
            return
        if int(row[0]) != 7:
            return
        try:
            with self._transaction():
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS artifact (
                        id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        path TEXT NOT NULL UNIQUE,
                        media_type TEXT NOT NULL,
                        schema_version TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
                        hash_kind TEXT NOT NULL CHECK (
                            hash_kind IN ('PLAINTEXT', 'CIPHERTEXT')
                        ),
                        content_sha256 TEXT NOT NULL,
                        classification TEXT NOT NULL CHECK (
                            classification IN ('INTERNAL', 'SENSITIVE', 'SECRET_BEARING')
                        ),
                        encryption_json TEXT,
                        redaction_state TEXT NOT NULL CHECK (
                            redaction_state IN ('NONE', 'REDACTED', 'ENCRYPTED')
                        ),
                        provenance_json TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (
                            state IN ('COMMITTED', 'QUARANTINED')
                        ),
                        created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                        CHECK (
                            (
                                classification = 'SECRET_BEARING'
                                AND hash_kind = 'CIPHERTEXT'
                                AND redaction_state = 'ENCRYPTED'
                                AND encryption_json IS NOT NULL
                            )
                            OR
                            (
                                classification != 'SECRET_BEARING'
                                AND hash_kind = 'PLAINTEXT'
                                AND redaction_state != 'ENCRYPTED'
                                AND encryption_json IS NULL
                            )
                        )
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS artifact_link (
                        artifact_id TEXT NOT NULL REFERENCES artifact(id) ON DELETE RESTRICT,
                        owner_kind TEXT NOT NULL CHECK (owner_kind IN ('RUN', 'STEP')),
                        owner_id TEXT NOT NULL,
                        relation TEXT NOT NULL,
                        segment_id TEXT,
                        row_id TEXT,
                        CHECK (row_id IS NULL OR segment_id IS NOT NULL)
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_artifact_link_identity
                    ON artifact_link(
                        artifact_id,
                        owner_kind,
                        owner_id,
                        relation,
                        IFNULL(segment_id, ''),
                        IFNULL(row_id, '')
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_artifact_link_owner
                    ON artifact_link(owner_kind, owner_id, artifact_id)
                    """
                )
                self._connection.execute(
                    """
                    UPDATE repository_schema
                    SET version = 8
                    WHERE singleton = 1 AND version = 7
                    """
                )
        except sqlite3.Error as cause:
            raise RepositoryError(
                "REPOSITORY_SCHEMA_INIT_FAILED",
                "SQLite repository schema v8 migration failed",
            ) from cause

    def _migrate_schema_v9(self) -> None:
        row = self._connection.execute(
            "SELECT version FROM repository_schema WHERE singleton = 1"
        ).fetchone()
        if row is None or int(row[0]) == self._SCHEMA_VERSION:
            return
        if int(row[0]) != 8:
            return
        try:
            with self._transaction():
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS counter_profile (
                        profile_id TEXT PRIMARY KEY,
                        schema_version TEXT NOT NULL,
                        profile_json TEXT NOT NULL,
                        profile_sha256 TEXT NOT NULL,
                        created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0)
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS counter_sample (
                        id TEXT PRIMARY KEY,
                        run_id TEXT NOT NULL REFERENCES run(id) ON DELETE RESTRICT,
                        profile_id TEXT NOT NULL REFERENCES counter_profile(profile_id)
                            ON DELETE RESTRICT,
                        stage TEXT NOT NULL,
                        chain TEXT NOT NULL CHECK (chain IN ('transport', 'semantic')),
                        host_id TEXT NOT NULL,
                        measurement_window_id TEXT NOT NULL,
                        window_sequence INTEGER NOT NULL CHECK (window_sequence > 0),
                        unit TEXT NOT NULL CHECK (
                            unit IN (
                                'datagram', 'frame', 'byte', 'message',
                                'record', 'transaction', 'row'
                            )
                        ),
                        status TEXT NOT NULL CHECK (
                            status IN ('known', 'unknown', 'not_applicable')
                        ),
                        envelope_json TEXT NOT NULL,
                        envelope_sha256 TEXT NOT NULL,
                        created_at_ns INTEGER NOT NULL CHECK (created_at_ns >= 0),
                        UNIQUE (
                            run_id, profile_id, measurement_window_id,
                            window_sequence, stage
                        )
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_counter_sample_window
                    ON counter_sample(
                        run_id, profile_id, measurement_window_id,
                        window_sequence, stage
                    )
                    """
                )
                self._connection.execute(
                    """
                    UPDATE repository_schema
                    SET version = 9
                    WHERE singleton = 1 AND version = 8
                    """
                )
        except sqlite3.Error as cause:
            raise RepositoryError(
                "REPOSITORY_SCHEMA_INIT_FAILED",
                "SQLite repository schema v9 migration failed",
            ) from cause

    @contextmanager
    def synchronized(self) -> Iterator[None]:
        with self._transaction_lock:
            self._require_open()
            yield

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        with self._transaction_lock:
            self._require_open()
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                yield
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
            else:
                self._connection.execute("COMMIT")

    def _insert(self, statement: str, values: tuple[object, ...]) -> None:
        self._require_open()
        try:
            with self._transaction():
                self._connection.execute(statement, values)
        except sqlite3.IntegrityError as cause:
            self._raise_integrity(cause)

    @staticmethod
    def _raise_integrity(cause: sqlite3.IntegrityError) -> None:
        code = (
            "REPOSITORY_REFERENCE_INVALID"
            if "FOREIGN KEY" in str(cause).upper()
            else "REPOSITORY_CONFLICT"
        )
        raise RepositoryError(
            code,
            "repository mutation violated an identity or reference constraint",
        ) from cause

    def _check_state_command(
        self,
        *,
        owner_kind: str,
        owner_id: str,
        idempotency_key: str,
        command_hash: str,
        expected_state_version: int,
        next_state: str,
    ) -> bool:
        row = self._connection.execute(
            """
            SELECT command_hash, expected_state_version, next_state
            FROM state_command
            WHERE owner_kind = ? AND owner_id = ? AND idempotency_key = ?
            """,
            (owner_kind, owner_id, idempotency_key),
        ).fetchone()
        if row is None:
            return False
        if (
            str(row["command_hash"]) != command_hash
            or int(row["expected_state_version"]) != expected_state_version
            or str(row["next_state"]) != next_state
        ):
            raise RepositoryError(
                "REPOSITORY_IDEMPOTENCY_CONFLICT",
                "idempotency key was already used for a different state command",
            )
        return True

    def _insert_state_command(
        self,
        *,
        owner_kind: str,
        owner_id: str,
        idempotency_key: str,
        command_hash: str,
        expected_state_version: int,
        next_state: str,
    ) -> None:
        self._connection.execute(
            """
            INSERT INTO state_command (
                owner_kind, owner_id, idempotency_key,
                command_hash, expected_state_version, next_state
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                owner_kind,
                owner_id,
                idempotency_key,
                command_hash,
                expected_state_version,
                next_state,
            ),
        )

    def _raise_state_cas_failure(self, owner_id: str, *, table: str) -> None:
        if table == "run":
            statement = "SELECT 1 FROM run WHERE id = ?"
        elif table == "step_run":
            statement = "SELECT 1 FROM step_run WHERE id = ?"
        else:
            raise RuntimeError("invalid internal state table")
        row = self._connection.execute(
            statement,
            (owner_id,),
        ).fetchone()
        if row is None:
            raise RepositoryError(
                "REPOSITORY_REFERENCE_INVALID",
                "state command references a missing record",
            )
        raise RepositoryError(
            "REPOSITORY_VERSION_CONFLICT",
            "state command expected version or state is stale",
        )

    def _select_run(self, run_id: str) -> RunRecord | None:
        row = self._connection.execute(
            "SELECT * FROM run WHERE id = ?",
            (run_id,),
        ).fetchone()
        return RunRecord(**dict(row)) if row is not None else None

    def _select_step(self, step_id: str) -> StepRunRecord | None:
        row = self._connection.execute(
            "SELECT * FROM step_run WHERE id = ?",
            (step_id,),
        ).fetchone()
        return StepRunRecord(**dict(row)) if row is not None else None

    def _get_control_record[RecordT](
        self,
        table: str,
        record_id: str,
        record_type: type[RecordT],
    ) -> RecordT | None:
        self._require_open()
        if table not in {"api_listener", "api_session"}:
            raise RuntimeError("invalid control table")
        _validate_uuid7(record_id, label="control resource id")
        row = self._connection.execute(
            f"SELECT * FROM {table} WHERE id = ?",
            (record_id,),
        ).fetchone()
        return record_type(**dict(row)) if row is not None else None

    def _list_control_records[RecordT](
        self,
        table: str,
        after_id: str | None,
        limit: int,
        record_type: type[RecordT],
    ) -> tuple[RecordT, ...]:
        self._require_open()
        if table not in {"api_listener", "api_session"}:
            raise RuntimeError("invalid control table")
        cursor = self._validated_cursor(after_id)
        page_size = self._validated_limit(limit)
        rows = self._connection.execute(
            f"SELECT * FROM {table} WHERE id > ? ORDER BY id LIMIT ?",
            (cursor, page_size),
        ).fetchall()
        return tuple(record_type(**dict(row)) for row in rows)

    def _raise_control_cas_failure(self, table: str, record_id: str) -> None:
        if table not in {"api_listener", "api_session"}:
            raise RuntimeError("invalid control table")
        row = self._connection.execute(
            f"SELECT 1 FROM {table} WHERE id = ?",
            (record_id,),
        ).fetchone()
        code = "REPOSITORY_REFERENCE_INVALID" if row is None else "REPOSITORY_VERSION_CONFLICT"
        raise RepositoryError(code, "control resource state or version is stale")

    def _validate_inventory_import(self, record: InventoryImportRecord) -> None:
        if not isinstance(record, InventoryImportRecord):
            raise TypeError("inventory import record must be InventoryImportRecord")
        _validate_uuid7(record.id, label="inventory import id")
        _validate_uuid7(record.project_id, label="project id")
        if record.source_format not in {"csv", "json"}:
            raise RepositoryError(
                "REPOSITORY_VALUE_INVALID",
                "inventory source format is invalid",
            )
        _validate_sha256(record.input_sha256, label="inventory input hash")
        _validate_sha256(record.preview_hash, label="inventory preview hash")
        self._validate_non_negative(record.base_project_version, label="project version")
        _validate_json_text(
            record.plan_json,
            label="inventory plan",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        if record.status not in {"DRY_RUN", "COMMITTED"}:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "inventory status is invalid")
        self._validate_non_negative(record.created_at_ns, label="inventory created time")
        if record.committed_at_ns is not None:
            self._validate_non_negative(
                record.committed_at_ns,
                label="inventory committed time",
            )

    def _validate_listener(self, record: ListenerRecord) -> None:
        if not isinstance(record, ListenerRecord):
            raise TypeError("listener record must be ListenerRecord")
        _validate_uuid7(record.id, label="listener id")
        if record.owner_kind not in {"RUN", "MANUAL_SESSION"}:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "listener owner is invalid")
        for value, label in (
            (record.owner_run_id, "run id"),
            (record.owner_manual_session_id, "session id"),
        ):
            if value is not None:
                _validate_uuid7(value, label=label)
        for value, label in (
            (record.protocol, "listener protocol"),
            (record.bind_host, "listener bind host"),
            (record.transport, "listener transport"),
            (record.lease_id, "listener lease id"),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        if (
            isinstance(record.port, bool)
            or not isinstance(record.port, int)
            or not 1 <= record.port <= 65535
        ):
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "listener port is invalid")
        self._validate_non_negative(record.lease_expires_at_ns, label="listener lease expiry")
        self._validate_non_negative(record.worker_generation, label="worker generation")
        _validate_json_text(
            record.readiness_json,
            label="listener readiness",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        if record.state not in {"CREATED", "STARTING", "READY", "STOPPING", "STOPPED", "ERROR"}:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "listener state is invalid")
        self._validate_non_negative(record.state_version, label="listener state version")
        self._validate_non_negative(record.created_at_ns, label="listener created time")
        self._validate_non_negative(record.updated_at_ns, label="listener updated time")

    def _validate_session(self, record: SessionRecord) -> None:
        if not isinstance(record, SessionRecord):
            raise TypeError("session record must be SessionRecord")
        for value, label in (
            (record.id, "session id"),
            (record.project_id, "project id"),
            (record.device_id, "device id"),
        ):
            _validate_uuid7(value, label=label)
        if record.run_id is not None:
            _validate_uuid7(record.run_id, label="run id")
        _validate_text(
            record.protocol,
            label="session protocol",
            max_bytes=self._limits.max_text_bytes,
        )
        if record.state not in {"OPENING", "READY", "CLOSING", "CLOSED", "ERROR"}:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "session state is invalid")
        self._validate_non_negative(record.worker_generation, label="worker generation")
        self._validate_non_negative(record.state_version, label="session state version")
        self._validate_non_negative(record.created_at_ns, label="session created time")
        self._validate_non_negative(record.updated_at_ns, label="session updated time")

    def _validate_run_approval(self, record: RunApprovalRecord) -> None:
        if not isinstance(record, RunApprovalRecord):
            raise TypeError("run approval record must be RunApprovalRecord")
        _validate_uuid7(record.id, label="run approval id")
        _validate_uuid7(record.run_id, label="run id")
        _validate_sha256(record.binding_hash, label="approval binding hash")
        _validate_sha256(record.policy_hash, label="approval policy hash")
        if record.decision not in {"APPROVED", "REJECTED"}:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "approval decision is invalid")
        _validate_text(
            record.approver,
            label="approver",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_non_negative(record.issued_at_ns, label="approval issue time")
        self._validate_non_negative(record.expires_at_ns, label="approval expiry")
        if record.expires_at_ns <= record.issued_at_ns:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "approval expiry is invalid")
        self._validate_non_negative(
            record.expected_run_state_version,
            label="approval run version",
        )

    def _validate_project(self, record: ProjectRecord) -> None:
        if not isinstance(record, ProjectRecord):
            raise TypeError("project record must be ProjectRecord")
        _validate_uuid7(record.id, label="project id")
        for label, value in (
            ("project name", record.name),
            ("project owner", record.owner),
            ("project timezone", record.timezone),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        _validate_json_text(
            record.tags_json,
            label="project tags",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )
        for label, value in (
            ("project safety policy", record.safety_policy_json),
            ("project retention", record.retention_json),
        ):
            _validate_json_text(
                value,
                label=label,
                max_bytes=self._limits.max_json_bytes,
                expected_type=dict,
            )
        self._validate_positive(record.schema_version, label="project schema version")
        self._validate_non_negative(record.state_version, label="project state version")

    def _validate_device(self, record: DeviceRecord) -> None:
        if not isinstance(record, DeviceRecord):
            raise TypeError("device record must be DeviceRecord")
        _validate_uuid7(record.id, label="device id")
        _validate_uuid7(record.project_id, label="project id")
        for label, value in (
            ("device name", record.name),
            ("device management host", record.mgmt_host),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        for label, value in (
            ("device resolved IP", record.resolved_ip),
            ("device vendor", record.vendor),
            ("device product", record.product),
            ("device OS", record.os),
            ("device release", record.release),
            ("device CLI mode", record.cli_mode),
        ):
            if value is not None:
                _validate_text(
                    value,
                    label=label,
                    max_bytes=self._limits.max_text_bytes,
                    optional=True,
                )
        _validate_json_text(
            record.tags_json,
            label="device tags",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )

    def _validate_endpoint(self, record: EndpointRecord) -> None:
        if not isinstance(record, EndpointRecord):
            raise TypeError("endpoint record must be EndpointRecord")
        _validate_uuid7(record.id, label="endpoint id")
        _validate_uuid7(record.device_id, label="device id")
        for label, value in (
            ("endpoint protocol", record.protocol),
            ("endpoint role", record.role),
            ("endpoint host", record.host),
            ("endpoint transport", record.transport),
            ("endpoint address family", record.address_family),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        for label, value in (
            ("endpoint scope ID", record.scope_id),
            ("endpoint credential reference", record.credential_ref_id),
        ):
            if value is not None:
                _validate_text(
                    value,
                    label=label,
                    max_bytes=self._limits.max_text_bytes,
                    optional=True,
                )
        if (
            isinstance(record.port, bool)
            or not isinstance(record.port, int)
            or not 1 <= record.port <= 65535
        ):
            raise RepositoryError(
                "REPOSITORY_PORT_INVALID",
                "endpoint port must be an integer from 1 through 65535",
            )
        self._validate_positive(record.timeout_ms, label="endpoint timeout")
        _validate_json_text(
            record.trust_policy_json,
            label="endpoint trust policy",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )

    def _validate_scenario_version(self, record: ScenarioVersionRecord) -> None:
        if not isinstance(record, ScenarioVersionRecord):
            raise TypeError("scenario version record must be ScenarioVersionRecord")
        _validate_uuid7(record.id, label="scenario version id")
        _validate_uuid7(record.project_id, label="project id")
        _validate_uuid7(record.scenario_id, label="scenario id")
        _validate_text(
            record.schema_version,
            label="scenario schema version",
            max_bytes=self._limits.max_text_bytes,
        )
        if (
            not isinstance(record.content_yaml, str)
            or not record.content_yaml
            or len(record.content_yaml.encode()) > self._limits.max_json_bytes
        ):
            raise RepositoryError(
                "REPOSITORY_SCENARIO_CONTENT_INVALID",
                "scenario YAML must be non-empty and within its byte limit",
            )
        expected_hash = hashlib.sha256(record.content_yaml.encode()).hexdigest()
        if _validate_sha256(record.sha256, label="scenario hash") != expected_hash:
            raise RepositoryError(
                "REPOSITORY_HASH_MISMATCH",
                "scenario hash does not match its exact YAML bytes",
            )
        _validate_text(
            record.created_by,
            label="scenario creator",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_optional_time(record.created_at_ns, label="scenario creation time")

    def _validate_evidence_manifest(self, record: EvidenceManifestRecord) -> None:
        if not isinstance(record, EvidenceManifestRecord):
            raise TypeError("evidence manifest record must be EvidenceManifestRecord")
        _validate_uuid7(record.id, label="evidence manifest id")
        _validate_uuid7(record.run_id, label="run id")
        self._validate_positive(record.schema_version, label="manifest schema version")
        self._validate_positive(record.generation, label="manifest generation")
        _validate_json_text(
            record.manifest_json,
            label="evidence manifest",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        expected_hash = hashlib.sha256(record.manifest_json.encode()).hexdigest()
        if _validate_sha256(record.manifest_sha256, label="manifest hash") != expected_hash:
            raise RepositoryError(
                "REPOSITORY_HASH_MISMATCH",
                "manifest hash does not match its canonical JSON bytes",
            )
        self._validate_optional_time(record.committed_at_ns, label="manifest commit time")

    def _validate_artifact(self, record: ArtifactRecord) -> None:
        if not isinstance(record, ArtifactRecord):
            raise TypeError("artifact record must be ArtifactRecord")
        _validate_uuid7(record.id, label="artifact id")
        for label, value in (
            ("artifact kind", record.kind),
            ("artifact path", record.path),
            ("artifact media type", record.media_type),
            ("artifact schema version", record.schema_version),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        path = PurePosixPath(record.path)
        if (
            path.is_absolute()
            or record.path != path.as_posix()
            or "\\" in record.path
            or any(part in {"", ".", ".."} for part in path.parts)
        ):
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_PATH_INVALID",
                "artifact path must be a safe relative POSIX path",
            )
        self._validate_positive(record.size_bytes, label="artifact size")
        if record.hash_kind not in {"PLAINTEXT", "CIPHERTEXT"}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_HASH_KIND_INVALID",
                "artifact hash kind is invalid",
            )
        _validate_sha256(record.content_sha256, label="artifact content hash")
        if record.classification not in {"INTERNAL", "SENSITIVE", "SECRET_BEARING"}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_CLASSIFICATION_INVALID",
                "artifact classification is invalid",
            )
        if record.redaction_state not in {"NONE", "REDACTED", "ENCRYPTED"}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_REDACTION_INVALID",
                "artifact redaction state is invalid",
            )
        if record.state not in {"COMMITTED", "QUARANTINED"}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_STATE_INVALID",
                "artifact state is invalid",
            )
        _validate_json_text(
            record.provenance_json,
            label="artifact provenance",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        if json.loads(record.provenance_json) == {}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_PROVENANCE_REQUIRED",
                "artifact provenance cannot be empty",
            )
        is_secret = record.classification == "SECRET_BEARING"
        if is_secret:
            if (
                record.hash_kind != "CIPHERTEXT"
                or record.redaction_state != "ENCRYPTED"
                or record.encryption_json is None
            ):
                raise RepositoryError(
                    "REPOSITORY_ARTIFACT_SECRET_INVALID",
                    "secret artifact metadata must describe ciphertext only",
                )
            encryption = _validate_json_text(
                record.encryption_json,
                label="artifact encryption metadata",
                max_bytes=self._limits.max_json_bytes,
                expected_type=dict,
            )
            if not encryption:
                raise RepositoryError(
                    "REPOSITORY_ARTIFACT_ENCRYPTION_REQUIRED",
                    "secret artifact encryption metadata cannot be empty",
                )
        elif (
            record.hash_kind != "PLAINTEXT"
            or record.redaction_state == "ENCRYPTED"
            or record.encryption_json is not None
        ):
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_NON_SECRET_INVALID",
                "non-secret artifact metadata cannot claim encryption",
            )
        self._validate_non_negative(record.created_at_ns, label="artifact creation time")

    def _validate_artifact_link(
        self,
        record: ArtifactLinkRecord,
        *,
        artifact_id: str,
    ) -> None:
        if not isinstance(record, ArtifactLinkRecord):
            raise TypeError("artifact link record must be ArtifactLinkRecord")
        if record.artifact_id != artifact_id:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_LINK_INVALID",
                "artifact link identity does not match its artifact",
            )
        _validate_uuid7(record.artifact_id, label="artifact id")
        if record.owner_kind not in {"RUN", "STEP"}:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_OWNER_INVALID",
                "artifact link owner kind is invalid",
            )
        _validate_uuid7(record.owner_id, label="artifact owner id")
        _validate_text(
            record.relation,
            label="artifact link relation",
            max_bytes=self._limits.max_text_bytes,
        )
        for label, value in (
            ("artifact segment id", record.segment_id),
            ("artifact row id", record.row_id),
        ):
            if value is not None:
                _validate_text(
                    value,
                    label=label,
                    max_bytes=self._limits.max_text_bytes,
                    optional=True,
                )
        if record.row_id is not None and record.segment_id is None:
            raise RepositoryError(
                "REPOSITORY_ARTIFACT_LINK_INVALID",
                "artifact row linkage requires a segment",
            )

    def _validate_counter_profile(self, record: CounterProfileRecord) -> None:
        if not isinstance(record, CounterProfileRecord):
            raise TypeError("counter profile record must be CounterProfileRecord")
        _validate_text(
            record.profile_id,
            label="counter profile id",
            max_bytes=self._limits.max_text_bytes,
        )
        _validate_text(
            record.schema_version,
            label="counter profile schema version",
            max_bytes=self._limits.max_text_bytes,
        )
        profile_json = _validate_json_text(
            record.profile_json,
            label="counter profile",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        expected_hash = hashlib.sha256(profile_json.encode()).hexdigest()
        if _validate_sha256(record.profile_sha256, label="counter profile hash") != expected_hash:
            raise RepositoryError(
                "REPOSITORY_HASH_MISMATCH",
                "counter profile hash does not match its canonical JSON",
            )
        payload = json.loads(profile_json)
        if (
            payload.get("profile_id") != record.profile_id
            or payload.get("schema_version") != record.schema_version
        ):
            raise RepositoryError(
                "REPOSITORY_COUNTER_PROFILE_INVALID",
                "counter profile projection does not match its canonical JSON",
            )
        self._validate_non_negative(record.created_at_ns, label="counter profile creation time")

    def _validate_counter_sample(
        self,
        record: CounterSampleRecord,
        *,
        profile_id: str,
    ) -> None:
        if not isinstance(record, CounterSampleRecord):
            raise TypeError("counter sample record must be CounterSampleRecord")
        _validate_uuid7(record.id, label="counter sample id")
        _validate_uuid7(record.run_id, label="run id")
        if record.profile_id != profile_id:
            raise RepositoryError(
                "REPOSITORY_COUNTER_PROFILE_INVALID",
                "counter sample profile does not match its snapshot",
            )
        for label, value in (
            ("counter profile id", record.profile_id),
            ("counter stage", record.stage),
            ("counter host id", record.host_id),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        if record.chain not in {"transport", "semantic"}:
            raise RepositoryError(
                "REPOSITORY_COUNTER_CHAIN_INVALID",
                "counter chain is invalid",
            )
        _validate_uuid7(record.measurement_window_id, label="measurement window id")
        self._validate_positive(record.window_sequence, label="window sequence")
        if record.unit not in {
            "datagram",
            "frame",
            "byte",
            "message",
            "record",
            "transaction",
            "row",
        }:
            raise RepositoryError(
                "REPOSITORY_COUNTER_UNIT_INVALID",
                "counter unit is invalid",
            )
        if record.status not in {"known", "unknown", "not_applicable"}:
            raise RepositoryError(
                "REPOSITORY_COUNTER_STATUS_INVALID",
                "counter status is invalid",
            )
        envelope_json = _validate_json_text(
            record.envelope_json,
            label="counter envelope",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        expected_hash = hashlib.sha256(envelope_json.encode()).hexdigest()
        if _validate_sha256(record.envelope_sha256, label="counter envelope hash") != expected_hash:
            raise RepositoryError(
                "REPOSITORY_HASH_MISMATCH",
                "counter envelope hash does not match its canonical JSON",
            )
        payload = json.loads(envelope_json)
        if (
            payload.get("stage") != record.stage
            or payload.get("chain") != record.chain
            or payload.get("host_id") != record.host_id
            or payload.get("measurement_window_id") != record.measurement_window_id
            or payload.get("window_sequence") != record.window_sequence
            or payload.get("unit") != record.unit
            or payload.get("status") != record.status
        ):
            raise RepositoryError(
                "REPOSITORY_COUNTER_PROJECTION_INVALID",
                "counter row projection does not match its canonical envelope JSON",
            )
        value = payload.get("value")
        reason = payload.get("reason")
        if record.status == "known":
            if isinstance(value, bool) or not isinstance(value, int | float) or reason is not None:
                raise RepositoryError(
                    "REPOSITORY_COUNTER_VALUE_INVALID",
                    "known counter envelope requires numeric value and null reason",
                )
        elif value is not None or not isinstance(reason, dict) or not reason:
            raise RepositoryError(
                "REPOSITORY_COUNTER_VALUE_INVALID",
                "unknown counter envelope requires null value and structured reason",
            )
        self._validate_non_negative(record.created_at_ns, label="counter sample creation time")

    def _validate_api_command(
        self,
        record: ApiCommandRecord,
        *,
        expected_state: str,
    ) -> None:
        if not isinstance(record, ApiCommandRecord):
            raise TypeError("API command record must be ApiCommandRecord")
        _validate_text(
            record.idempotency_key,
            label="API idempotency key",
            max_bytes=256,
        )
        _validate_sha256(record.command_hash, label="API command hash")
        if record.state != expected_state:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                f"API command state must be {expected_state}",
            )
        self._validate_non_negative(record.created_at_ns, label="API command creation")
        self._validate_optional_time(record.completed_at_ns, label="API command completion")
        if expected_state == "IN_PROGRESS":
            if any(
                value is not None
                for value in (
                    record.response_status,
                    record.response_body_json,
                    record.response_headers_json,
                    record.completed_at_ns,
                )
            ):
                raise RepositoryError(
                    "REPOSITORY_STATE_INVALID",
                    "in-progress API command cannot contain a response",
                )
            return
        if (
            isinstance(record.response_status, bool)
            or not isinstance(record.response_status, int)
            or not 100 <= record.response_status <= 599
            or record.response_body_json is None
            or record.response_headers_json is None
            or record.completed_at_ns is None
        ):
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "completed API command requires a complete response",
            )
        _validate_json_text(
            record.response_body_json,
            label="API response body",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        _validate_json_text(
            record.response_headers_json,
            label="API response headers",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        headers = json.loads(record.response_headers_json)
        if any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in headers.items()
        ):
            raise RepositoryError(
                "REPOSITORY_JSON_INVALID",
                "API response headers must be a string mapping",
            )
        if record.completed_at_ns < record.created_at_ns:
            raise RepositoryError(
                "REPOSITORY_TIME_INVALID",
                "API command completion precedes creation",
            )

    def _validate_api_audit(self, record: ApiAuditRecord) -> None:
        if not isinstance(record, ApiAuditRecord):
            raise TypeError("API audit record must be ApiAuditRecord")
        _validate_uuid7(record.id, label="API audit id")
        for value, label in (
            (record.request_id, "API audit request id"),
            (record.actor, "API audit actor"),
            (record.action, "API audit action"),
            (record.target, "API audit target"),
            (record.outcome, "API audit outcome"),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        if (
            isinstance(record.status, bool)
            or not isinstance(record.status, int)
            or not 100 <= record.status <= 599
        ):
            raise RepositoryError(
                "REPOSITORY_INTEGER_INVALID",
                "API audit status must be an HTTP status",
            )
        self._validate_optional_text(record.error_code, label="API audit error code")
        _validate_json_text(
            record.details_redacted_json,
            label="API audit redacted details",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        self._validate_non_negative(record.timestamp_ns, label="API audit timestamp")
        _validate_sha256(record.prev_hash, label="API audit previous hash")
        _validate_sha256(record.entry_hash, label="API audit entry hash")
        payload = {
            "action": record.action,
            "actor": record.actor,
            "details_redacted": json.loads(record.details_redacted_json),
            "error_code": record.error_code,
            "id": record.id,
            "outcome": record.outcome,
            "prev_hash": record.prev_hash,
            "request_id": record.request_id,
            "status": record.status,
            "target": record.target,
            "timestamp_ns": record.timestamp_ns,
        }
        expected = hashlib.sha256(canonical_json(payload).encode()).hexdigest()
        if record.entry_hash != expected:
            raise RepositoryError(
                "REPOSITORY_HASH_MISMATCH",
                "API audit entry hash does not match its canonical fields",
            )

    def _validate_api_event(self, record: ApiEventRecord, *, pending: bool) -> None:
        if not isinstance(record, ApiEventRecord):
            raise TypeError("API event record must be ApiEventRecord")
        _validate_uuid7(record.id, label="API event id")
        if (pending and record.sequence != 0) or (not pending and record.sequence < 1):
            raise RepositoryError(
                "REPOSITORY_INTEGER_INVALID",
                "API event sequence is invalid",
            )
        if record.event_class not in {"control", "error", "assertion", "bulk"}:
            raise RepositoryError(
                "REPOSITORY_VALUE_INVALID",
                "API event class is invalid",
            )
        _validate_text(
            record.kind,
            label="API event kind",
            max_bytes=self._limits.max_text_bytes,
        )
        _validate_json_text(
            record.payload_json,
            label="API event payload",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )
        self._validate_non_negative(record.created_at_ns, label="API event timestamp")

    def _validate_recovery_journal(
        self,
        record: RecoveryJournalRecord,
        *,
        pending: bool,
    ) -> None:
        if not isinstance(record, RecoveryJournalRecord):
            raise TypeError("recovery journal record must be RecoveryJournalRecord")
        _validate_uuid7(record.id, label="recovery action id")
        _validate_uuid7(record.run_id, label="run id")
        if record.step_id is not None:
            _validate_uuid7(record.step_id, label="step id")
        for label, value in (
            ("recovery idempotency key", record.idempotency_key),
            ("recovery action", record.action),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        _validate_sha256(record.plan_hash, label="recovery plan hash")
        if (
            not isinstance(record.plan_resolved, bool)
            or not isinstance(record.mandatory, bool)
            or not isinstance(record.continue_on_error, bool)
        ):
            raise RepositoryError(
                "REPOSITORY_BOOLEAN_INVALID",
                "recovery flags must be booleans",
            )
        if pending and (record.sequence != 0 or record.state != "PLANNED"):
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "new recovery action must be an unsequenced PLANNED record",
            )
        if record.state not in {
            "PLANNED",
            "EXECUTING",
            "SUCCEEDED",
            "FAILED",
            "UNKNOWN",
        }:
            raise RepositoryError(
                "REPOSITORY_STATE_INVALID",
                "recovery action state is unsupported",
            )
        self._validate_non_negative(record.sequence, label="recovery sequence")
        self._validate_non_negative(record.attempt_count, label="recovery attempt count")
        for label, value, expected_type in (
            ("recovery target", record.target_json, object),
            ("recovery inputs", record.inputs_json, dict),
            ("recovery postcondition", record.postcondition_json, dict),
            ("recovery error", record.error_json, dict),
        ):
            _validate_json_text(
                value,
                label=label,
                max_bytes=self._limits.max_json_bytes,
                expected_type=expected_type,
            )
        self._validate_non_negative(record.created_at_ns, label="recovery create time")
        self._validate_non_negative(record.updated_at_ns, label="recovery update time")

    def _validate_observation(self, record: BulkObservation) -> None:
        if not isinstance(record, BulkObservation):
            raise TypeError("observation must be BulkObservation")
        _validate_uuid7(record.id, label="observation id")
        _validate_uuid7(record.project_id, label="project id")
        _validate_text(
            record.protocol,
            label="observation protocol",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_positive(record.schema_version, label="observation schema version")
        if (
            isinstance(record.received_at_ns, bool)
            or not isinstance(record.received_at_ns, int)
            or record.received_at_ns < 0
        ):
            raise RepositoryError(
                "REPOSITORY_TIME_INVALID",
                "observation receive time must be non-negative integer nanoseconds",
            )
        _validate_json_text(
            record.payload_json,
            label="observation payload",
            max_bytes=self._limits.max_json_bytes,
            expected_type=dict,
        )

    def _validate_event_match(self, record: EventMatchRecord) -> None:
        if not isinstance(record, EventMatchRecord):
            raise TypeError("event match record must be EventMatchRecord")
        _validate_uuid7(record.id, label="event match id")
        _validate_uuid7(record.run_id, label="run id")
        _validate_uuid7(record.step_id, label="step id")
        _validate_text(
            record.source,
            label="event source",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_non_negative(record.window_start_ns, label="event window start")
        self._validate_non_negative(record.window_end_ns, label="event window end")
        if record.window_end_ns <= record.window_start_ns:
            raise RepositoryError("REPOSITORY_TIME_INVALID", "event window is invalid")
        if record.collector_health not in {"HEALTHY", "UNHEALTHY", "UNKNOWN"}:
            raise RepositoryError(
                "REPOSITORY_VALUE_INVALID",
                "collector health is invalid",
            )
        if record.health_required not in {0, 1}:
            raise RepositoryError(
                "REPOSITORY_BOOLEAN_INVALID",
                "event health requirement is invalid",
            )
        for label, value in (
            ("minimum event count", record.min_count),
            ("maximum event count", record.max_count),
            ("matched event count", record.matched_count),
            ("duplicate event count", record.duplicate_count),
            ("wrong-source event count", record.wrong_source_count),
            ("out-of-window event count", record.out_of_window_count),
        ):
            self._validate_non_negative(value, label=label)
        if record.max_count < record.min_count:
            raise RepositoryError("REPOSITORY_VALUE_INVALID", "event count range is invalid")
        if record.within_ns is not None:
            self._validate_positive(record.within_ns, label="event within duration")
        for label, value in (
            ("expected event sequence", record.expected_sequence_json),
            ("matched event IDs", record.matched_event_ids_json),
            ("observed event sequence", record.observed_sequence_json),
        ):
            _validate_json_text(
                value,
                label=label,
                max_bytes=self._limits.max_json_bytes,
                expected_type=list,
            )
        matched_ids = json.loads(record.matched_event_ids_json)
        observed = json.loads(record.observed_sequence_json)
        if len(matched_ids) != record.matched_count or len(observed) != record.matched_count:
            raise RepositoryError(
                "REPOSITORY_VALUE_INVALID",
                "event match count does not match its stored sequence",
            )
        if record.verdict not in {"PASSED", "FAILED", "INCONCLUSIVE"}:
            raise RepositoryError("REPOSITORY_STATE_INVALID", "event verdict is invalid")
        _validate_text(
            record.reason_code,
            label="event verdict reason",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_non_negative(record.evaluated_at_ns, label="event evaluation time")

    def _validate_run(self, record: RunRecord) -> None:
        if not isinstance(record, RunRecord):
            raise TypeError("run record must be RunRecord")
        _validate_uuid7(record.id, label="run id")
        _validate_uuid7(record.project_id, label="project id")
        _validate_uuid7(record.scenario_version_id, label="scenario version id")
        _validate_text(
            record.state,
            label="run state",
            max_bytes=self._limits.max_text_bytes,
        )
        self._validate_non_negative(record.state_version, label="run state version")
        if isinstance(record.seed, bool) or not isinstance(record.seed, int):
            raise RepositoryError(
                "REPOSITORY_INTEGER_INVALID",
                "run seed must be an integer",
            )
        self._validate_optional_text(record.terminal_reason_code, label="terminal reason")
        self._validate_optional_time(record.started_at_ns, label="run start time")
        self._validate_optional_time(record.ended_at_ns, label="run end time")
        self._validate_optional_text(record.cleanup_status, label="cleanup status")
        _validate_json_text(
            record.residual_resources_json,
            label="residual resources",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )
        _validate_json_text(
            record.recovery_errors_json,
            label="recovery errors",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )
        approval_values = (
            record.approval_binding_hash,
            record.approval_policy_hash,
            record.approval_expires_at_ns,
        )
        if any(value is not None for value in approval_values):
            if any(value is None for value in approval_values):
                raise RepositoryError(
                    "REPOSITORY_VALUE_INVALID",
                    "run approval context must be complete",
                )
            assert record.approval_binding_hash is not None
            assert record.approval_policy_hash is not None
            assert record.approval_expires_at_ns is not None
            _validate_sha256(record.approval_binding_hash, label="approval binding hash")
            _validate_sha256(record.approval_policy_hash, label="approval policy hash")
            self._validate_non_negative(
                record.approval_expires_at_ns,
                label="approval expiry",
            )

    def _validate_step_run(self, record: StepRunRecord) -> None:
        if not isinstance(record, StepRunRecord):
            raise TypeError("step run record must be StepRunRecord")
        _validate_uuid7(record.id, label="step id")
        _validate_uuid7(record.run_id, label="run id")
        if record.parent_id is not None:
            _validate_uuid7(record.parent_id, label="parent step id")
        for label, value in (
            ("step key", record.step_key),
            ("step action", record.action),
            ("step state", record.state),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        self._validate_non_negative(record.state_version, label="step state version")
        self._validate_optional_text(record.reason_code, label="step reason")
        self._validate_optional_text(record.outcome_owner, label="step outcome owner")
        self._validate_optional_text(record.timeout_owner, label="step timeout owner")
        self._validate_non_negative(record.attempts, label="step attempts")

    def _validate_run_change(self, change: RunStateChange) -> None:
        if not isinstance(change, RunStateChange):
            raise TypeError("run state change must be RunStateChange")
        _validate_uuid7(change.run_id, label="run id")
        for label, value in (
            ("idempotency key", change.idempotency_key),
            ("command hash", change.command_hash),
            ("expected run state", change.expected_state),
            ("next run state", change.next_state),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        self._validate_non_negative(
            change.expected_state_version,
            label="expected run state version",
        )
        self._validate_optional_time(change.started_at_ns, label="run start time")
        self._validate_optional_time(change.ended_at_ns, label="run end time")
        self._validate_optional_text(
            change.terminal_reason_code,
            label="terminal reason",
        )
        self._validate_optional_text(change.cleanup_status, label="cleanup status")
        _validate_json_text(
            change.residual_resources_json,
            label="residual resources",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )
        _validate_json_text(
            change.recovery_errors_json,
            label="recovery errors",
            max_bytes=self._limits.max_json_bytes,
            expected_type=list,
        )

    def _validate_step_change(self, change: StepStateChange) -> None:
        if not isinstance(change, StepStateChange):
            raise TypeError("step state change must be StepStateChange")
        _validate_uuid7(change.step_id, label="step id")
        for label, value in (
            ("idempotency key", change.idempotency_key),
            ("command hash", change.command_hash),
            ("expected step state", change.expected_state),
            ("next step state", change.next_state),
            ("step transition reason", change.reason_code),
        ):
            _validate_text(value, label=label, max_bytes=self._limits.max_text_bytes)
        self._validate_non_negative(
            change.expected_state_version,
            label="expected step state version",
        )
        self._validate_optional_text(change.outcome_owner, label="step outcome owner")
        self._validate_optional_text(change.timeout_owner, label="step timeout owner")
        self._validate_non_negative(change.attempts, label="step attempts")

    def _validated_limit(self, value: int) -> int:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 1
            or value > self._limits.max_page_size
        ):
            raise RepositoryError(
                "REPOSITORY_PAGE_LIMIT_INVALID",
                "repository page size is outside its configured bounds",
            )
        return value

    @staticmethod
    def _validate_positive(value: int, *, label: str) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise RepositoryError(
                "REPOSITORY_INTEGER_INVALID",
                f"{label} must be a positive integer",
            )

    def _validate_optional_text(self, value: str | None, *, label: str) -> None:
        if value is not None:
            _validate_text(
                value,
                label=label,
                max_bytes=self._limits.max_text_bytes,
                optional=True,
            )

    @staticmethod
    def _validate_non_negative(value: int, *, label: str) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise RepositoryError(
                "REPOSITORY_INTEGER_INVALID",
                f"{label} must be a non-negative integer",
            )

    @staticmethod
    def _validate_optional_time(value: int | None, *, label: str) -> None:
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value < 0
        ):
            raise RepositoryError(
                "REPOSITORY_TIME_INVALID",
                f"{label} must be non-negative integer nanoseconds",
            )

    @staticmethod
    def _validated_cursor(value: str | None) -> str:
        if value is None:
            return ""
        return _validate_uuid7(value, label="repository cursor")

    def _require_open(self) -> None:
        if self._closed:
            raise RepositoryError(
                "REPOSITORY_CLOSED",
                "SQLite repository is closed",
            )
