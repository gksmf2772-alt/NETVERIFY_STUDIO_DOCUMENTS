"""Local API control-plane lifecycle and Run decision service."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from netverify.domain import RunState
from netverify.storage import (
    ControlStore,
    ListenerRecord,
    RepositoryError,
    RunApprovalRecord,
    SessionRecord,
    canonical_json,
    new_uuid7,
)

from .project_device_service import ProjectDeviceService
from .run_state_service import RunStateService, TransitionRun


class ControlServiceError(RuntimeError):
    """Stable control-plane failure safe for API translation."""

    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class OpenSession:
    project_id: str
    device_id: str
    protocol: str
    run_id: str | None = None


@dataclass(frozen=True, slots=True)
class CreateListener:
    owner_kind: str
    owner_id: str
    protocol: str
    bind_host: str
    port: int
    transport: str
    lease_seconds: int = 300


@dataclass(frozen=True, slots=True)
class DecideRun:
    run_id: str
    expected_state_version: int
    binding_hash: str
    policy_hash: str
    expires_at_ns: int
    approver: str
    idempotency_key: str


@dataclass(frozen=True, slots=True)
class CancelRun:
    run_id: str
    expected_state_version: int
    idempotency_key: str
    reason_code: str = "API_CANCEL_REQUESTED"


@dataclass(frozen=True, slots=True)
class SessionOpenResult:
    transport_session_id: str
    worker_generation: int = 1


@dataclass(frozen=True, slots=True)
class ListenerStartResult:
    worker_id: str
    worker_generation: int
    readiness: Mapping[str, object]


@runtime_checkable
class ControlBackend(Protocol):
    def open_session(self, session: SessionRecord) -> SessionOpenResult: ...

    def close_session(self, session: SessionRecord) -> None: ...

    def start_listener(self, listener: ListenerRecord) -> ListenerStartResult: ...

    def stop_listener(self, listener: ListenerRecord) -> None: ...


class LocalControlBackend(ControlBackend):
    """Default in-process adapter used until a protocol worker is attached."""

    def open_session(self, session: SessionRecord) -> SessionOpenResult:
        return SessionOpenResult(f"local:{session.id}")

    def close_session(self, session: SessionRecord) -> None:
        return None

    def start_listener(self, listener: ListenerRecord) -> ListenerStartResult:
        return ListenerStartResult(
            worker_id=f"local:{listener.id}",
            worker_generation=listener.worker_generation + 1,
            readiness={"ready": True},
        )

    def stop_listener(self, listener: ListenerRecord) -> None:
        return None


class ControlService:
    """Own session/listener leases and policy-bound Run decisions."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        runs: RunStateService,
        store: ControlStore,
        *,
        backend: ControlBackend | None = None,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(runs, RunStateService):
            raise TypeError("runs must implement RunStateService")
        if not isinstance(store, ControlStore):
            raise TypeError("store must implement ControlStore")
        selected_backend = LocalControlBackend() if backend is None else backend
        if not isinstance(selected_backend, ControlBackend):
            raise TypeError("backend must implement ControlBackend")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("control factories must be callable")
        self._inventory = inventory
        self._runs = runs
        self._store = store
        self._backend = selected_backend
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def open_session(self, command: OpenSession) -> SessionRecord:
        if not isinstance(command, OpenSession):
            raise TypeError("command must be OpenSession")
        device = self._inventory.get_device(command.device_id)
        if device is None or device.project_id != command.project_id:
            raise ControlServiceError("SESSION_REFERENCE_INVALID", "session device is invalid")
        if command.run_id is not None:
            run = self._runs.get_run(command.run_id)
            if run is None or run.project_id != command.project_id:
                raise ControlServiceError("SESSION_REFERENCE_INVALID", "session Run is invalid")
            if RunState(run.state) in _RUN_TERMINAL:
                raise ControlServiceError(
                    "INVALID_STATE_TRANSITION", "terminal Run cannot own a session"
                )
        _required_text(command.protocol, "session protocol")
        now_ns = self._clock_ns()
        opening = SessionRecord(
            id=self._id_factory(),
            project_id=command.project_id,
            run_id=command.run_id,
            device_id=command.device_id,
            protocol=command.protocol,
            transport_session_id=None,
            worker_generation=0,
            state="OPENING",
            state_version=0,
            created_at_ns=now_ns,
            updated_at_ns=now_ns,
        )
        self._mutate(lambda: self._store.add_session(opening))
        try:
            opened = self._backend.open_session(opening)
            if not isinstance(opened, SessionOpenResult):
                raise TypeError("session backend returned an invalid result")
            _required_text(opened.transport_session_id, "transport session id")
            _non_negative_integer(opened.worker_generation, "worker generation", minimum=1)
            return self._change_session(
                opening,
                next_state="READY",
                transport_session_id=opened.transport_session_id,
                worker_generation=opened.worker_generation,
            )
        except Exception as cause:
            self._best_effort_session_error(opening)
            if isinstance(cause, ControlServiceError):
                raise
            raise ControlServiceError(
                "SESSION_OPEN_FAILED", "session could not be opened"
            ) from cause

    def get_session(self, session_id: str) -> SessionRecord | None:
        return self._read(lambda: self._store.get_session(session_id))

    def list_sessions(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[SessionRecord, ...]:
        return self._read(lambda: self._store.list_sessions(after_id=after_id, limit=limit))

    def close_session(self, session_id: str, *, expected_state_version: int) -> SessionRecord:
        current = self.get_session(session_id)
        if current is None:
            raise ControlServiceError("SESSION_NOT_FOUND", "session does not exist")
        if current.state == "CLOSED":
            if current.state_version == expected_state_version:
                return current
            raise ControlServiceError("VERSION_CONFLICT", "session version is stale")
        if current.state != "READY":
            raise ControlServiceError("INVALID_STATE_TRANSITION", "session cannot be closed")
        if self._read(lambda: self._store.has_active_session_listeners(current.id)):
            raise ControlServiceError(
                "INVALID_STATE_TRANSITION",
                "session cannot close while an owned listener is active",
            )
        closing = self._change_session(
            current,
            expected_state_version=expected_state_version,
            next_state="CLOSING",
            transport_session_id=current.transport_session_id,
            worker_generation=current.worker_generation,
        )
        try:
            self._backend.close_session(closing)
            return self._change_session(
                closing,
                next_state="CLOSED",
                transport_session_id=None,
                worker_generation=closing.worker_generation,
            )
        except Exception as cause:
            self._best_effort_session_error(closing)
            raise ControlServiceError(
                "SESSION_CLOSE_FAILED", "session could not be closed"
            ) from cause

    def create_listener(self, command: CreateListener) -> ListenerRecord:
        if not isinstance(command, CreateListener):
            raise TypeError("command must be CreateListener")
        if command.owner_kind == "RUN":
            run = self._runs.get_run(command.owner_id)
            if run is None or RunState(run.state) in _RUN_TERMINAL:
                raise ControlServiceError("LISTENER_REFERENCE_INVALID", "listener Run is invalid")
            owner_run_id, owner_session_id = command.owner_id, None
        elif command.owner_kind == "MANUAL_SESSION":
            session = self.get_session(command.owner_id)
            if session is None or session.state != "READY" or session.run_id is not None:
                raise ControlServiceError("LISTENER_REFERENCE_INVALID", "manual session is invalid")
            owner_run_id, owner_session_id = None, command.owner_id
        else:
            raise ControlServiceError("LISTENER_OWNER_INVALID", "listener owner is invalid")
        _required_text(command.protocol, "listener protocol")
        _required_text(command.transport, "listener transport")
        try:
            if not ipaddress.ip_address(command.bind_host).is_loopback:
                raise ValueError
        except ValueError as cause:
            raise ControlServiceError(
                "LISTENER_BIND_INVALID", "listener bind host must be loopback"
            ) from cause
        if (
            isinstance(command.port, bool)
            or not isinstance(command.port, int)
            or not 1 <= command.port <= 65535
        ):
            raise ControlServiceError("LISTENER_PORT_INVALID", "listener port is invalid")
        if (
            isinstance(command.lease_seconds, bool)
            or not isinstance(command.lease_seconds, int)
            or command.lease_seconds < 1
        ):
            raise ControlServiceError("LISTENER_LEASE_INVALID", "listener lease is invalid")
        now_ns = self._clock_ns()
        record = ListenerRecord(
            id=self._id_factory(),
            owner_kind=command.owner_kind,
            owner_run_id=owner_run_id,
            owner_manual_session_id=owner_session_id,
            protocol=command.protocol,
            bind_host=command.bind_host,
            port=command.port,
            transport=command.transport,
            lease_id=self._id_factory(),
            lease_expires_at_ns=now_ns + command.lease_seconds * 1_000_000_000,
            worker_id=None,
            worker_generation=0,
            readiness_json="{}",
            state="CREATED",
            state_version=0,
            created_at_ns=now_ns,
            updated_at_ns=now_ns,
        )
        self._mutate(lambda: self._store.add_listener(record))
        return record

    def get_listener(self, listener_id: str) -> ListenerRecord | None:
        return self._read(lambda: self._store.get_listener(listener_id))

    def list_listeners(
        self,
        *,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[ListenerRecord, ...]:
        return self._read(lambda: self._store.list_listeners(after_id=after_id, limit=limit))

    def start_listener(self, listener_id: str, *, expected_state_version: int) -> ListenerRecord:
        current = self._listener_for_transition(listener_id, "CREATED", expected_state_version)
        if self._clock_ns() >= current.lease_expires_at_ns:
            raise ControlServiceError("LISTENER_LEASE_EXPIRED", "listener lease has expired")
        starting = self._change_listener(current, next_state="STARTING")
        try:
            started = self._backend.start_listener(starting)
            if not isinstance(started, ListenerStartResult):
                raise TypeError("listener backend returned an invalid result")
            _required_text(started.worker_id, "listener worker id")
            _non_negative_integer(started.worker_generation, "worker generation", minimum=1)
            return self._change_listener(
                starting,
                next_state="READY",
                worker_id=started.worker_id,
                worker_generation=started.worker_generation,
                readiness=started.readiness,
            )
        except Exception as cause:
            self._best_effort_listener_error(starting)
            raise ControlServiceError(
                "LISTENER_START_FAILED", "listener could not be started"
            ) from cause

    def stop_listener(self, listener_id: str, *, expected_state_version: int) -> ListenerRecord:
        current = self._listener_for_transition(listener_id, "READY", expected_state_version)
        stopping = self._change_listener(
            current,
            next_state="STOPPING",
            worker_id=current.worker_id,
            worker_generation=current.worker_generation,
            readiness={"ready": False},
        )
        try:
            self._backend.stop_listener(stopping)
            return self._change_listener(
                stopping,
                next_state="STOPPED",
                worker_id=None,
                worker_generation=stopping.worker_generation,
                readiness={"ready": False},
            )
        except Exception as cause:
            self._best_effort_listener_error(stopping)
            raise ControlServiceError(
                "LISTENER_STOP_FAILED", "listener could not be stopped"
            ) from cause

    def approve_run(self, command: DecideRun):
        return self._decide_run(command, approved=True)

    def reject_run(self, command: DecideRun):
        return self._decide_run(command, approved=False)

    def cancel_run(self, command: CancelRun):
        if not isinstance(command, CancelRun):
            raise TypeError("command must be CancelRun")
        run = self._runs.get_run(command.run_id)
        if run is None:
            raise ControlServiceError("RUN_NOT_FOUND", "run does not exist")
        if run.state_version != command.expected_state_version:
            raise ControlServiceError("VERSION_CONFLICT", "Run version is stale")
        state = RunState(run.state)
        if state in _RUN_TERMINAL:
            raise ControlServiceError(
                "INVALID_STATE_TRANSITION", "terminal Run cannot be cancelled"
            )
        has_resources = self._read(lambda: self._store.has_active_run_resources(run.id))
        next_state = (
            RunState.CANCELLING
            if has_resources or state is RunState.RUNNING
            else RunState.CANCELLED
        )
        return self._runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=state,
                expected_state_version=run.state_version,
                next_state=next_state,
                idempotency_key=command.idempotency_key,
                reason_code=command.reason_code,
                cleanup_status=None,
            )
        )

    def _decide_run(self, command: DecideRun, *, approved: bool):
        if not isinstance(command, DecideRun):
            raise TypeError("command must be DecideRun")
        run = self._runs.get_run(command.run_id)
        if run is None:
            raise ControlServiceError("RUN_NOT_FOUND", "run does not exist")
        now_ns = self._clock_ns()
        valid = (
            run.state == RunState.AWAITING_APPROVAL.value
            and run.state_version == command.expected_state_version
            and run.approval_binding_hash == command.binding_hash
            and run.approval_policy_hash == command.policy_hash
            and run.approval_expires_at_ns == command.expires_at_ns
            and now_ns < command.expires_at_ns
        )
        if not valid:
            code = (
                "VERSION_CONFLICT"
                if run.state_version != command.expected_state_version
                else "INVALID_STATE_TRANSITION"
            )
            raise ControlServiceError(code, "Run approval context is stale or invalid")
        _required_text(command.approver, "approver")
        approval = RunApprovalRecord(
            id=self._id_factory(),
            run_id=run.id,
            binding_hash=command.binding_hash,
            decision="APPROVED" if approved else "REJECTED",
            approver=command.approver,
            issued_at_ns=now_ns,
            expires_at_ns=command.expires_at_ns,
            expected_run_state_version=command.expected_state_version,
            policy_hash=command.policy_hash,
            audit_id=None,
        )
        return self._runs.transition_run_with_approval(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.AWAITING_APPROVAL,
                expected_state_version=run.state_version,
                next_state=RunState.RUNNING if approved else RunState.ABORTED,
                idempotency_key=command.idempotency_key,
                reason_code="APPROVAL_GRANTED" if approved else "APPROVAL_REJECTED",
            ),
            approval,
        )

    def _listener_for_transition(
        self,
        listener_id: str,
        expected_state: str,
        expected_state_version: int,
    ) -> ListenerRecord:
        current = self.get_listener(listener_id)
        if current is None:
            raise ControlServiceError("LISTENER_NOT_FOUND", "listener does not exist")
        if current.state != expected_state:
            raise ControlServiceError("INVALID_STATE_TRANSITION", "listener state is invalid")
        if current.state_version != expected_state_version:
            raise ControlServiceError("VERSION_CONFLICT", "listener version is stale")
        return current

    def _change_session(
        self,
        current: SessionRecord,
        *,
        next_state: str,
        transport_session_id: str | None,
        worker_generation: int,
        expected_state_version: int | None = None,
    ) -> SessionRecord:
        return self._mutate_result(
            lambda: self._store.change_session_state(
                current.id,
                expected_state=current.state,
                expected_state_version=(
                    current.state_version
                    if expected_state_version is None
                    else expected_state_version
                ),
                next_state=next_state,
                transport_session_id=transport_session_id,
                worker_generation=worker_generation,
                updated_at_ns=self._clock_ns(),
            )
        )

    def _change_listener(
        self,
        current: ListenerRecord,
        *,
        next_state: str,
        worker_id: str | None = None,
        worker_generation: int | None = None,
        readiness: Mapping[str, object] | None = None,
    ) -> ListenerRecord:
        try:
            readiness_json = canonical_json(dict(readiness or {}))
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause
        return self._mutate_result(
            lambda: self._store.change_listener_state(
                current.id,
                expected_state=current.state,
                expected_state_version=current.state_version,
                next_state=next_state,
                worker_id=worker_id,
                worker_generation=(
                    current.worker_generation if worker_generation is None else worker_generation
                ),
                readiness_json=readiness_json,
                updated_at_ns=self._clock_ns(),
            )
        )

    def _best_effort_session_error(self, current: SessionRecord) -> None:
        try:
            self._change_session(
                current,
                next_state="ERROR",
                transport_session_id=current.transport_session_id,
                worker_generation=current.worker_generation,
            )
        except Exception:
            pass

    def _best_effort_listener_error(self, current: ListenerRecord) -> None:
        try:
            self._change_listener(
                current,
                next_state="ERROR",
                worker_id=current.worker_id,
                worker_generation=current.worker_generation,
                readiness={"ready": False},
            )
        except Exception:
            pass

    @staticmethod
    def _read[ResultT](operation: Callable[[], ResultT]) -> ResultT:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause

    @staticmethod
    def _mutate(operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause

    @staticmethod
    def _mutate_result[ResultT](operation: Callable[[], ResultT]) -> ResultT:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_store_error(cause) from cause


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


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ControlServiceError("CONTROL_INPUT_INVALID", f"{label} is invalid")
    return value


def _non_negative_integer(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ControlServiceError("CONTROL_INPUT_INVALID", f"{label} is invalid")
    return value


def _translate_store_error(cause: RepositoryError) -> ControlServiceError:
    mapping = {
        "REPOSITORY_VERSION_CONFLICT": ("VERSION_CONFLICT", "control resource version is stale"),
        "REPOSITORY_REFERENCE_INVALID": (
            "CONTROL_REFERENCE_INVALID",
            "control resource reference is invalid",
        ),
        "REPOSITORY_CONFLICT": ("CONTROL_CONFLICT", "control resource already exists"),
        "REPOSITORY_CLOSED": ("CONTROL_UNAVAILABLE", "control store is unavailable"),
    }
    code, message = mapping.get(
        cause.code, ("CONTROL_INPUT_INVALID", "control operation was rejected")
    )
    return ControlServiceError(code, message, cause_code=cause.code)
