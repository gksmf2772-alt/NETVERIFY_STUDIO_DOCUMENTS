"""Synchronous worker heartbeat, resource, failure and restart supervision."""

from __future__ import annotations

import ctypes
import json
import math
import os
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .process_supervisor import (
    ProcessSupervisorError,
    ProcessTerminationEvidence,
    WindowsJobLimits,
    WindowsJobProcess,
)
from .worker_isolation import WorkerRole

_HEARTBEAT_SCHEMA = "worker-heartbeat/v1"
_MAX_HEARTBEAT_BYTES = 16 * 1024
_MAX_COUNTER = 2**63 - 1


class WorkerSupervisionError(RuntimeError):
    """Stable supervisor error that does not include worker-controlled content."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class WorkerHealthState(str, Enum):
    STARTING = "STARTING"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    STOPPED = "STOPPED"


class WorkerListenerState(str, Enum):
    STARTING = "STARTING"
    READY = "READY"
    DEGRADED = "DEGRADED"
    STOPPED = "STOPPED"


class WorkerSupervisionEventType(str, Enum):
    WORKER_STARTED = "WORKER_STARTED"
    HEARTBEAT_ACCEPTED = "HEARTBEAT_ACCEPTED"
    WORKER_RESOURCE_LIMIT = "WORKER_RESOURCE_LIMIT"
    WORKER_DEGRADED = "WORKER_DEGRADED"
    WORKER_DROPPED_WORK = "WORKER_DROPPED_WORK"
    INCOMPLETE_WORKER_CRASH = "INCOMPLETE_WORKER_CRASH"
    WORKER_RESTARTED = "WORKER_RESTARTED"
    WORKER_STOPPED = "WORKER_STOPPED"


@dataclass(frozen=True, slots=True)
class WorkerSupervisionPolicy:
    heartbeat_timeout_seconds: float
    max_private_memory_bytes: int
    max_handle_count: int
    max_private_memory_growth_bytes_per_second: float
    max_handle_growth_per_second: float
    max_restarts: int
    restart_on_failure: bool = True

    def __post_init__(self) -> None:
        if (
            isinstance(self.heartbeat_timeout_seconds, bool)
            or not isinstance(self.heartbeat_timeout_seconds, int | float)
            or not math.isfinite(self.heartbeat_timeout_seconds)
            or self.heartbeat_timeout_seconds <= 0
        ):
            raise ValueError("heartbeat_timeout_seconds must be finite and positive")
        for label, value, minimum in (
            ("max_private_memory_bytes", self.max_private_memory_bytes, 16 * 1024 * 1024),
            ("max_handle_count", self.max_handle_count, 1),
            ("max_restarts", self.max_restarts, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{label} must be an integer of at least {minimum}")
        for label, value in (
            (
                "max_private_memory_growth_bytes_per_second",
                self.max_private_memory_growth_bytes_per_second,
            ),
            ("max_handle_growth_per_second", self.max_handle_growth_per_second),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or value < 0
            ):
                raise ValueError(f"{label} must be finite and non-negative")
        if not isinstance(self.restart_on_failure, bool):
            raise TypeError("restart_on_failure must be bool")


@dataclass(frozen=True, slots=True)
class WorkerHeartbeat:
    worker_instance_id: str
    generation: int
    worker_pid: int
    heartbeat_sequence: int
    queue_depth: int
    last_accepted_sequence: int
    open_event_count: int
    emitted_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class WorkerResourceSample:
    sampled_monotonic_ns: int
    private_memory_bytes: int
    handle_count: int
    private_memory_growth_bytes_per_second: float | None
    handle_growth_per_second: float | None


@dataclass(frozen=True, slots=True)
class WorkerHealthSnapshot:
    worker_instance_id: str
    generation: int
    worker_pid: int
    role: WorkerRole
    health_state: WorkerHealthState
    listener_state: WorkerListenerState
    heartbeat: WorkerHeartbeat | None
    resources: WorkerResourceSample | None
    restart_count: int
    reason: str | None


@dataclass(frozen=True, slots=True)
class WorkerSupervisionEvent:
    event_sequence: int
    event_type: WorkerSupervisionEventType
    emitted_monotonic_ns: int
    worker_instance_id: str
    generation: int
    worker_pid: int
    role: WorkerRole
    reason: str | None
    queue_depth: int
    last_accepted_sequence: int
    dropped_work_count: int
    incomplete_event_count: int
    resources: WorkerResourceSample | None
    termination: ProcessTerminationEvidence | None
    previous_worker_instance_id: str | None


@dataclass(frozen=True, slots=True)
class _WorkerRuntime:
    process: WindowsJobProcess
    instance_id: str
    generation: int
    heartbeat_path: Path
    started_monotonic_ns: int

    @property
    def worker_pid(self) -> int:
        return self.process.pid


if os.name == "nt":
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _PSAPI = ctypes.WinDLL("psapi", use_last_error=True)
    _PROCESS_QUERY_INFORMATION = 0x0400
    _PROCESS_VM_READ = 0x0010

    class _ProcessMemoryCountersEx(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    _KERNEL32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.GetProcessHandleCount.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    )
    _KERNEL32.GetProcessHandleCount.restype = wintypes.BOOL
    _KERNEL32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _PSAPI.GetProcessMemoryInfo.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(_ProcessMemoryCountersEx),
        wintypes.DWORD,
    )
    _PSAPI.GetProcessMemoryInfo.restype = wintypes.BOOL


class WorkerSupervisor:
    """Supervise one protocol/storage/CPU worker without a background thread."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: Path | str,
        role: WorkerRole,
        heartbeat_directory: Path | str,
        job_limits: WindowsJobLimits,
        policy: WorkerSupervisionPolicy,
    ) -> None:
        if (
            isinstance(command, str | bytes)
            or not command
            or any(not isinstance(item, str) or not item for item in command)
        ):
            raise ValueError("worker command must contain non-empty strings")
        working_directory = Path(cwd).resolve()
        if not working_directory.is_dir():
            raise ValueError("worker working directory does not exist")
        heartbeat_root = Path(heartbeat_directory).resolve()
        if not heartbeat_root.is_dir():
            raise ValueError("heartbeat directory does not exist")
        if not isinstance(role, WorkerRole):
            raise TypeError("role must be WorkerRole")
        if not isinstance(job_limits, WindowsJobLimits):
            raise TypeError("job_limits must be WindowsJobLimits")
        if not isinstance(policy, WorkerSupervisionPolicy):
            raise TypeError("policy must be WorkerSupervisionPolicy")
        self._command = tuple(command)
        self._cwd = working_directory
        self._role = role
        self._heartbeat_directory = heartbeat_root
        self._job_limits = job_limits
        self._policy = policy
        self._runtime: _WorkerRuntime | None = None
        self._generation = 0
        self._restart_count = 0
        self._last_heartbeat: WorkerHeartbeat | None = None
        self._last_resources: WorkerResourceSample | None = None
        self._snapshot: WorkerHealthSnapshot | None = None
        self._events: list[WorkerSupervisionEvent] = []
        self._closed = False

    @property
    def events(self) -> tuple[WorkerSupervisionEvent, ...]:
        return tuple(self._events)

    @property
    def snapshot(self) -> WorkerHealthSnapshot | None:
        return self._snapshot

    def start(self) -> WorkerHealthSnapshot:
        if self._closed:
            raise WorkerSupervisionError("SUPERVISOR_CLOSED", "supervisor is closed")
        if self._runtime is not None:
            raise WorkerSupervisionError("WORKER_ALREADY_STARTED", "worker is already started")
        self._launch(previous_instance_id=None, restarted=False)
        assert self._snapshot is not None
        return self._snapshot

    def poll(self) -> WorkerHealthSnapshot:
        if self._closed:
            raise WorkerSupervisionError("SUPERVISOR_CLOSED", "supervisor is closed")
        runtime = self._runtime
        if runtime is None:
            if self._snapshot is None:
                raise WorkerSupervisionError("WORKER_NOT_STARTED", "worker is not started")
            return self._snapshot
        return_code = runtime.process.poll()
        if return_code is not None:
            return self._fail_current("WORKER_CRASH", exit_code=return_code)

        now_ns = time.monotonic_ns()
        try:
            heartbeat = _read_heartbeat(runtime.heartbeat_path, runtime=runtime, now_ns=now_ns)
        except WorkerSupervisionError as error:
            return self._fail_current(error.code)
        if heartbeat is None:
            if now_ns - runtime.started_monotonic_ns > _seconds_to_ns(
                self._policy.heartbeat_timeout_seconds
            ):
                return self._fail_current("HEARTBEAT_MISSING")
            assert self._snapshot is not None
            return self._snapshot
        if now_ns - heartbeat.emitted_monotonic_ns > _seconds_to_ns(
            self._policy.heartbeat_timeout_seconds
        ):
            return self._fail_current("HEARTBEAT_STALE")
        if self._last_heartbeat is not None:
            if heartbeat.heartbeat_sequence < self._last_heartbeat.heartbeat_sequence:
                return self._fail_current("HEARTBEAT_SEQUENCE_REGRESSED")
            if heartbeat.last_accepted_sequence < self._last_heartbeat.last_accepted_sequence:
                return self._fail_current("WORK_SEQUENCE_REGRESSED")

        try:
            resources = _query_process_resources(
                heartbeat.worker_pid,
                now_ns=now_ns,
                previous=self._last_resources,
            )
        except WorkerSupervisionError:
            return_code = runtime.process.poll()
            return self._fail_current(
                "WORKER_CRASH" if return_code is not None else "RESOURCE_SAMPLE_FAILED",
                exit_code=return_code,
            )

        is_new_heartbeat = (
            self._last_heartbeat is None
            or heartbeat.heartbeat_sequence > self._last_heartbeat.heartbeat_sequence
        )
        self._last_heartbeat = heartbeat
        self._last_resources = resources
        self._snapshot = WorkerHealthSnapshot(
            worker_instance_id=runtime.instance_id,
            generation=runtime.generation,
            worker_pid=heartbeat.worker_pid,
            role=self._role,
            health_state=WorkerHealthState.HEALTHY,
            listener_state=WorkerListenerState.READY,
            heartbeat=heartbeat,
            resources=resources,
            restart_count=self._restart_count,
            reason=None,
        )
        if is_new_heartbeat:
            self._record_event(
                WorkerSupervisionEventType.HEARTBEAT_ACCEPTED,
                reason=None,
                resources=resources,
            )
        threshold = self._threshold_reason(resources)
        if threshold is not None:
            self._record_event(
                WorkerSupervisionEventType.WORKER_RESOURCE_LIMIT,
                reason=threshold,
                resources=resources,
            )
            return self._fail_current(threshold)
        return self._snapshot

    def close(self) -> None:
        if self._closed:
            return
        runtime = self._runtime
        if runtime is not None:
            runtime.process.close()
            runtime.heartbeat_path.unlink(missing_ok=True)
            self._record_event(
                WorkerSupervisionEventType.WORKER_STOPPED,
                reason="SUPERVISOR_CLOSE",
                resources=self._last_resources,
            )
            self._snapshot = WorkerHealthSnapshot(
                worker_instance_id=runtime.instance_id,
                generation=runtime.generation,
                worker_pid=runtime.worker_pid,
                role=self._role,
                health_state=WorkerHealthState.STOPPED,
                listener_state=WorkerListenerState.STOPPED,
                heartbeat=self._last_heartbeat,
                resources=self._last_resources,
                restart_count=self._restart_count,
                reason="SUPERVISOR_CLOSE",
            )
        self._runtime = None
        self._closed = True

    def __enter__(self) -> WorkerSupervisor:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _threshold_reason(self, resources: WorkerResourceSample) -> str | None:
        if resources.private_memory_bytes > self._policy.max_private_memory_bytes:
            return "PRIVATE_MEMORY_LIMIT"
        if resources.handle_count > self._policy.max_handle_count:
            return "HANDLE_COUNT_LIMIT"
        memory_growth = resources.private_memory_growth_bytes_per_second
        if (
            memory_growth is not None
            and memory_growth > self._policy.max_private_memory_growth_bytes_per_second
        ):
            return "PRIVATE_MEMORY_GROWTH_LIMIT"
        handle_growth = resources.handle_growth_per_second
        if handle_growth is not None and handle_growth > self._policy.max_handle_growth_per_second:
            return "HANDLE_GROWTH_LIMIT"
        return None

    def _fail_current(self, reason: str, *, exit_code: int | None = None) -> WorkerHealthSnapshot:
        runtime = self._runtime
        assert runtime is not None
        termination: ProcessTerminationEvidence | None = None
        try:
            termination = runtime.process.terminate(timeout=10.0)
        except ProcessSupervisorError:
            runtime.process.close()
        self._record_event(
            WorkerSupervisionEventType.WORKER_DEGRADED,
            reason=reason if exit_code is None else f"{reason}:{exit_code}",
            resources=self._last_resources,
            termination=termination,
        )
        self._record_event(
            WorkerSupervisionEventType.INCOMPLETE_WORKER_CRASH,
            reason=reason,
            resources=self._last_resources,
            termination=termination,
        )
        if self._last_heartbeat is not None and (
            self._last_heartbeat.queue_depth or self._last_heartbeat.open_event_count
        ):
            self._record_event(
                WorkerSupervisionEventType.WORKER_DROPPED_WORK,
                reason=reason,
                resources=self._last_resources,
                termination=termination,
            )
        previous_instance_id = runtime.instance_id
        runtime.heartbeat_path.unlink(missing_ok=True)
        self._snapshot = WorkerHealthSnapshot(
            worker_instance_id=runtime.instance_id,
            generation=runtime.generation,
            worker_pid=runtime.worker_pid,
            role=self._role,
            health_state=WorkerHealthState.DEGRADED,
            listener_state=WorkerListenerState.DEGRADED,
            heartbeat=self._last_heartbeat,
            resources=self._last_resources,
            restart_count=self._restart_count,
            reason=reason,
        )
        self._runtime = None
        if self._policy.restart_on_failure and self._restart_count < self._policy.max_restarts:
            self._restart_count += 1
            self._launch(previous_instance_id=previous_instance_id, restarted=True)
        assert self._snapshot is not None
        return self._snapshot

    def _launch(self, *, previous_instance_id: str | None, restarted: bool) -> None:
        self._generation += 1
        instance_id = str(uuid.uuid4())
        heartbeat_path = self._heartbeat_directory / f"worker-{instance_id}.json"
        command = [
            *self._command,
            "--netverify-supervised-instance",
            instance_id,
            "--netverify-supervised-generation",
            str(self._generation),
            "--netverify-supervised-heartbeat",
            str(heartbeat_path),
        ]
        started_ns = time.monotonic_ns()
        process = WindowsJobProcess.launch(
            command,
            cwd=self._cwd,
            env=_minimal_supervised_environment(),
            limits=self._job_limits,
        )
        runtime = _WorkerRuntime(
            process=process,
            instance_id=instance_id,
            generation=self._generation,
            heartbeat_path=heartbeat_path,
            started_monotonic_ns=started_ns,
        )
        self._runtime = runtime
        self._last_heartbeat = None
        self._last_resources = None
        self._snapshot = WorkerHealthSnapshot(
            worker_instance_id=instance_id,
            generation=self._generation,
            worker_pid=process.pid,
            role=self._role,
            health_state=WorkerHealthState.STARTING,
            listener_state=WorkerListenerState.STARTING,
            heartbeat=None,
            resources=None,
            restart_count=self._restart_count,
            reason=None,
        )
        self._record_event(
            (
                WorkerSupervisionEventType.WORKER_RESTARTED
                if restarted
                else WorkerSupervisionEventType.WORKER_STARTED
            ),
            reason=None,
            resources=None,
            previous_worker_instance_id=previous_instance_id,
        )

    def _record_event(
        self,
        event_type: WorkerSupervisionEventType,
        *,
        reason: str | None,
        resources: WorkerResourceSample | None,
        termination: ProcessTerminationEvidence | None = None,
        previous_worker_instance_id: str | None = None,
    ) -> None:
        snapshot = self._snapshot
        runtime = self._runtime
        instance_id = runtime.instance_id if runtime is not None else snapshot.worker_instance_id
        generation = runtime.generation if runtime is not None else snapshot.generation
        heartbeat = self._last_heartbeat
        worker_pid = (
            heartbeat.worker_pid
            if heartbeat is not None
            else runtime.worker_pid
            if runtime is not None
            else snapshot.worker_pid
        )
        self._events.append(
            WorkerSupervisionEvent(
                event_sequence=len(self._events) + 1,
                event_type=event_type,
                emitted_monotonic_ns=time.monotonic_ns(),
                worker_instance_id=instance_id,
                generation=generation,
                worker_pid=worker_pid,
                role=self._role,
                reason=reason,
                queue_depth=0 if heartbeat is None else heartbeat.queue_depth,
                last_accepted_sequence=(
                    0 if heartbeat is None else heartbeat.last_accepted_sequence
                ),
                dropped_work_count=0 if heartbeat is None else heartbeat.queue_depth,
                incomplete_event_count=0 if heartbeat is None else heartbeat.open_event_count,
                resources=resources,
                termination=termination,
                previous_worker_instance_id=previous_worker_instance_id,
            )
        )


def _read_heartbeat(
    path: Path,
    *,
    runtime: _WorkerRuntime,
    now_ns: int,
) -> WorkerHeartbeat | None:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return None
    if size <= 0 or size > _MAX_HEARTBEAT_BYTES:
        raise WorkerSupervisionError("HEARTBEAT_INVALID", "heartbeat size is invalid")
    content = path.read_bytes()
    if len(content) != size:
        raise WorkerSupervisionError("HEARTBEAT_CHANGED", "heartbeat changed while being read")
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise WorkerSupervisionError("HEARTBEAT_INVALID", "heartbeat is not valid JSON") from cause
    expected = {
        "emitted_monotonic_ns",
        "generation",
        "heartbeat_sequence",
        "last_accepted_sequence",
        "open_event_count",
        "queue_depth",
        "schema_version",
        "worker_instance_id",
        "worker_pid",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise WorkerSupervisionError("HEARTBEAT_INVALID", "heartbeat fields are invalid")
    if value["schema_version"] != _HEARTBEAT_SCHEMA:
        raise WorkerSupervisionError("HEARTBEAT_INVALID", "heartbeat schema is invalid")
    if (
        value["worker_instance_id"] != runtime.instance_id
        or value["generation"] != runtime.generation
    ):
        raise WorkerSupervisionError("HEARTBEAT_IDENTITY_MISMATCH", "heartbeat identity changed")
    counters: dict[str, int] = {}
    for name, minimum in (
        ("generation", 1),
        ("worker_pid", 1),
        ("heartbeat_sequence", 1),
        ("queue_depth", 0),
        ("last_accepted_sequence", 0),
        ("open_event_count", 0),
        ("emitted_monotonic_ns", 1),
    ):
        item = value[name]
        if (
            isinstance(item, bool)
            or not isinstance(item, int)
            or not minimum <= item <= _MAX_COUNTER
        ):
            raise WorkerSupervisionError("HEARTBEAT_INVALID", "heartbeat counter is invalid")
        counters[name] = item
    if counters["emitted_monotonic_ns"] > now_ns + 1_000_000_000:
        raise WorkerSupervisionError("HEARTBEAT_CLOCK_INVALID", "heartbeat clock is in the future")
    if counters["worker_pid"] not in runtime.process.process_ids():
        raise WorkerSupervisionError(
            "HEARTBEAT_PROCESS_MISMATCH",
            "heartbeat process is outside the worker Job",
        )
    return WorkerHeartbeat(
        worker_instance_id=runtime.instance_id,
        generation=counters["generation"],
        worker_pid=counters["worker_pid"],
        heartbeat_sequence=counters["heartbeat_sequence"],
        queue_depth=counters["queue_depth"],
        last_accepted_sequence=counters["last_accepted_sequence"],
        open_event_count=counters["open_event_count"],
        emitted_monotonic_ns=counters["emitted_monotonic_ns"],
    )


def _query_process_resources(
    pid: int,
    *,
    now_ns: int,
    previous: WorkerResourceSample | None,
) -> WorkerResourceSample:
    if os.name != "nt":
        raise WorkerSupervisionError(
            "PROCESS_METRICS_UNAVAILABLE",
            "Windows process metrics require Windows",
        )
    handle = _KERNEL32.OpenProcess(
        _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ,
        False,
        pid,
    )
    if not handle:
        raise WorkerSupervisionError("PROCESS_METRICS_FAILED", "could not open worker process")
    try:
        handle_count = wintypes.DWORD()
        if not _KERNEL32.GetProcessHandleCount(handle, ctypes.byref(handle_count)):
            raise WorkerSupervisionError(
                "PROCESS_METRICS_FAILED",
                "could not query worker handle count",
            )
        memory = _ProcessMemoryCountersEx()
        memory.cb = ctypes.sizeof(memory)
        if not _PSAPI.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
            raise WorkerSupervisionError(
                "PROCESS_METRICS_FAILED",
                "could not query worker private memory",
            )
    finally:
        _KERNEL32.CloseHandle(handle)
    memory_growth: float | None = None
    handle_growth: float | None = None
    if previous is not None and now_ns > previous.sampled_monotonic_ns:
        elapsed_seconds = (now_ns - previous.sampled_monotonic_ns) / 1_000_000_000
        memory_growth = max(
            0.0,
            (int(memory.PrivateUsage) - previous.private_memory_bytes) / elapsed_seconds,
        )
        handle_growth = max(
            0.0,
            (int(handle_count.value) - previous.handle_count) / elapsed_seconds,
        )
    return WorkerResourceSample(
        sampled_monotonic_ns=now_ns,
        private_memory_bytes=int(memory.PrivateUsage),
        handle_count=int(handle_count.value),
        private_memory_growth_bytes_per_second=memory_growth,
        handle_growth_per_second=handle_growth,
    )


def _seconds_to_ns(value: float) -> int:
    return int(value * 1_000_000_000)


def _minimal_supervised_environment() -> dict[str, str]:
    environment = {"PYTHONNOUSERSITE": "1", "PYTHONUTF8": "1"}
    for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            environment[name] = value
    return environment
