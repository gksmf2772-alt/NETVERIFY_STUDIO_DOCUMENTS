from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path

from netverify.engine import (
    WindowsJobLimits,
    WorkerHealthSnapshot,
    WorkerHealthState,
    WorkerListenerState,
    WorkerRole,
    WorkerSupervisionEventType,
    WorkerSupervisionPolicy,
    WorkerSupervisor,
)

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "supervised_worker.py"
_JOB_LIMITS = WindowsJobLimits(
    cpu_rate_percent=50,
    job_memory_bytes=512 * 1024 * 1024,
    active_process_limit=4,
)


def _policy(
    *,
    heartbeat_timeout: float = 1.0,
    max_memory: int = 384 * 1024 * 1024,
    max_handles: int = 10_000,
    max_memory_growth: float = 2_000_000_000.0,
    max_handle_growth: float = 1_000_000.0,
    max_restarts: int = 1,
) -> WorkerSupervisionPolicy:
    return WorkerSupervisionPolicy(
        heartbeat_timeout_seconds=heartbeat_timeout,
        max_private_memory_bytes=max_memory,
        max_handle_count=max_handles,
        max_private_memory_growth_bytes_per_second=max_memory_growth,
        max_handle_growth_per_second=max_handle_growth,
        max_restarts=max_restarts,
    )


def _supervisor(
    heartbeat_directory: Path,
    *,
    mode: str,
    policy: WorkerSupervisionPolicy | None = None,
    extra: tuple[str, ...] = (),
) -> WorkerSupervisor:
    return WorkerSupervisor(
        [
            sys.executable,
            str(_WORKER),
            "--mode",
            mode,
            "--interval-seconds",
            "0.1",
            *extra,
        ],
        cwd=_ROOT,
        role=WorkerRole.PROTOCOL,
        heartbeat_directory=heartbeat_directory,
        job_limits=_JOB_LIMITS,
        policy=policy or _policy(),
    )


def _poll_until(
    supervisor: WorkerSupervisor,
    predicate: Callable[[WorkerHealthSnapshot], bool],
    *,
    timeout: float = 6.0,
) -> WorkerHealthSnapshot:
    deadline = time.monotonic() + timeout
    last = supervisor.snapshot
    while time.monotonic() < deadline:
        last = supervisor.poll()
        if predicate(last):
            return last
        time.sleep(0.02)
    raise AssertionError(f"supervisor condition was not reached; last snapshot: {last!r}")


@unittest.skipUnless(os.name == "nt", "Windows worker supervision test")
class WorkerSupervisionTests(unittest.TestCase):
    def test_heartbeat_and_os_resource_growth_are_evidenced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            supervisor = _supervisor(Path(temporary), mode="healthy")
            try:
                starting = supervisor.start()
                self.assertEqual(starting.health_state, WorkerHealthState.STARTING)
                first = _poll_until(
                    supervisor,
                    lambda snapshot: snapshot.health_state is WorkerHealthState.HEALTHY,
                )
                first_sequence = first.heartbeat.heartbeat_sequence
                second = _poll_until(
                    supervisor,
                    lambda snapshot: (
                        snapshot.heartbeat is not None
                        and snapshot.heartbeat.heartbeat_sequence > first_sequence
                        and snapshot.resources is not None
                        and snapshot.resources.handle_growth_per_second is not None
                    ),
                )

                self.assertEqual(second.listener_state, WorkerListenerState.READY)
                self.assertGreater(second.resources.private_memory_bytes, 0)
                self.assertGreater(second.resources.handle_count, 0)
                self.assertGreaterEqual(
                    second.resources.private_memory_growth_bytes_per_second,
                    0.0,
                )
                self.assertGreaterEqual(second.resources.handle_growth_per_second, 0.0)
                self.assertEqual(second.generation, 1)
                self.assertEqual(second.restart_count, 0)
                event_types = [event.event_type for event in supervisor.events]
                self.assertEqual(event_types[0], WorkerSupervisionEventType.WORKER_STARTED)
                self.assertGreaterEqual(
                    event_types.count(WorkerSupervisionEventType.HEARTBEAT_ACCEPTED),
                    2,
                )
            finally:
                supervisor.close()

    def test_crash_kills_descendant_and_records_restart_drop_and_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            descendant_log = root / "descendants.jsonl"
            supervisor = _supervisor(
                root,
                mode="crash-with-descendant",
                extra=(
                    "--queue-depth",
                    "7",
                    "--open-event-count",
                    "3",
                    "--descendant-log",
                    str(descendant_log),
                ),
            )
            recorded_pids: list[int] = []
            try:
                initial = supervisor.start()
                first_instance = initial.worker_instance_id
                _poll_until(
                    supervisor,
                    lambda snapshot: (
                        snapshot.health_state is WorkerHealthState.HEALTHY
                        and snapshot.heartbeat is not None
                    ),
                )
                restarted = _poll_until(
                    supervisor,
                    lambda snapshot: snapshot.generation == 2,
                )

                self.assertEqual(restarted.health_state, WorkerHealthState.STARTING)
                self.assertNotEqual(restarted.worker_instance_id, first_instance)
                self.assertEqual(restarted.restart_count, 1)
                records = [
                    json.loads(line)
                    for line in descendant_log.read_text(encoding="utf-8").splitlines()
                ]
                recorded_pids = [int(record["pid"]) for record in records]
                first_descendant = next(
                    int(record["pid"]) for record in records if record["generation"] == 1
                )
                self.assertFalse(self._process_is_running(first_descendant))

                incomplete = next(
                    event
                    for event in supervisor.events
                    if event.event_type is WorkerSupervisionEventType.INCOMPLETE_WORKER_CRASH
                )
                self.assertEqual(incomplete.queue_depth, 7)
                self.assertEqual(incomplete.dropped_work_count, 7)
                self.assertEqual(incomplete.incomplete_event_count, 3)
                self.assertIsNotNone(incomplete.termination)
                self.assertTrue(incomplete.termination.clean)
                restarted_event = next(
                    event
                    for event in supervisor.events
                    if event.event_type is WorkerSupervisionEventType.WORKER_RESTARTED
                )
                self.assertEqual(restarted_event.previous_worker_instance_id, first_instance)
                self.assertNotEqual(restarted_event.worker_instance_id, first_instance)
            finally:
                supervisor.close()
            if descendant_log.exists():
                recorded_pids.extend(
                    int(json.loads(line)["pid"])
                    for line in descendant_log.read_text(encoding="utf-8").splitlines()
                )
            for pid in set(recorded_pids):
                self.assertFalse(self._process_is_running(pid))

    def test_handle_growth_terminates_only_failing_job_and_healthy_peer_survives(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            healthy = _supervisor(root, mode="healthy", policy=_policy(max_restarts=0))
            leaking = _supervisor(
                root,
                mode="handle-leak",
                policy=_policy(max_handle_growth=20.0, max_restarts=1),
            )
            try:
                healthy.start()
                healthy_before = _poll_until(
                    healthy,
                    lambda snapshot: snapshot.health_state is WorkerHealthState.HEALTHY,
                )
                healthy_sequence = healthy_before.heartbeat.heartbeat_sequence
                leaking_before = leaking.start()
                leaking_pid = leaking_before.worker_pid
                _poll_until(
                    leaking,
                    lambda snapshot: snapshot.health_state is WorkerHealthState.HEALTHY,
                )
                leaking_after = _poll_until(
                    leaking,
                    lambda snapshot: snapshot.generation == 2,
                )

                self.assertEqual(leaking_after.restart_count, 1)
                self.assertFalse(self._process_is_running(leaking_pid))
                resource_event = next(
                    event
                    for event in leaking.events
                    if event.event_type is WorkerSupervisionEventType.WORKER_RESOURCE_LIMIT
                )
                self.assertEqual(resource_event.reason, "HANDLE_GROWTH_LIMIT")
                self.assertGreater(resource_event.resources.handle_growth_per_second, 20.0)

                healthy_after = _poll_until(
                    healthy,
                    lambda snapshot: (
                        snapshot.heartbeat is not None
                        and snapshot.heartbeat.heartbeat_sequence > healthy_sequence
                    ),
                )
                self.assertEqual(healthy_after.worker_pid, healthy_before.worker_pid)
                self.assertEqual(
                    healthy_after.worker_instance_id,
                    healthy_before.worker_instance_id,
                )
                self.assertEqual(healthy_after.generation, 1)
                self.assertEqual(healthy_after.health_state, WorkerHealthState.HEALTHY)
            finally:
                leaking.close()
                healthy.close()

    def test_memory_growth_threshold_is_independently_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            supervisor = _supervisor(
                Path(temporary),
                mode="memory-leak",
                policy=_policy(max_memory_growth=16 * 1024 * 1024, max_restarts=0),
            )
            try:
                supervisor.start()
                _poll_until(
                    supervisor,
                    lambda snapshot: snapshot.health_state is WorkerHealthState.HEALTHY,
                )
                degraded = _poll_until(
                    supervisor,
                    lambda snapshot: snapshot.health_state is WorkerHealthState.DEGRADED,
                )

                self.assertEqual(degraded.reason, "PRIVATE_MEMORY_GROWTH_LIMIT")
                resource_event = next(
                    event
                    for event in supervisor.events
                    if event.event_type is WorkerSupervisionEventType.WORKER_RESOURCE_LIMIT
                )
                self.assertGreater(
                    resource_event.resources.private_memory_growth_bytes_per_second,
                    16 * 1024 * 1024,
                )
                self.assertEqual(degraded.restart_count, 0)
            finally:
                supervisor.close()

    def test_invalid_or_missing_heartbeat_fails_closed_without_unbounded_restart(self) -> None:
        for mode, expected_reason in (
            ("malformed", "HEARTBEAT_INVALID"),
            ("silent", "HEARTBEAT_MISSING"),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                supervisor = _supervisor(
                    Path(temporary),
                    mode=mode,
                    policy=_policy(heartbeat_timeout=0.25, max_restarts=0),
                )
                try:
                    supervisor.start()
                    degraded = _poll_until(
                        supervisor,
                        lambda snapshot: snapshot.health_state is WorkerHealthState.DEGRADED,
                    )
                    self.assertEqual(degraded.listener_state, WorkerListenerState.DEGRADED)
                    self.assertEqual(degraded.reason, expected_reason)
                    self.assertEqual(degraded.restart_count, 0)
                    self.assertEqual(
                        sum(
                            event.event_type is WorkerSupervisionEventType.INCOMPLETE_WORKER_CRASH
                            for event in supervisor.events
                        ),
                        1,
                    )
                    self.assertFalse(
                        any(
                            event.event_type is WorkerSupervisionEventType.WORKER_RESTARTED
                            for event in supervisor.events
                        )
                    )
                finally:
                    supervisor.close()

    def _process_is_running(self, pid: int) -> bool:
        from ctypes import wintypes

        synchronize = 0x00100000
        wait_timeout = 0x00000102
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(synchronize, False, pid)
        if not handle:
            return False
        try:
            return kernel32.WaitForSingleObject(handle, 0) == wait_timeout
        finally:
            kernel32.CloseHandle(handle)


if __name__ == "__main__":
    unittest.main()
