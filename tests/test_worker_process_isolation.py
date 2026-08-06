from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from netverify.engine.process_supervisor import WindowsJobLimits
from netverify.engine.worker_isolation import (
    BoundedWorkerRunner,
    WorkerIsolationError,
    WorkerOperationContract,
    WorkerRequest,
    WorkerRole,
    WorkerValueType,
)

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "bounded_worker.py"
_LIMITS = WindowsJobLimits(
    cpu_rate_percent=25,
    job_memory_bytes=256 * 1024 * 1024,
    active_process_limit=3,
)


def _runner(
    role: WorkerRole,
    contracts: tuple[WorkerOperationContract, ...],
    *,
    command: list[str] | None = None,
    timeout: float = 5.0,
    max_response_bytes: int = 32 * 1024,
) -> BoundedWorkerRunner:
    return BoundedWorkerRunner(
        command or [sys.executable, str(_WORKER)],
        cwd=_ROOT,
        role=role,
        contracts=contracts,
        limits=_LIMITS,
        timeout_seconds=timeout,
        max_response_bytes=max_response_bytes,
    )


def _contract(operation: str, **fields: WorkerValueType) -> WorkerOperationContract:
    return WorkerOperationContract(operation, fields)


@unittest.skipUnless(os.name == "nt", "Windows Job Object isolation test")
class WorkerProcessIsolationTests(unittest.TestCase):
    def test_external_json_is_parsed_only_in_bounded_parser_worker(self) -> None:
        payload = b'{"name":"router-1","enabled":true}'
        execution = _runner(
            WorkerRole.PARSER,
            (
                _contract(
                    "parse-json",
                    field_count=WorkerValueType.INTEGER,
                    payload_sha256=WorkerValueType.SHA256,
                ),
            ),
        ).execute(WorkerRequest("request-parser-001", WorkerRole.PARSER, "parse-json", payload))

        self.assertEqual(execution.result.status, "OK")
        self.assertEqual(execution.result.result["field_count"], 2)
        self.assertEqual(
            execution.result.result["payload_sha256"],
            hashlib.sha256(payload).hexdigest(),
        )
        limits = execution.evidence.limits
        self.assertTrue(limits.kill_on_job_close)
        self.assertFalse(limits.breakaway_allowed)
        self.assertTrue(limits.cpu_hard_cap)
        self.assertEqual(limits.cpu_rate_percent, 25)
        self.assertEqual(limits.job_memory_bytes, 256 * 1024 * 1024)
        self.assertEqual(limits.active_process_limit, 3)

    def test_high_load_collector_returns_only_contract_fields(self) -> None:
        payload = b"one\ntwo\nthree\n"
        execution = _runner(
            WorkerRole.COLLECTOR,
            (
                _contract(
                    "count-lines",
                    line_count=WorkerValueType.INTEGER,
                    payload_sha256=WorkerValueType.SHA256,
                ),
            ),
        ).execute(
            WorkerRequest("request-collector-001", WorkerRole.COLLECTOR, "count-lines", payload)
        )

        self.assertEqual(
            dict(execution.result.result),
            {"line_count": 3, "payload_sha256": hashlib.sha256(payload).hexdigest()},
        )

    def test_no_breakaway_and_active_process_limit_are_enforced_by_windows(self) -> None:
        breakaway = _runner(
            WorkerRole.PROTOCOL,
            (
                _contract(
                    "try-breakaway",
                    breakaway_creation_succeeded=WorkerValueType.BOOLEAN,
                    child_alive_after_create=WorkerValueType.BOOLEAN,
                    child_pid=WorkerValueType.INTEGER,
                    windows_error=WorkerValueType.INTEGER,
                ),
            ),
        ).execute(
            WorkerRequest("request-breakaway-001", WorkerRole.PROTOCOL, "try-breakaway", b"x")
        )
        if breakaway.result.result["breakaway_creation_succeeded"]:
            child_pid = breakaway.result.result["child_pid"]
            if breakaway.result.result["child_alive_after_create"]:
                self.assertIn(child_pid, breakaway.evidence.process_ids_before_close)
            self.assertFalse(self._process_is_running(child_pid))
        else:
            self.assertGreater(breakaway.result.result["windows_error"], 0)

        active_limit = _runner(
            WorkerRole.CPU,
            (
                _contract(
                    "active-process-limit",
                    spawn_failed=WorkerValueType.BOOLEAN,
                    spawned_children=WorkerValueType.INTEGER,
                ),
            ),
        ).execute(
            WorkerRequest(
                "request-process-limit-001",
                WorkerRole.CPU,
                "active-process-limit",
                b"x",
            )
        )
        self.assertTrue(active_limit.result.result["spawn_failed"])
        self.assertGreaterEqual(active_limit.result.result["spawned_children"], 1)
        self.assertLess(active_limit.result.result["spawned_children"], 4)

    def test_deadline_terminates_blocking_process_tree_with_zero_live_descendants(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ready = Path(temporary).resolve() / "ready.json"
            runner = _runner(
                WorkerRole.PROTOCOL,
                (_contract("block-tree"),),
                command=[sys.executable, str(_WORKER), "--fixture-ready", str(ready)],
                timeout=1.0,
            )

            with self.assertRaises(WorkerIsolationError) as captured:
                runner.execute(
                    WorkerRequest(
                        "request-blocking-001",
                        WorkerRole.PROTOCOL,
                        "block-tree",
                        b"blocking-call-fixture",
                    )
                )
            self.assertEqual(captured.exception.code, "WORKER_DEADLINE_EXCEEDED")
            termination = captured.exception.termination
            self.assertIsNotNone(termination)
            self.assertTrue(termination.clean)
            self.assertEqual(termination.active_processes, 0)
            self.assertGreaterEqual(termination.descendant_count, 1)
            descendant_pid = int(json.loads(ready.read_bytes())["descendant_pid"])
            self.assertFalse(self._process_is_running(descendant_pid))

    def test_untrusted_result_shape_and_size_are_rejected(self) -> None:
        malformed = _runner(
            WorkerRole.PARSER,
            (_contract("malformed-extra-field", value=WorkerValueType.INTEGER),),
        )
        with self.assertRaises(WorkerIsolationError) as malformed_error:
            malformed.execute(
                WorkerRequest(
                    "request-malformed-001",
                    WorkerRole.PARSER,
                    "malformed-extra-field",
                    b"external",
                )
            )
        self.assertEqual(malformed_error.exception.code, "WORKER_RESULT_INVALID")

        oversize = _runner(
            WorkerRole.PARSER,
            (_contract("oversize-result", value=WorkerValueType.INTEGER),),
            max_response_bytes=1024,
        )
        with self.assertRaises(WorkerIsolationError) as oversize_error:
            oversize.execute(
                WorkerRequest(
                    "request-oversize-001",
                    WorkerRole.PARSER,
                    "oversize-result",
                    b"external",
                )
            )
        self.assertEqual(oversize_error.exception.code, "WORKER_RESULT_TOO_LARGE")

    def _process_is_running(self, pid: int) -> bool:
        import ctypes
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
