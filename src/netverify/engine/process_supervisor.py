"""Windows root-Job process boundary with descendant-zero termination evidence."""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


class ProcessSupervisorError(RuntimeError):
    def __init__(self, code: str, message: str, *, windows_error: int | None = None) -> None:
        self.code = code
        self.windows_error = windows_error
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class WindowsJobLimits:
    """Hard lifecycle and resource limits for one Windows Job tree."""

    cpu_rate_percent: int
    job_memory_bytes: int
    active_process_limit: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.cpu_rate_percent, bool)
            or not isinstance(self.cpu_rate_percent, int)
            or not 1 <= self.cpu_rate_percent <= 100
        ):
            raise ValueError("cpu_rate_percent must be an integer from 1 through 100")
        if (
            isinstance(self.job_memory_bytes, bool)
            or not isinstance(self.job_memory_bytes, int)
            or self.job_memory_bytes < 16 * 1024 * 1024
        ):
            raise ValueError("job_memory_bytes must be at least 16 MiB")
        if (
            isinstance(self.active_process_limit, bool)
            or not isinstance(self.active_process_limit, int)
            or not 1 <= self.active_process_limit <= 64
        ):
            raise ValueError("active_process_limit must be an integer from 1 through 64")


@dataclass(frozen=True, slots=True)
class JobLimitEvidence:
    limit_flags: int
    cpu_control_flags: int
    cpu_rate_percent: int | None
    job_memory_bytes: int | None
    active_process_limit: int | None
    kill_on_job_close: bool
    breakaway_allowed: bool
    cpu_hard_cap: bool


@dataclass(frozen=True, slots=True)
class ProcessTerminationEvidence:
    root_pid: int
    total_processes: int
    active_processes: int
    terminated_processes: int
    descendant_pids: tuple[int, ...]
    live_descendant_pids: tuple[int, ...]

    @property
    def descendant_count(self) -> int:
        return max(0, self.total_processes - 1)

    @property
    def clean(self) -> bool:
        return self.active_processes == 0 and not self.live_descendant_pids


if os.name == "nt":
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _NTDLL = ctypes.WinDLL("ntdll")
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    _JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    _JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
    _JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
    _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001
    _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004
    _CREATE_SUSPENDED = 0x00000004
    _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS = 1
    _JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS = 3
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS = 15
    _SYNCHRONIZE = 0x00100000
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _WAIT_TIMEOUT = 0x00000102
    _WAIT_OBJECT_0 = 0x00000000
    _INFINITE = 0xFFFFFFFF

    class _IoCounters(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _BasicLimitInformation(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("BasicLimitInformation", _BasicLimitInformation),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _BasicAccountingInformation(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("TotalUserTime", ctypes.c_longlong),
            ("TotalKernelTime", ctypes.c_longlong),
            ("ThisPeriodTotalUserTime", ctypes.c_longlong),
            ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class _CpuRateControlInformation(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("ControlFlags", wintypes.DWORD),
            ("CpuRate", wintypes.DWORD),
        ]

    class _BasicProcessIdList(ctypes.Structure):
        _fields_ = [  # noqa: RUF012
            ("NumberOfAssignedProcesses", wintypes.DWORD),
            ("NumberOfProcessIdsInList", wintypes.DWORD),
            ("ProcessIdList", ctypes.c_size_t * 1),
        ]

    _KERNEL32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.SetInformationJobObject.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    _KERNEL32.SetInformationJobObject.restype = wintypes.BOOL
    _KERNEL32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _KERNEL32.AssignProcessToJobObject.restype = wintypes.BOOL
    _KERNEL32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _KERNEL32.TerminateJobObject.restype = wintypes.BOOL
    _KERNEL32.QueryInformationJobObject.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
    )
    _KERNEL32.QueryInformationJobObject.restype = wintypes.BOOL
    _KERNEL32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _KERNEL32.WaitForSingleObject.restype = wintypes.DWORD
    _KERNEL32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    _KERNEL32.GetExitCodeProcess.restype = wintypes.BOOL
    _KERNEL32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _KERNEL32.TerminateProcess.restype = wintypes.BOOL
    _NTDLL.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    _NTDLL.NtResumeProcess.restype = ctypes.c_long


class WindowsJobProcess:
    """Own one root process and all descendants in a kill-on-close Job Object."""

    def __init__(
        self,
        process: subprocess.Popen[bytes] | _NativeWindowsProcess,
        job_handle: int,
        limits: WindowsJobLimits | None,
    ) -> None:
        if os.name != "nt":
            raise ProcessSupervisorError(
                "WINDOWS_JOB_UNAVAILABLE",
                "Windows Job Object supervision requires Windows",
            )
        self._process = process
        self._job_handle = job_handle
        self._limits = limits
        self._descendant_pids: list[int] = []
        self._descendant_handles: dict[int, int] = {}
        self._closed = False

    @classmethod
    def attach_suspended(
        cls,
        *,
        process_handle: int,
        thread_handle: int,
        pid: int,
        limits: WindowsJobLimits,
    ) -> WindowsJobProcess:
        """Assign an externally-created suspended process to a constrained Job."""

        if os.name != "nt":
            raise ProcessSupervisorError(
                "WINDOWS_JOB_UNAVAILABLE",
                "Windows Job Object supervision requires Windows",
            )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in (
                process_handle,
                thread_handle,
                pid,
            )
        ):
            raise ProcessSupervisorError(
                "PROCESS_HANDLE_INVALID",
                "suspended process handles and PID must be positive integers",
            )
        if not isinstance(limits, WindowsJobLimits):
            raise TypeError("limits must be WindowsJobLimits")
        job_value = _create_configured_job(limits)
        process = _NativeWindowsProcess(process_handle, pid)
        try:
            if not _KERNEL32.AssignProcessToJobObject(
                wintypes.HANDLE(job_value),
                wintypes.HANDLE(process_handle),
            ):
                _raise_windows(
                    "WINDOWS_JOB_ASSIGN_FAILED",
                    "could not assign restricted worker to its Job Object",
                )
            resume_status = int(_NTDLL.NtResumeProcess(wintypes.HANDLE(process_handle)))
            if resume_status < 0:
                raise ProcessSupervisorError(
                    "WINDOWS_PROCESS_RESUME_FAILED",
                    "could not resume restricted worker after Job assignment",
                    windows_error=resume_status & 0xFFFFFFFF,
                )
            return cls(process, job_value, limits)
        except Exception:
            process.kill()
            process.close_handle()
            _KERNEL32.CloseHandle(wintypes.HANDLE(job_value))
            raise
        finally:
            _KERNEL32.CloseHandle(wintypes.HANDLE(thread_handle))

    @property
    def pid(self) -> int:
        return self._process.pid

    @classmethod
    def launch(
        cls,
        command: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str] | None = None,
        limits: WindowsJobLimits | None = None,
        stdin: object = subprocess.DEVNULL,
        stdout: object = subprocess.DEVNULL,
        stderr: object = subprocess.DEVNULL,
    ) -> WindowsJobProcess:
        if os.name != "nt":
            raise ProcessSupervisorError(
                "WINDOWS_JOB_UNAVAILABLE",
                "Windows Job Object supervision requires Windows",
            )
        if (
            isinstance(command, str | bytes)
            or not command
            or any(not isinstance(item, str) or not item for item in command)
        ):
            raise ProcessSupervisorError(
                "PROCESS_COMMAND_INVALID",
                "process command must contain non-empty strings",
            )
        working_directory = Path(cwd).resolve()
        if not working_directory.is_dir():
            raise ProcessSupervisorError(
                "PROCESS_CWD_INVALID",
                "process working directory does not exist",
            )
        if limits is not None and not isinstance(limits, WindowsJobLimits):
            raise TypeError("limits must be WindowsJobLimits or None")
        job = _KERNEL32.CreateJobObjectW(None, None)
        if not job:
            _raise_windows("WINDOWS_JOB_CREATE_FAILED", "could not create root Job Object")
        job_value = int(job)
        limit_information = _ExtendedLimitInformation()
        limit_flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if limits is not None:
            limit_flags |= _JOB_OBJECT_LIMIT_ACTIVE_PROCESS | _JOB_OBJECT_LIMIT_JOB_MEMORY
            limit_information.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit
            limit_information.JobMemoryLimit = limits.job_memory_bytes
        limit_information.BasicLimitInformation.LimitFlags = limit_flags
        if not _KERNEL32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(limit_information),
            ctypes.sizeof(limit_information),
        ):
            error = ctypes.get_last_error()
            _KERNEL32.CloseHandle(job)
            raise ProcessSupervisorError(
                "WINDOWS_JOB_CONFIGURE_FAILED",
                "could not configure root Job Object",
                windows_error=error,
            )
        if limits is not None:
            cpu_information = _CpuRateControlInformation(
                ControlFlags=(
                    _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
                ),
                CpuRate=limits.cpu_rate_percent * 100,
            )
            if not _KERNEL32.SetInformationJobObject(
                job,
                _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS,
                ctypes.byref(cpu_information),
                ctypes.sizeof(cpu_information),
            ):
                error = ctypes.get_last_error()
                _KERNEL32.CloseHandle(job)
                raise ProcessSupervisorError(
                    "WINDOWS_JOB_CPU_LIMIT_FAILED",
                    "could not configure the Job CPU hard cap",
                    windows_error=error,
                )
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(
                list(command),
                cwd=working_directory,
                env=None if env is None else dict(env),
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED),
            )
            process_handle = wintypes.HANDLE(int(process._handle))
            if not _KERNEL32.AssignProcessToJobObject(job, process_handle):
                error = ctypes.get_last_error()
                process.terminate()
                process.wait(timeout=5)
                raise ProcessSupervisorError(
                    "WINDOWS_JOB_ASSIGN_FAILED",
                    "could not assign Engine process to root Job Object",
                    windows_error=error,
                )
            resume_status = int(_NTDLL.NtResumeProcess(process_handle))
            if resume_status < 0:
                process.terminate()
                process.wait(timeout=5)
                raise ProcessSupervisorError(
                    "WINDOWS_PROCESS_RESUME_FAILED",
                    "could not resume the root Engine process after Job assignment",
                    windows_error=resume_status & 0xFFFFFFFF,
                )
            return cls(process, job_value, limits)
        except Exception:
            _KERNEL32.CloseHandle(wintypes.HANDLE(job_value))
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            raise

    def record_descendant(self, pid: int) -> None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
            raise ProcessSupervisorError(
                "PROCESS_PID_INVALID",
                "descendant PID must be a positive integer",
            )
        if pid != self.pid and pid not in self._descendant_pids:
            handle = _KERNEL32.OpenProcess(
                _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION,
                False,
                pid,
            )
            if not handle:
                _raise_windows(
                    "PROCESS_DESCENDANT_OPEN_FAILED",
                    "could not bind the descendant process identity",
                )
            self._descendant_pids.append(pid)
            self._descendant_handles[pid] = int(handle)

    @property
    def returncode(self) -> int | None:
        return self._process.returncode

    def poll(self) -> int | None:
        if self._closed:
            raise ProcessSupervisorError("WINDOWS_JOB_CLOSED", "Job Object is already closed")
        return self._process.poll()

    def wait(self, *, timeout: float) -> int:
        if self._closed:
            raise ProcessSupervisorError("WINDOWS_JOB_CLOSED", "Job Object is already closed")
        if timeout <= 0:
            raise ProcessSupervisorError(
                "PROCESS_TIMEOUT_INVALID",
                "process wait timeout must be positive",
            )
        return self._process.wait(timeout=timeout)

    def communicate(
        self,
        input_bytes: bytes,
        *,
        timeout: float,
    ) -> tuple[bytes, bytes]:
        if self._closed:
            raise ProcessSupervisorError("WINDOWS_JOB_CLOSED", "Job Object is already closed")
        if not isinstance(input_bytes, bytes):
            raise TypeError("input_bytes must be bytes")
        if timeout <= 0:
            raise ProcessSupervisorError(
                "PROCESS_TIMEOUT_INVALID",
                "communication timeout must be positive",
            )
        stdout, stderr = self._process.communicate(input=input_bytes, timeout=timeout)
        if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
            raise ProcessSupervisorError(
                "PROCESS_PIPE_MODE_INVALID",
                "worker pipes must use binary mode",
            )
        return stdout, stderr

    def limit_evidence(self) -> JobLimitEvidence:
        if self._closed:
            raise ProcessSupervisorError("WINDOWS_JOB_CLOSED", "Job Object is already closed")
        job = wintypes.HANDLE(self._job_handle)
        extended = _ExtendedLimitInformation()
        if not _KERNEL32.QueryInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(extended),
            ctypes.sizeof(extended),
            None,
        ):
            _raise_windows("WINDOWS_JOB_QUERY_FAILED", "could not query Job limits")
        cpu = _CpuRateControlInformation()
        if not _KERNEL32.QueryInformationJobObject(
            job,
            _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS,
            ctypes.byref(cpu),
            ctypes.sizeof(cpu),
            None,
        ):
            _raise_windows("WINDOWS_JOB_QUERY_FAILED", "could not query Job CPU limits")
        flags = int(extended.BasicLimitInformation.LimitFlags)
        cpu_flags = int(cpu.ControlFlags)
        return JobLimitEvidence(
            limit_flags=flags,
            cpu_control_flags=cpu_flags,
            cpu_rate_percent=(
                int(cpu.CpuRate) // 100 if cpu_flags & _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE else None
            ),
            job_memory_bytes=(
                int(extended.JobMemoryLimit) if flags & _JOB_OBJECT_LIMIT_JOB_MEMORY else None
            ),
            active_process_limit=(
                int(extended.BasicLimitInformation.ActiveProcessLimit)
                if flags & _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                else None
            ),
            kill_on_job_close=bool(flags & _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
            breakaway_allowed=bool(
                flags & (_JOB_OBJECT_LIMIT_BREAKAWAY_OK | _JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)
            ),
            cpu_hard_cap=bool(cpu_flags & _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP),
        )

    def process_ids(self) -> tuple[int, ...]:
        if self._closed:
            raise ProcessSupervisorError("WINDOWS_JOB_CLOSED", "Job Object is already closed")
        capacity = 256 if self._limits is None else self._limits.active_process_limit
        size = ctypes.sizeof(_BasicProcessIdList) + (capacity - 1) * ctypes.sizeof(ctypes.c_size_t)
        buffer = ctypes.create_string_buffer(size)
        if not _KERNEL32.QueryInformationJobObject(
            wintypes.HANDLE(self._job_handle),
            _JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
            buffer,
            size,
            None,
        ):
            _raise_windows("WINDOWS_JOB_QUERY_FAILED", "could not query Job process IDs")
        process_list = ctypes.cast(buffer, ctypes.POINTER(_BasicProcessIdList)).contents
        count = int(process_list.NumberOfProcessIdsInList)
        if count > capacity:
            raise ProcessSupervisorError(
                "WINDOWS_JOB_PROCESS_LIST_INVALID",
                "Job process count exceeds the configured bound",
            )
        address = ctypes.addressof(buffer) + _BasicProcessIdList.ProcessIdList.offset
        identifiers = ctypes.cast(address, ctypes.POINTER(ctypes.c_size_t * capacity)).contents
        return tuple(int(identifiers[index]) for index in range(count))

    def terminate(
        self,
        *,
        exit_code: int = 0xE001,
        timeout: float = 10.0,
    ) -> ProcessTerminationEvidence:
        if self._closed:
            raise ProcessSupervisorError(
                "WINDOWS_JOB_CLOSED",
                "root Job Object is already closed",
            )
        if timeout <= 0:
            raise ProcessSupervisorError(
                "PROCESS_TIMEOUT_INVALID",
                "termination timeout must be positive",
            )
        job = wintypes.HANDLE(self._job_handle)
        if not _KERNEL32.TerminateJobObject(job, exit_code):
            _raise_windows("WINDOWS_JOB_TERMINATE_FAILED", "could not terminate root Job Object")
        deadline = time.monotonic() + timeout
        try:
            remaining = max(0.001, deadline - time.monotonic())
            self._process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as cause:
            raise ProcessSupervisorError(
                "WINDOWS_JOB_TERMINATE_TIMEOUT",
                "root Engine process did not terminate within its deadline",
            ) from cause
        accounting = _query_accounting(job)
        while accounting.ActiveProcesses and time.monotonic() < deadline:
            time.sleep(0.01)
            accounting = _query_accounting(job)
        live_descendants = []
        for pid, handle_value in self._descendant_handles.items():
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            handle = wintypes.HANDLE(handle_value)
            if _KERNEL32.WaitForSingleObject(handle, remaining_ms) == _WAIT_TIMEOUT:
                live_descendants.append(pid)
            _KERNEL32.CloseHandle(handle)
        self._descendant_handles.clear()
        evidence = ProcessTerminationEvidence(
            root_pid=self.pid,
            total_processes=int(accounting.TotalProcesses),
            active_processes=int(accounting.ActiveProcesses),
            terminated_processes=int(accounting.TotalTerminatedProcesses),
            descendant_pids=tuple(self._descendant_pids),
            live_descendant_pids=tuple(live_descendants),
        )
        _KERNEL32.CloseHandle(job)
        close_handle = getattr(self._process, "close_handle", None)
        if close_handle is not None:
            close_handle()
        self._closed = True
        if not evidence.clean:
            raise ProcessSupervisorError(
                "WINDOWS_JOB_DESCENDANTS_REMAIN",
                "root Job Object termination left a live process",
            )
        return evidence

    def close(self) -> None:
        if self._closed:
            return
        job = wintypes.HANDLE(self._job_handle)
        _KERNEL32.CloseHandle(job)
        self._closed = True
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait(timeout=5)
        close_handle = getattr(self._process, "close_handle", None)
        if close_handle is not None:
            close_handle()
        for handle_value in self._descendant_handles.values():
            _KERNEL32.CloseHandle(wintypes.HANDLE(handle_value))
        self._descendant_handles.clear()


def _query_accounting(job: object) -> object:
    accounting = _BasicAccountingInformation()
    if not _KERNEL32.QueryInformationJobObject(
        job,
        _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
        ctypes.byref(accounting),
        ctypes.sizeof(accounting),
        None,
    ):
        _raise_windows("WINDOWS_JOB_QUERY_FAILED", "could not query root Job Object")
    return accounting


if os.name == "nt":

    class _NativeWindowsProcess:
        """Small Popen-compatible owner for a CreateProcessAsUser process handle."""

        def __init__(self, process_handle: int, pid: int) -> None:
            self._handle_value = process_handle
            self._handle = process_handle
            self.pid = pid
            self.returncode: int | None = None

        def poll(self) -> int | None:
            if self.returncode is not None:
                return self.returncode
            result = _KERNEL32.WaitForSingleObject(wintypes.HANDLE(self._handle_value), 0)
            if result == _WAIT_TIMEOUT:
                return None
            if result != _WAIT_OBJECT_0:
                _raise_windows("PROCESS_WAIT_FAILED", "restricted worker wait failed")
            self.returncode = self._exit_code()
            return self.returncode

        def wait(self, timeout: float | None = None) -> int:
            if self.returncode is not None:
                return self.returncode
            milliseconds = (
                _INFINITE if timeout is None else max(1, min(0xFFFFFFFE, int(timeout * 1000)))
            )
            result = _KERNEL32.WaitForSingleObject(
                wintypes.HANDLE(self._handle_value),
                milliseconds,
            )
            if result == _WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired(["restricted-worker"], timeout)
            if result != _WAIT_OBJECT_0:
                _raise_windows("PROCESS_WAIT_FAILED", "restricted worker wait failed")
            self.returncode = self._exit_code()
            return self.returncode

        def kill(self) -> None:
            if self.poll() is not None:
                return
            if not _KERNEL32.TerminateProcess(wintypes.HANDLE(self._handle_value), 0xE002):
                _raise_windows("PROCESS_TERMINATE_FAILED", "restricted worker termination failed")

        def close_handle(self) -> None:
            if self._handle_value:
                _KERNEL32.CloseHandle(wintypes.HANDLE(self._handle_value))
                self._handle_value = 0

        def _exit_code(self) -> int:
            code = wintypes.DWORD()
            if not _KERNEL32.GetExitCodeProcess(
                wintypes.HANDLE(self._handle_value),
                ctypes.byref(code),
            ):
                _raise_windows("PROCESS_EXIT_QUERY_FAILED", "could not query worker exit code")
            return int(code.value)


def _create_configured_job(limits: WindowsJobLimits) -> int:
    job = _KERNEL32.CreateJobObjectW(None, None)
    if not job:
        _raise_windows("WINDOWS_JOB_CREATE_FAILED", "could not create worker Job Object")
    job_value = int(job)
    limit_information = _ExtendedLimitInformation()
    limit_information.BasicLimitInformation.LimitFlags = (
        _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | _JOB_OBJECT_LIMIT_JOB_MEMORY
    )
    limit_information.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit
    limit_information.JobMemoryLimit = limits.job_memory_bytes
    if not _KERNEL32.SetInformationJobObject(
        job,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
        ctypes.byref(limit_information),
        ctypes.sizeof(limit_information),
    ):
        error = ctypes.get_last_error()
        _KERNEL32.CloseHandle(job)
        raise ProcessSupervisorError(
            "WINDOWS_JOB_CONFIGURE_FAILED",
            "could not configure restricted worker Job Object",
            windows_error=error,
        )
    cpu_information = _CpuRateControlInformation(
        ControlFlags=(_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP),
        CpuRate=limits.cpu_rate_percent * 100,
    )
    if not _KERNEL32.SetInformationJobObject(
        job,
        _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS,
        ctypes.byref(cpu_information),
        ctypes.sizeof(cpu_information),
    ):
        error = ctypes.get_last_error()
        _KERNEL32.CloseHandle(job)
        raise ProcessSupervisorError(
            "WINDOWS_JOB_CPU_LIMIT_FAILED",
            "could not configure restricted worker CPU hard cap",
            windows_error=error,
        )
    return job_value


def _raise_windows(code: str, message: str) -> None:
    error = ctypes.get_last_error()
    raise ProcessSupervisorError(code, message, windows_error=error)
