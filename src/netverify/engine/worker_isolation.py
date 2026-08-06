"""Bounded one-shot worker processes with strict internal result decoding."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType

from .process_supervisor import (
    JobLimitEvidence,
    ProcessTerminationEvidence,
    WindowsJobLimits,
    WindowsJobProcess,
)
from .worker_privilege import (
    RestrictedWorkerLauncher,
    WorkerDaclInspector,
    WorkerPrivilegeEvidence,
    WorkerPrivilegePolicy,
)

_REQUEST_SCHEMA = "bounded-worker-request/v1"
_RESULT_SCHEMA = "bounded-worker-result/v1"
_MAX_ID_BYTES = 256
_MAX_OPERATION_BYTES = 128
_MAX_ERROR_CODE_BYTES = 128
_MAX_RESULT_TEXT_BYTES = 4096
_MAX_RESULT_FIELDS = 64


class WorkerIsolationError(RuntimeError):
    """Stable process/IPC boundary error with no external payload content."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        termination: ProcessTerminationEvidence | None = None,
    ) -> None:
        self.code = code
        self.termination = termination
        super().__init__(message)


class WorkerRole(str, Enum):
    STORAGE = "STORAGE"
    PROTOCOL = "PROTOCOL"
    CPU = "CPU"
    PARSER = "PARSER"
    COLLECTOR = "COLLECTOR"


class WorkerValueType(str, Enum):
    BOOLEAN = "BOOLEAN"
    INTEGER = "INTEGER"
    NUMBER = "NUMBER"
    TEXT = "TEXT"
    SHA256 = "SHA256"


@dataclass(frozen=True, slots=True)
class WorkerOperationContract:
    operation: str
    result_fields: Mapping[str, WorkerValueType]

    def __post_init__(self) -> None:
        _bounded_text(self.operation, "operation", _MAX_OPERATION_BYTES)
        if (
            not isinstance(self.result_fields, Mapping)
            or len(self.result_fields) > _MAX_RESULT_FIELDS
        ):
            raise ValueError("result_fields must be a bounded mapping")
        fields: dict[str, WorkerValueType] = {}
        for name, value_type in self.result_fields.items():
            name_text = _bounded_text(name, "result field", _MAX_OPERATION_BYTES)
            if not isinstance(value_type, WorkerValueType):
                raise TypeError("result field types must be WorkerValueType")
            fields[name_text] = value_type
        object.__setattr__(self, "result_fields", MappingProxyType(fields))


@dataclass(frozen=True, slots=True)
class WorkerRequest:
    request_id: str
    role: WorkerRole
    operation: str
    external_payload: bytes

    def __post_init__(self) -> None:
        _bounded_text(self.request_id, "request_id", _MAX_ID_BYTES)
        if not isinstance(self.role, WorkerRole):
            raise TypeError("role must be WorkerRole")
        _bounded_text(self.operation, "operation", _MAX_OPERATION_BYTES)
        if not isinstance(self.external_payload, bytes):
            raise TypeError("external_payload must be bytes")


@dataclass(frozen=True, slots=True)
class WorkerResult:
    request_id: str
    role: WorkerRole
    operation: str
    status: str
    result: Mapping[str, bool | int | float | str | None]
    input_sha256: str
    error_code: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "result", MappingProxyType(dict(self.result)))


@dataclass(frozen=True, slots=True)
class WorkerExecutionEvidence:
    worker_pid: int
    role: WorkerRole
    operation: str
    request_sha256: str
    response_sha256: str
    request_size_bytes: int
    response_size_bytes: int
    elapsed_ns: int
    limits: JobLimitEvidence
    process_ids_before_close: tuple[int, ...]
    privilege: WorkerPrivilegeEvidence | None = None


@dataclass(frozen=True, slots=True)
class WorkerExecution:
    result: WorkerResult
    evidence: WorkerExecutionEvidence


class BoundedWorkerRunner:
    """Execute one untrusted-input operation in a fresh constrained Job tree."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: Path | str,
        role: WorkerRole,
        contracts: Sequence[WorkerOperationContract],
        limits: WindowsJobLimits,
        timeout_seconds: float = 30.0,
        max_request_bytes: int = 4 * 1024 * 1024,
        max_response_bytes: int = 256 * 1024,
        privilege_policy: WorkerPrivilegePolicy | None = None,
        dacl_inspector: WorkerDaclInspector | None = None,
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
        if not isinstance(role, WorkerRole):
            raise TypeError("role must be WorkerRole")
        if not isinstance(limits, WindowsJobLimits):
            raise TypeError("limits must be WindowsJobLimits")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("worker timeout must be finite and positive")
        for label, value in (
            ("max_request_bytes", max_request_bytes),
            ("max_response_bytes", max_response_bytes),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1024:
                raise ValueError(f"{label} must be an integer of at least 1024")
        contract_map: dict[str, WorkerOperationContract] = {}
        for contract in contracts:
            if not isinstance(contract, WorkerOperationContract):
                raise TypeError("contracts must contain WorkerOperationContract values")
            if contract.operation in contract_map:
                raise ValueError("worker operation contracts must be unique")
            contract_map[contract.operation] = contract
        if not contract_map:
            raise ValueError("at least one worker operation contract is required")
        if (privilege_policy is None) != (dacl_inspector is None):
            raise ValueError("privilege_policy and dacl_inspector must be supplied together")
        if privilege_policy is not None and not isinstance(privilege_policy, WorkerPrivilegePolicy):
            raise TypeError("privilege_policy must be WorkerPrivilegePolicy")
        if dacl_inspector is not None and not hasattr(dacl_inspector, "inspect"):
            raise TypeError("dacl_inspector must implement inspect")
        self._command = tuple(command)
        self._cwd = working_directory
        self._role = role
        self._contracts = MappingProxyType(contract_map)
        self._limits = limits
        self._timeout_seconds = timeout_seconds
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes
        self._privilege_policy = privilege_policy
        self._dacl_inspector = dacl_inspector

    def execute(
        self,
        request: WorkerRequest,
        *,
        brokered_socket: object | None = None,
    ) -> WorkerExecution:
        if not isinstance(request, WorkerRequest):
            raise TypeError("request must be WorkerRequest")
        if request.role is not self._role:
            raise WorkerIsolationError(
                "WORKER_ROLE_MISMATCH",
                "worker request role does not match the runner",
            )
        contract = self._contracts.get(request.operation)
        if contract is None:
            raise WorkerIsolationError(
                "WORKER_OPERATION_UNSUPPORTED",
                "worker operation is not allowlisted",
            )
        request_bytes = _request_bytes(request)
        if len(request_bytes) > self._max_request_bytes:
            raise WorkerIsolationError(
                "WORKER_REQUEST_TOO_LARGE",
                "serialized worker request exceeds its bound",
            )

        started_ns = time.monotonic_ns()
        with tempfile.TemporaryDirectory(prefix="netverify-worker-") as temporary:
            exchange = Path(temporary).resolve()
            request_path = exchange / "request.json"
            response_path = exchange / "response.json"
            _durable_write_once(request_path, request_bytes)
            process, privilege_evidence = self._launch_worker(
                request_path,
                response_path,
                brokered_socket,
            )
            limit_evidence = process.limit_evidence()
            termination: ProcessTerminationEvidence | None = None
            try:
                try:
                    return_code = process.wait(timeout=self._timeout_seconds)
                except subprocess.TimeoutExpired as cause:
                    termination = process.terminate(timeout=10.0)
                    raise WorkerIsolationError(
                        "WORKER_DEADLINE_EXCEEDED",
                        "worker process tree exceeded its deadline",
                        termination=termination,
                    ) from cause
                if return_code != 0:
                    raise WorkerIsolationError(
                        "WORKER_PROCESS_FAILED",
                        f"worker process exited without a valid result ({return_code})",
                    )
                process_ids = process.process_ids()
                response_bytes = _read_bounded_file(response_path, self._max_response_bytes)
                result = _parse_result(response_bytes, request=request, contract=contract)
                self._verify_privilege_postcondition(privilege_evidence)
                evidence = WorkerExecutionEvidence(
                    worker_pid=process.pid,
                    role=self._role,
                    operation=request.operation,
                    request_sha256=hashlib.sha256(request_bytes).hexdigest(),
                    response_sha256=hashlib.sha256(response_bytes).hexdigest(),
                    request_size_bytes=len(request_bytes),
                    response_size_bytes=len(response_bytes),
                    elapsed_ns=time.monotonic_ns() - started_ns,
                    limits=limit_evidence,
                    process_ids_before_close=process_ids,
                    privilege=privilege_evidence,
                )
                return WorkerExecution(result, evidence)
            finally:
                if termination is None:
                    process.close()

    def _launch_worker(
        self,
        request_path: Path,
        response_path: Path,
        brokered_socket: object | None,
    ) -> tuple[WindowsJobProcess, WorkerPrivilegeEvidence | None]:
        environment = _minimal_worker_environment()
        if self._privilege_policy is None:
            if brokered_socket is not None:
                raise WorkerIsolationError(
                    "WORKER_BROKERED_SOCKET_REQUIRES_PRIVILEGE_BOUNDARY",
                    "brokered sockets require an enabled worker privilege boundary",
                )
            command = [
                *self._command,
                "--netverify-worker-request",
                str(request_path),
                "--netverify-worker-response",
                str(response_path),
            ]
            return (
                WindowsJobProcess.launch(
                    command,
                    cwd=self._cwd,
                    env=environment,
                    limits=self._limits,
                ),
                None,
            )
        for name in ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "USERPROFILE"):
            value = os.environ.get(name)
            if value:
                environment[name] = value
        response_path.touch(exist_ok=False)
        import msvcrt

        with request_path.open("rb") as request_stream, response_path.open("r+b") as response:
            request_handle = msvcrt.get_osfhandle(request_stream.fileno())
            response_handle = msvcrt.get_osfhandle(response.fileno())
            handles = [request_handle, response_handle]
            kinds = ["REQUEST_READ", "RESPONSE_WRITE"]
            socket_handle = None
            if brokered_socket is not None:
                try:
                    socket_handle = int(brokered_socket.fileno())
                except (AttributeError, TypeError, ValueError) as cause:
                    raise WorkerIsolationError(
                        "WORKER_BROKERED_SOCKET_INVALID",
                        "brokered socket must expose a live Windows socket handle",
                    ) from cause
                if socket_handle <= 0:
                    raise WorkerIsolationError(
                        "WORKER_BROKERED_SOCKET_INVALID",
                        "brokered socket handle is closed",
                    )
                handles.append(socket_handle)
                kinds.append("BROKERED_SOCKET")
            handle_tuple = tuple(handles)
            for handle in handles:
                os.set_handle_inheritable(handle, True)
            try:
                command = [
                    *self._command,
                    "--netverify-worker-request-handle",
                    str(request_handle),
                    "--netverify-worker-response-handle",
                    str(response_handle),
                ]
                if socket_handle is not None:
                    command.extend(("--netverify-worker-socket-handle", str(socket_handle)))
                launcher = RestrictedWorkerLauncher(
                    self._privilege_policy,
                    self._dacl_inspector,
                )
                return launcher.launch(
                    command,
                    cwd=self._cwd,
                    env=environment,
                    limits=self._limits,
                    inherited_handles=handle_tuple,
                    handle_kinds=tuple(kinds),
                )
            finally:
                for handle in handles:
                    os.set_handle_inheritable(handle, False)

    def _verify_privilege_postcondition(
        self,
        evidence: WorkerPrivilegeEvidence | None,
    ) -> None:
        if evidence is None:
            return
        current = self._dacl_inspector.inspect(
            self._privilege_policy.boundary_sid,
            self._privilege_policy.protected_object_hashes,
        )
        if current != evidence.dacl:
            raise WorkerIsolationError(
                "WORKER_DACL_CHANGED",
                "protected object DACL changed during worker execution",
            )


def _request_bytes(request: WorkerRequest) -> bytes:
    payload = {
        "external_payload_b64": base64.b64encode(request.external_payload).decode("ascii"),
        "external_payload_sha256": hashlib.sha256(request.external_payload).hexdigest(),
        "operation": request.operation,
        "request_id": request.request_id,
        "role": request.role.value,
        "schema_version": _REQUEST_SCHEMA,
    }
    return _canonical_json(payload)


def _parse_result(
    content: bytes,
    *,
    request: WorkerRequest,
    contract: WorkerOperationContract,
) -> WorkerResult:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise WorkerIsolationError(
            "WORKER_RESULT_INVALID",
            "worker result is not valid UTF-8 JSON",
        ) from cause
    if not isinstance(value, dict) or set(value) != {
        "error_code",
        "input_sha256",
        "operation",
        "request_id",
        "result",
        "role",
        "schema_version",
        "status",
    }:
        raise WorkerIsolationError("WORKER_RESULT_INVALID", "worker result fields are invalid")
    try:
        if value["schema_version"] != _RESULT_SCHEMA:
            raise ValueError("schema mismatch")
        if value["request_id"] != request.request_id:
            raise ValueError("request mismatch")
        if value["role"] != request.role.value or value["operation"] != request.operation:
            raise ValueError("worker context mismatch")
        input_sha256 = _sha256(value["input_sha256"], "input_sha256")
        if input_sha256 != hashlib.sha256(request.external_payload).hexdigest():
            raise ValueError("input hash mismatch")
        status = value["status"]
        if status not in {"OK", "ERROR"}:
            raise ValueError("status is invalid")
        result_value = value["result"]
        if not isinstance(result_value, dict):
            raise TypeError("result must be object")
        error_code = value["error_code"]
        if status == "OK":
            if error_code is not None:
                raise ValueError("successful result cannot have error_code")
            result = _validated_result_fields(result_value, contract)
        else:
            if result_value or not isinstance(error_code, str):
                raise ValueError("error result must have only an error_code")
            _stable_error_code(error_code)
            result = {}
    except (TypeError, ValueError) as cause:
        raise WorkerIsolationError(
            "WORKER_RESULT_INVALID",
            "worker result violates the trusted internal schema",
        ) from cause
    return WorkerResult(
        request_id=request.request_id,
        role=request.role,
        operation=request.operation,
        status=status,
        result=result,
        input_sha256=input_sha256,
        error_code=error_code,
    )


def _validated_result_fields(
    value: Mapping[str, object],
    contract: WorkerOperationContract,
) -> dict[str, bool | int | float | str | None]:
    if set(value) != set(contract.result_fields):
        raise ValueError("result fields differ from the operation contract")
    result: dict[str, bool | int | float | str | None] = {}
    for name, expected in contract.result_fields.items():
        item = value[name]
        if expected is WorkerValueType.BOOLEAN:
            if not isinstance(item, bool):
                raise TypeError("boolean result field has wrong type")
        elif expected is WorkerValueType.INTEGER:
            if isinstance(item, bool) or not isinstance(item, int):
                raise TypeError("integer result field has wrong type")
        elif expected is WorkerValueType.NUMBER:
            if (
                isinstance(item, bool)
                or not isinstance(item, int | float)
                or not math.isfinite(item)
            ):
                raise TypeError("number result field has wrong type")
        elif expected is WorkerValueType.TEXT:
            _bounded_text(item, "text result field", _MAX_RESULT_TEXT_BYTES)
        elif expected is WorkerValueType.SHA256:
            _sha256(item, "SHA-256 result field")
        result[name] = item
    return result


def _read_bounded_file(path: Path, maximum: int) -> bytes:
    try:
        size = path.stat().st_size
    except FileNotFoundError as cause:
        raise WorkerIsolationError(
            "WORKER_RESULT_MISSING",
            "worker exited without a result file",
        ) from cause
    if size <= 0 or size > maximum:
        raise WorkerIsolationError(
            "WORKER_RESULT_TOO_LARGE",
            "worker result file violates its size bound",
        )
    content = path.read_bytes()
    if len(content) != size:
        raise WorkerIsolationError(
            "WORKER_RESULT_CHANGED",
            "worker result changed while being read",
        )
    return content


def _durable_write_once(path: Path, content: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _minimal_worker_environment() -> dict[str, str]:
    environment = {"PYTHONNOUSERSITE": "1", "PYTHONUTF8": "1"}
    for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            environment[name] = value
    return environment


def _canonical_json(value: Mapping[str, object]) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _bounded_text(value: object, label: str, maximum_bytes: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} is required")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise ValueError(f"{label} exceeds its size bound")
    return value


def _sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _stable_error_code(value: str) -> str:
    _bounded_text(value, "error_code", _MAX_ERROR_CODE_BYTES)
    if any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for character in value):
        raise ValueError("error_code is not stable")
    return value
