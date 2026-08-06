"""Windows restricted-token launch boundary for untrusted parser workers."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import secrets
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Protocol

from netverify.security.dpapi import current_user_sid

from .process_supervisor import WindowsJobLimits, WindowsJobProcess

_DISABLE_MAX_PRIVILEGE = 0x1
_LUA_TOKEN = 0x4
_SE_GROUP_INTEGRITY = 0x20
_SE_GROUP_USE_FOR_DENY_ONLY = 0x10
_SE_GROUP_ENABLED = 0x4
_TOKEN_ASSIGN_PRIMARY = 0x0001
_TOKEN_DUPLICATE = 0x0002
_TOKEN_QUERY = 0x0008
_TOKEN_ADJUST_DEFAULT = 0x0080
_TOKEN_ADJUST_SESSIONID = 0x0100
_TOKEN_ALL_LAUNCH = (
    _TOKEN_ASSIGN_PRIMARY
    | _TOKEN_DUPLICATE
    | _TOKEN_QUERY
    | _TOKEN_ADJUST_DEFAULT
    | _TOKEN_ADJUST_SESSIONID
)
_TOKEN_GROUPS = 2
_TOKEN_PRIVILEGES = 3
_TOKEN_RESTRICTED_SIDS = 11
_TOKEN_INTEGRITY_LEVEL = 25
_TOKEN_IS_APP_CONTAINER = 29
_TOKEN_APPCONTAINER_SID = 31
_CREATE_SUSPENDED = 0x00000004
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_STARTF_USESTDHANDLES = 0x00000100
_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
_ERROR_INSUFFICIENT_BUFFER = 122
_LOW_INTEGRITY_SID = "S-1-16-4096"
_BUILTIN_USERS_SID = "S-1-5-32-545"
_EVERYONE_SID = "S-1-1-0"
_SHA256_BYTES = 64


class WorkerPrivilegeError(RuntimeError):
    """Stable failure at the restricted worker security boundary."""

    def __init__(self, code: str, message: str, *, windows_error: int | None = None) -> None:
        self.code = code
        self.windows_error = windows_error
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class WorkerPrivilegePolicy:
    """Fail-closed launch policy for one worker generation."""

    boundary_sid: str
    protected_object_hashes: tuple[str, ...]
    allow_brokered_socket: bool = False
    app_container_profile: str | None = None

    def __post_init__(self) -> None:
        _sid_text(self.boundary_sid, "boundary_sid")
        if not isinstance(self.protected_object_hashes, tuple):
            raise TypeError("protected_object_hashes must be a tuple")
        if not self.protected_object_hashes:
            raise ValueError("at least one protected object hash is required")
        if tuple(sorted(set(self.protected_object_hashes))) != self.protected_object_hashes:
            raise ValueError("protected_object_hashes must be unique and sorted")
        for digest in self.protected_object_hashes:
            _sha256(digest, "protected object hash")
        if not isinstance(self.allow_brokered_socket, bool):
            raise TypeError("allow_brokered_socket must be boolean")
        profile = self.app_container_profile
        if profile is None:
            suffix = hashlib.sha256(self.boundary_sid.encode()).hexdigest()[:20]
            profile = f"NetVerifyStudio.Worker.{suffix}"
            object.__setattr__(self, "app_container_profile", profile)
        if (
            not isinstance(profile, str)
            or not 1 <= len(profile) <= 64
            or any(
                character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
                for character in profile
            )
        ):
            raise ValueError("app_container_profile is invalid")


@dataclass(frozen=True, slots=True)
class WorkerDaclEvidence:
    """Read-only proof that protected objects deny the boundary SID."""

    boundary_sid: str
    protected_object_hashes: tuple[str, ...]
    explicit_deny: bool
    inherited_allow: bool
    sddl_sha256: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        _sid_text(self.boundary_sid, "DACL boundary_sid")
        if tuple(sorted(set(self.protected_object_hashes))) != self.protected_object_hashes:
            raise ValueError("DACL protected object hashes must be unique and sorted")
        for digest in self.protected_object_hashes:
            _sha256(digest, "DACL protected object hash")
        if not isinstance(self.explicit_deny, bool) or not isinstance(self.inherited_allow, bool):
            raise TypeError("DACL verdicts must be boolean")
        if tuple(sorted(set(self.sddl_sha256))) != self.sddl_sha256:
            raise ValueError("DACL SDDL evidence must be unique and sorted")
        for path, digest in self.sddl_sha256:
            _text(path, "DACL path")
            _sha256(digest, "DACL SDDL hash")


class WorkerDaclInspector(Protocol):
    def inspect(
        self,
        boundary_sid: str,
        expected_object_hashes: tuple[str, ...],
    ) -> WorkerDaclEvidence: ...


class PowerShellWorkerDaclInspector:
    """Read exact protected-object DACLs without mutating them."""

    def __init__(self, protected_paths: Sequence[Path | str]) -> None:
        if isinstance(protected_paths, str | bytes):
            raise TypeError("protected_paths must be a sequence")
        paths = tuple(sorted({Path(path).resolve() for path in protected_paths}, key=str))
        if not paths or any(not path.exists() for path in paths):
            raise ValueError("protected_paths must contain existing unique paths")
        self._paths = paths

    def inspect(
        self,
        boundary_sid: str,
        expected_object_hashes: tuple[str, ...],
    ) -> WorkerDaclEvidence:
        _require_windows()
        _sid_text(boundary_sid, "boundary_sid")
        actual_hashes = tuple(sorted(protected_object_hash(path) for path in self._paths))
        if actual_hashes != expected_object_hashes:
            raise WorkerPrivilegeError(
                "WORKER_DACL_COVERAGE_MISMATCH",
                "DACL inspector paths differ from protected object policy",
            )
        script = r"""
$paths = ConvertFrom-Json $env:NVS_WORKER_INSPECT_PATHS
$sid = $env:NVS_WORKER_INSPECT_SID
$items = @()
$denyQualifier = [System.Security.AccessControl.AceQualifier]::AccessDenied
$allowQualifier = [System.Security.AccessControl.AceQualifier]::AccessAllowed
foreach ($path in $paths) {
    $acl = Get-Acl -LiteralPath $path
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.Sddl)
    $explicitDeny = $false
    $inheritedAllow = $false
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace.SecurityIdentifier.Value -ne $sid) { continue }
        $inherited = ($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited) -ne 0
        if ($ace.AceQualifier -eq $denyQualifier -and -not $inherited) {
            $explicitDeny = $true
        }
        if ($ace.AceQualifier -eq $allowQualifier -and $inherited) {
            $inheritedAllow = $true
        }
    }
    $items += @{
        path=[System.IO.Path]::GetFullPath($path)
        sddl=$acl.Sddl
        explicit_deny=$explicitDeny
        inherited_allow=$inheritedAllow
    }
}
$items | ConvertTo-Json -Compress
"""
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            check=False,
            capture_output=True,
            encoding="utf-8",
            env={
                **os.environ,
                "NVS_WORKER_INSPECT_PATHS": json.dumps([str(path) for path in self._paths]),
                "NVS_WORKER_INSPECT_SID": boundary_sid,
            },
            timeout=30,
        )
        if completed.returncode != 0:
            raise WorkerPrivilegeError(
                "WORKER_DACL_INSPECTION_FAILED",
                "protected object DACL inspection failed",
            )
        try:
            value = json.loads(completed.stdout)
            items = value if isinstance(value, list) else [value]
            if len(items) != len(self._paths):
                raise ValueError("coverage")
            evidence_paths = tuple(
                sorted(
                    (
                        str(Path(item["path"]).resolve()),
                        hashlib.sha256(item["sddl"].encode()).hexdigest(),
                    )
                    for item in items
                )
            )
            explicit_deny = all(item["explicit_deny"] is True for item in items)
            inherited_allow = any(item["inherited_allow"] is True for item in items)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as cause:
            raise WorkerPrivilegeError(
                "WORKER_DACL_INSPECTION_FAILED",
                "protected object DACL evidence is invalid",
            ) from cause
        return WorkerDaclEvidence(
            boundary_sid,
            actual_hashes,
            explicit_deny,
            inherited_allow,
            evidence_paths,
        )


@dataclass(frozen=True, slots=True)
class WorkerTokenEvidence:
    """Queried restricted-token identity and effective privilege evidence."""

    worker_sid: str
    boundary_sid: str
    user_sid: str
    integrity_sid: str
    restricted_sids: tuple[str, ...]
    deny_only_group_sids: tuple[str, ...]
    enabled_privileges: tuple[str, ...]
    app_container: bool
    app_container_sid: str
    capability_sids: tuple[str, ...]

    def __post_init__(self) -> None:
        for label, value in (
            ("worker_sid", self.worker_sid),
            ("boundary_sid", self.boundary_sid),
            ("user_sid", self.user_sid),
            ("integrity_sid", self.integrity_sid),
            ("app_container_sid", self.app_container_sid),
        ):
            _sid_text(value, label)
        if self.worker_sid not in self.restricted_sids:
            raise ValueError("worker SID is absent from restricted token")
        if self.boundary_sid not in self.restricted_sids:
            raise ValueError("boundary SID is absent from restricted token")
        if self.integrity_sid != _LOW_INTEGRITY_SID:
            raise ValueError("restricted worker token is not low integrity")
        if self.enabled_privileges not in {(), ("SeChangeNotifyPrivilege",)}:
            raise ValueError("restricted worker token retains a non-traverse privilege")
        if not self.app_container or self.capability_sids:
            raise ValueError("worker must use a capability-free AppContainer token")


@dataclass(frozen=True, slots=True)
class WorkerHandleEvidence:
    """Exact inherited broker handle allowlist without secret/path disclosure."""

    handle_count: int
    handle_kinds: tuple[str, ...]
    allowlist_sha256: str

    def __post_init__(self) -> None:
        if self.handle_count != len(self.handle_kinds):
            raise ValueError("handle count does not match handle kinds")
        if self.handle_count < 2 or self.handle_count > 3:
            raise ValueError("restricted worker requires two or three broker handles")
        if self.handle_kinds[:2] != ("REQUEST_READ", "RESPONSE_WRITE"):
            raise ValueError("bounded evidence bus handles are required")
        if self.handle_count == 3 and self.handle_kinds[2] != "BROKERED_SOCKET":
            raise ValueError("third handle must be the exact brokered socket")
        _sha256(self.allowlist_sha256, "handle allowlist hash")


@dataclass(frozen=True, slots=True)
class WorkerPrivilegeEvidence:
    token: WorkerTokenEvidence
    handles: WorkerHandleEvidence
    dacl: WorkerDaclEvidence
    job_is_security_boundary: bool = False

    def __post_init__(self) -> None:
        if self.job_is_security_boundary:
            raise ValueError("Job Object cannot be claimed as a security boundary")
        if self.token.boundary_sid != self.dacl.boundary_sid:
            raise ValueError("token and DACL boundary SIDs differ")


class RestrictedWorkerLauncher:
    """Create a low-integrity restricted token and launch it suspended into a Job."""

    def __init__(
        self,
        policy: WorkerPrivilegePolicy,
        dacl_inspector: WorkerDaclInspector,
    ) -> None:
        if not isinstance(policy, WorkerPrivilegePolicy):
            raise TypeError("policy must be WorkerPrivilegePolicy")
        self._policy = policy
        if not hasattr(dacl_inspector, "inspect"):
            raise TypeError("dacl_inspector must implement inspect")
        self._dacl_inspector = dacl_inspector

    def launch(
        self,
        command: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        limits: WindowsJobLimits,
        inherited_handles: Sequence[int],
        handle_kinds: Sequence[str],
    ) -> tuple[WindowsJobProcess, WorkerPrivilegeEvidence]:
        _require_windows()
        _validate_command(command)
        if not isinstance(limits, WindowsJobLimits):
            raise TypeError("limits must be WindowsJobLimits")
        dacl_evidence = self._dacl_inspector.inspect(
            self._policy.boundary_sid,
            self._policy.protected_object_hashes,
        )
        self._validate_dacl(dacl_evidence)
        handles = _validate_handles(inherited_handles)
        kinds = tuple(handle_kinds)
        if len(handles) != len(kinds):
            raise WorkerPrivilegeError(
                "WORKER_HANDLE_ALLOWLIST_INVALID",
                "inherited handle kinds do not match the exact handle allowlist",
            )
        if len(handles) == 3 and not self._policy.allow_brokered_socket:
            raise WorkerPrivilegeError(
                "WORKER_BROKERED_SOCKET_FORBIDDEN",
                "worker policy does not allow a brokered socket",
            )
        handle_evidence = WorkerHandleEvidence(
            len(handles),
            kinds,
            _handle_allowlist_hash(handles, kinds),
        )
        worker_sid = _new_worker_sid()
        app_container_sid, app_container_pointer = _ensure_worker_app_container(
            self._policy.app_container_profile
        )
        token = _create_restricted_token(worker_sid, self._policy.boundary_sid)
        process_handle = 0
        thread_handle = 0
        try:
            process_handle, thread_handle, pid = _create_process_as_user(
                token,
                command,
                cwd=cwd,
                env=env,
                inherited_handles=handles,
                app_container_sid=app_container_pointer,
            )
            process_token = _open_token_for_query(process_handle)
            try:
                token_evidence = _query_token_evidence(
                    process_token,
                    worker_sid=worker_sid,
                    boundary_sid=self._policy.boundary_sid,
                )
                if token_evidence.app_container_sid != app_container_sid:
                    raise WorkerPrivilegeError(
                        "WORKER_APPCONTAINER_IDENTITY_MISMATCH",
                        "launched worker AppContainer SID differs from its profile",
                    )
            finally:
                _close_handle(process_token)
        except Exception:
            if process_handle:
                _KERNEL32.TerminateProcess(wintypes.HANDLE(process_handle), 0xE003)
                _close_handle(process_handle)
            if thread_handle:
                _close_handle(thread_handle)
            raise
        finally:
            _close_handle(token)
            _ADVAPI32.FreeSid(app_container_pointer)
        process = WindowsJobProcess.attach_suspended(
            process_handle=process_handle,
            thread_handle=thread_handle,
            pid=pid,
            limits=limits,
        )
        return process, WorkerPrivilegeEvidence(
            token_evidence,
            handle_evidence,
            dacl_evidence,
        )

    def _validate_dacl(self, evidence: WorkerDaclEvidence) -> None:
        if not isinstance(evidence, WorkerDaclEvidence):
            raise TypeError("dacl_evidence must be WorkerDaclEvidence")
        if evidence.boundary_sid != self._policy.boundary_sid:
            raise WorkerPrivilegeError(
                "WORKER_DACL_IDENTITY_MISMATCH",
                "protected object DACL evidence belongs to another boundary",
            )
        if evidence.protected_object_hashes != self._policy.protected_object_hashes:
            raise WorkerPrivilegeError(
                "WORKER_DACL_COVERAGE_MISMATCH",
                "protected object DACL evidence coverage is incomplete",
            )
        if not evidence.explicit_deny or evidence.inherited_allow:
            raise WorkerPrivilegeError(
                "WORKER_DACL_UNSAFE",
                "protected objects must explicitly deny the worker boundary SID",
            )


def protected_object_hash(path: Path | str) -> str:
    resolved = str(Path(path).resolve()).casefold().encode("utf-8")
    return hashlib.sha256(resolved).hexdigest()


def ensure_worker_app_container(profile_name: str | None) -> str:
    """Create or reopen a worker profile and return its stable AppContainer SID."""

    sid, pointer = _ensure_worker_app_container(profile_name)
    _ADVAPI32.FreeSid(pointer)
    return sid


def _ensure_worker_app_container(
    profile_name: str | None,
) -> tuple[str, ctypes.c_void_p]:
    """Create or reopen one stable capability-free worker AppContainer profile."""

    _require_windows()
    if not isinstance(profile_name, str) or not profile_name:
        raise ValueError("profile_name is required")
    pointer = ctypes.c_void_p()
    result = _create_app_container_profile(profile_name, pointer)
    if result & 0xFFFFFFFF == 0x80070002:
        _USERENV.DeleteAppContainerProfile(profile_name)
        pointer = ctypes.c_void_p()
        result = _create_app_container_profile(profile_name, pointer)
    if result != 0:
        create_result = result
        derive_result = int(
            _USERENV.DeriveAppContainerSidFromAppContainerName(
                profile_name,
                ctypes.byref(pointer),
            )
        )
        if derive_result != 0:
            raise WorkerPrivilegeError(
                "WORKER_APPCONTAINER_PROFILE_FAILED",
                "could not create or derive worker AppContainer profile "
                f"({create_result & 0xFFFFFFFF}/{derive_result & 0xFFFFFFFF})",
                windows_error=create_result & 0xFFFFFFFF,
            )
    return _sid_to_text(pointer), pointer


def _create_app_container_profile(
    profile_name: str,
    pointer: ctypes.c_void_p,
) -> int:
    return int(
        _USERENV.CreateAppContainerProfile(
            profile_name,
            profile_name,
            "NetVerify Studio restricted parser worker",
            None,
            0,
            ctypes.byref(pointer),
        )
    )


def _create_restricted_token(worker_sid: str, boundary_sid: str) -> int:
    current = wintypes.HANDLE()
    if not _ADVAPI32.OpenProcessToken(
        _KERNEL32.GetCurrentProcess(),
        _TOKEN_ALL_LAUNCH,
        ctypes.byref(current),
    ):
        _raise_windows("WORKER_TOKEN_OPEN_FAILED", "could not open current process token")
    current_groups = _token_groups(int(current.value))
    runtime_group_sids = tuple(
        sid
        for sid, attributes in current_groups
        if attributes & _SE_GROUP_ENABLED and not attributes & _SE_GROUP_USE_FOR_DENY_ONLY
    )
    sid_values = tuple(
        dict.fromkeys((current_user_sid(), *runtime_group_sids, boundary_sid, worker_sid))
    )
    disabled_sid_values: tuple[str, ...] = ()
    sid_pointers = [_sid_from_text(value) for value in sid_values]
    disabled_sid_pointers = [_sid_from_text(value) for value in disabled_sid_values]
    restricted = wintypes.HANDLE()
    try:
        sid_array = (_SID_AND_ATTRIBUTES * len(sid_pointers))(
            *(_SID_AND_ATTRIBUTES(pointer, 0) for pointer in sid_pointers)
        )
        disabled_sid_array = (_SID_AND_ATTRIBUTES * len(disabled_sid_pointers))(
            *(_SID_AND_ATTRIBUTES(pointer, 0) for pointer in disabled_sid_pointers)
        )
        if not _ADVAPI32.CreateRestrictedToken(
            current,
            _DISABLE_MAX_PRIVILEGE | _LUA_TOKEN,
            len(disabled_sid_pointers),
            disabled_sid_array,
            0,
            None,
            len(sid_pointers),
            sid_array,
            ctypes.byref(restricted),
        ):
            _raise_windows(
                "WORKER_TOKEN_RESTRICT_FAILED",
                "could not create deny-only restricted worker token",
            )
        _set_low_integrity(restricted)
        return int(restricted.value)
    except Exception:
        if restricted.value:
            _KERNEL32.CloseHandle(restricted)
        raise
    finally:
        for pointer in sid_pointers:
            _LOCAL_FREE(pointer)
        for pointer in disabled_sid_pointers:
            _LOCAL_FREE(pointer)
        _KERNEL32.CloseHandle(current)


def _set_low_integrity(token: object) -> None:
    low_sid = _sid_from_text(_LOW_INTEGRITY_SID)
    try:
        label = _TOKEN_MANDATORY_LABEL(_SID_AND_ATTRIBUTES(low_sid, _SE_GROUP_INTEGRITY))
        length = ctypes.sizeof(label) + _ADVAPI32.GetLengthSid(low_sid)
        if not _ADVAPI32.SetTokenInformation(
            token,
            _TOKEN_INTEGRITY_LEVEL,
            ctypes.byref(label),
            length,
        ):
            _raise_windows(
                "WORKER_TOKEN_INTEGRITY_FAILED",
                "could not set worker token to low integrity",
            )
    finally:
        _LOCAL_FREE(low_sid)


def _query_token_evidence(
    token: int,
    *,
    worker_sid: str,
    boundary_sid: str,
) -> WorkerTokenEvidence:
    restricted = tuple(sorted(_token_sid_list(token, _TOKEN_RESTRICTED_SIDS)))
    groups = _token_groups(token)
    integrity = _token_integrity_sid(token)
    enabled_privileges = _enabled_privileges(token)
    app_container = bool(_token_uint32(token, _TOKEN_IS_APP_CONTAINER))
    app_container_sid = _token_app_container_sid(token)
    return WorkerTokenEvidence(
        worker_sid=worker_sid,
        boundary_sid=boundary_sid,
        user_sid=current_user_sid(),
        integrity_sid=integrity,
        restricted_sids=restricted,
        deny_only_group_sids=tuple(
            sorted(sid for sid, attributes in groups if attributes & _SE_GROUP_USE_FOR_DENY_ONLY)
        ),
        enabled_privileges=enabled_privileges,
        app_container=app_container,
        app_container_sid=app_container_sid,
        capability_sids=(),
    )


def _create_process_as_user(
    token: int,
    command: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    inherited_handles: tuple[int, ...],
    app_container_sid: ctypes.c_void_p,
) -> tuple[int, int, int]:
    attribute_size = ctypes.c_size_t()
    _KERNEL32.InitializeProcThreadAttributeList(
        None,
        2,
        0,
        ctypes.byref(attribute_size),
    )
    if ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
        _raise_windows(
            "WORKER_ATTRIBUTE_LIST_FAILED",
            "could not size the worker handle allowlist",
        )
    attribute_buffer = ctypes.create_string_buffer(attribute_size.value)
    attribute_list = ctypes.cast(attribute_buffer, ctypes.c_void_p)
    if not _KERNEL32.InitializeProcThreadAttributeList(
        attribute_list,
        2,
        0,
        ctypes.byref(attribute_size),
    ):
        _raise_windows(
            "WORKER_ATTRIBUTE_LIST_FAILED",
            "could not initialize the worker handle allowlist",
        )
    handle_array = (wintypes.HANDLE * len(inherited_handles))(*inherited_handles)
    security_capabilities = _SECURITY_CAPABILITIES(
        app_container_sid,
        None,
        0,
        0,
    )
    try:
        if not _KERNEL32.UpdateProcThreadAttribute(
            attribute_list,
            0,
            _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            ctypes.cast(handle_array, ctypes.c_void_p),
            ctypes.sizeof(handle_array),
            None,
            None,
        ):
            _raise_windows(
                "WORKER_HANDLE_ALLOWLIST_FAILED",
                "could not apply the exact inherited handle allowlist",
            )
        if not _KERNEL32.UpdateProcThreadAttribute(
            attribute_list,
            0,
            _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(security_capabilities),
            ctypes.sizeof(security_capabilities),
            None,
            None,
        ):
            _raise_windows(
                "WORKER_APPCONTAINER_ATTRIBUTE_FAILED",
                "could not apply the capability-free AppContainer boundary",
            )
        startup = _STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        startup.StartupInfo.hStdInput = wintypes.HANDLE(inherited_handles[0])
        startup.StartupInfo.hStdOutput = wintypes.HANDLE(inherited_handles[1])
        startup.StartupInfo.hStdError = wintypes.HANDLE(inherited_handles[1])
        startup.lpAttributeList = attribute_list
        information = _PROCESS_INFORMATION()
        command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(list(command)))
        environment = ctypes.create_unicode_buffer(_environment_block(env))
        if not _ADVAPI32.CreateProcessAsUserW(
            wintypes.HANDLE(token),
            None,
            command_line,
            None,
            None,
            True,
            _CREATE_SUSPENDED
            | _CREATE_NEW_PROCESS_GROUP
            | _CREATE_UNICODE_ENVIRONMENT
            | _CREATE_NO_WINDOW
            | _EXTENDED_STARTUPINFO_PRESENT,
            environment,
            str(Path(cwd).resolve()),
            ctypes.byref(startup.StartupInfo),
            ctypes.byref(information),
        ):
            _raise_windows(
                "WORKER_RESTRICTED_LAUNCH_FAILED",
                "could not launch the restricted worker process",
            )
        return (
            int(information.hProcess),
            int(information.hThread),
            int(information.dwProcessId),
        )
    finally:
        _KERNEL32.DeleteProcThreadAttributeList(attribute_list)


def _token_sid_list(token: int, information_class: int) -> list[str]:
    buffer = _token_buffer(token, information_class)
    count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
    offset = _TOKEN_GROUPS_STRUCT.Groups.offset
    array_type = _SID_AND_ATTRIBUTES * count
    entries = ctypes.cast(ctypes.addressof(buffer) + offset, ctypes.POINTER(array_type)).contents
    return [_sid_to_text(entries[index].Sid) for index in range(count)]


def _token_groups(token: int) -> list[tuple[str, int]]:
    buffer = _token_buffer(token, _TOKEN_GROUPS)
    count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
    offset = _TOKEN_GROUPS_STRUCT.Groups.offset
    array_type = _SID_AND_ATTRIBUTES * count
    entries = ctypes.cast(ctypes.addressof(buffer) + offset, ctypes.POINTER(array_type)).contents
    return [
        (_sid_to_text(entries[index].Sid), int(entries[index].Attributes)) for index in range(count)
    ]


def _token_integrity_sid(token: int) -> str:
    buffer = _token_buffer(token, _TOKEN_INTEGRITY_LEVEL)
    label = ctypes.cast(buffer, ctypes.POINTER(_TOKEN_MANDATORY_LABEL)).contents
    return _sid_to_text(label.Label.Sid)


def _token_app_container_sid(token: int) -> str:
    buffer = _token_buffer(token, _TOKEN_APPCONTAINER_SID)
    information = ctypes.cast(
        buffer,
        ctypes.POINTER(_TOKEN_APPCONTAINER_INFORMATION),
    ).contents
    if not information.TokenAppContainer:
        raise WorkerPrivilegeError(
            "WORKER_APPCONTAINER_TOKEN_MISSING",
            "launched worker token has no AppContainer SID",
        )
    return _sid_to_text(information.TokenAppContainer)


def _enabled_privileges(token: int) -> tuple[str, ...]:
    buffer = _token_buffer(token, _TOKEN_PRIVILEGES)
    count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
    offset = _TOKEN_PRIVILEGES_STRUCT.Privileges.offset
    array_type = _LUID_AND_ATTRIBUTES * count
    entries = ctypes.cast(ctypes.addressof(buffer) + offset, ctypes.POINTER(array_type)).contents
    return tuple(
        sorted(
            _privilege_name(entries[index].Luid)
            for index in range(count)
            if entries[index].Attributes & 0x2
        )
    )


def _privilege_name(luid: _LUID) -> str:
    size = wintypes.DWORD()
    _ADVAPI32.LookupPrivilegeNameW(None, ctypes.byref(luid), None, ctypes.byref(size))
    if not size.value or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
        _raise_windows(
            "WORKER_TOKEN_QUERY_FAILED",
            "could not size worker privilege name",
        )
    buffer = ctypes.create_unicode_buffer(size.value + 1)
    if not _ADVAPI32.LookupPrivilegeNameW(
        None,
        ctypes.byref(luid),
        buffer,
        ctypes.byref(size),
    ):
        _raise_windows(
            "WORKER_TOKEN_QUERY_FAILED",
            "could not query worker privilege name",
        )
    return buffer.value


def _token_uint32(token: int, information_class: int) -> int:
    buffer = _token_buffer(token, information_class)
    return int(ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value)


def _open_token_for_query(process_handle: int) -> int:
    token = wintypes.HANDLE()
    if not _ADVAPI32.OpenProcessToken(
        wintypes.HANDLE(process_handle),
        _TOKEN_QUERY,
        ctypes.byref(token),
    ):
        _raise_windows(
            "WORKER_PROCESS_TOKEN_QUERY_FAILED",
            "could not open launched worker token for verification",
        )
    return int(token.value)


def _token_buffer(token: int, information_class: int) -> ctypes.Array[ctypes.c_char]:
    required = wintypes.DWORD()
    _ADVAPI32.GetTokenInformation(
        wintypes.HANDLE(token),
        information_class,
        None,
        0,
        ctypes.byref(required),
    )
    if not required.value or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
        _raise_windows("WORKER_TOKEN_QUERY_FAILED", "could not size worker token evidence")
    buffer = ctypes.create_string_buffer(required.value)
    if not _ADVAPI32.GetTokenInformation(
        wintypes.HANDLE(token),
        information_class,
        buffer,
        required,
        ctypes.byref(required),
    ):
        _raise_windows("WORKER_TOKEN_QUERY_FAILED", "could not query worker token evidence")
    return buffer


def _sid_from_text(value: str) -> ctypes.c_void_p:
    pointer = ctypes.c_void_p()
    if not _ADVAPI32.ConvertStringSidToSidW(value, ctypes.byref(pointer)):
        _raise_windows("WORKER_SID_INVALID", "could not parse worker security SID")
    return pointer


def _sid_to_text(sid: object) -> str:
    pointer = wintypes.LPWSTR()
    if not _ADVAPI32.ConvertSidToStringSidW(sid, ctypes.byref(pointer)):
        _raise_windows("WORKER_SID_FORMAT_FAILED", "could not format worker security SID")
    try:
        return pointer.value
    finally:
        _LOCAL_FREE(pointer)


def _new_worker_sid() -> str:
    values = [secrets.randbits(32) or 1 for _ in range(4)]
    return "S-1-5-21-" + "-".join(str(value) for value in values)


def _handle_allowlist_hash(handles: tuple[int, ...], kinds: tuple[str, ...]) -> str:
    value = {
        "handle_count": len(handles),
        "handle_kinds": list(kinds),
        "handles": list(handles),
        "schema_version": "worker-handle-allowlist/v1",
    }
    content = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(content).hexdigest()


def _environment_block(environment: Mapping[str, str]) -> str:
    if not isinstance(environment, Mapping):
        raise TypeError("environment must be a mapping")
    values = []
    for name, value in sorted(environment.items(), key=lambda item: item[0].casefold()):
        if (
            not isinstance(name, str)
            or not name
            or "=" in name
            or "\0" in name
            or not isinstance(value, str)
            or "\0" in value
        ):
            raise WorkerPrivilegeError(
                "WORKER_ENVIRONMENT_INVALID",
                "worker environment contains an invalid name or value",
            )
        values.append(f"{name}={value}")
    return "\0".join(values) + "\0\0"


def _validate_command(command: Sequence[str]) -> None:
    if (
        isinstance(command, str | bytes)
        or not command
        or any(not isinstance(item, str) or not item for item in command)
    ):
        raise WorkerPrivilegeError(
            "WORKER_COMMAND_INVALID",
            "restricted worker command must contain non-empty strings",
        )


def _validate_handles(values: Sequence[int]) -> tuple[int, ...]:
    if isinstance(values, bytes | str):
        raise TypeError("inherited_handles must be a sequence of integers")
    handles = tuple(values)
    if (
        len(handles) not in {2, 3}
        or len(set(handles)) != len(handles)
        or any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in handles
        )
    ):
        raise WorkerPrivilegeError(
            "WORKER_HANDLE_ALLOWLIST_INVALID",
            "worker inherited handle allowlist must contain two or three unique handles",
        )
    return handles


def _close_handle(handle: int) -> None:
    if handle:
        _KERNEL32.CloseHandle(wintypes.HANDLE(handle))


def _require_windows() -> None:
    if os.name != "nt":
        raise WorkerPrivilegeError(
            "WORKER_RESTRICTED_TOKEN_UNAVAILABLE",
            "restricted worker tokens require Windows",
        )


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.encode()) > 4096:
        raise ValueError(f"{label} is invalid")
    return value


def _sid_text(value: object, label: str) -> str:
    text = _text(value, label)
    parts = text.split("-")
    if len(parts) < 4 or parts[0] != "S" or any(not part.isdigit() for part in parts[1:]):
        raise ValueError(f"{label} must be a SID")
    return text


def _sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_BYTES
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


if os.name == "nt":
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ADVAPI32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _USERENV = ctypes.WinDLL("userenv", use_last_error=True)
    _LOCAL_FREE = _KERNEL32.LocalFree

    class _LUID(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("LowPart", wintypes.DWORD),
            ("HighPart", wintypes.LONG),
        ]

    class _LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("Luid", _LUID),
            ("Attributes", wintypes.DWORD),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    class _TOKEN_GROUPS_STRUCT(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("GroupCount", wintypes.DWORD),
            ("Groups", _SID_AND_ATTRIBUTES * 1),
        ]

    class _TOKEN_PRIVILEGES_STRUCT(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("PrivilegeCount", wintypes.DWORD),
            ("Privileges", _LUID_AND_ATTRIBUTES * 1),
        ]

    class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [("Label", _SID_AND_ATTRIBUTES)]

    class _TOKEN_APPCONTAINER_INFORMATION(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [("TokenAppContainer", ctypes.c_void_p)]

    class _SECURITY_CAPABILITIES(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("AppContainerSid", ctypes.c_void_p),
            ("Capabilities", ctypes.POINTER(_SID_AND_ATTRIBUTES)),
            ("CapabilityCount", wintypes.DWORD),
            ("Reserved", wintypes.DWORD),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_: ClassVar[list[tuple[str, object]]] = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _KERNEL32.GetCurrentProcess.restype = wintypes.HANDLE
    _KERNEL32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _KERNEL32.TerminateProcess.restype = wintypes.BOOL
    _KERNEL32.LocalFree.argtypes = (ctypes.c_void_p,)
    _KERNEL32.LocalFree.restype = ctypes.c_void_p
    _KERNEL32.InitializeProcThreadAttributeList.argtypes = (
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    )
    _KERNEL32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _KERNEL32.UpdateProcThreadAttribute.argtypes = (
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    _KERNEL32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _KERNEL32.DeleteProcThreadAttributeList.argtypes = (ctypes.c_void_p,)
    _ADVAPI32.OpenProcessToken.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    )
    _ADVAPI32.OpenProcessToken.restype = wintypes.BOOL
    _ADVAPI32.CreateRestrictedToken.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_SID_AND_ATTRIBUTES),
        ctypes.POINTER(wintypes.HANDLE),
    )
    _ADVAPI32.CreateRestrictedToken.restype = wintypes.BOOL
    _ADVAPI32.SetTokenInformation.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    _ADVAPI32.SetTokenInformation.restype = wintypes.BOOL
    _ADVAPI32.GetTokenInformation.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    _ADVAPI32.GetTokenInformation.restype = wintypes.BOOL
    _ADVAPI32.ConvertStringSidToSidW.argtypes = (
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    )
    _ADVAPI32.ConvertStringSidToSidW.restype = wintypes.BOOL
    _ADVAPI32.ConvertSidToStringSidW.argtypes = (
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    )
    _ADVAPI32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _ADVAPI32.GetLengthSid.argtypes = (ctypes.c_void_p,)
    _ADVAPI32.GetLengthSid.restype = wintypes.DWORD
    _ADVAPI32.LookupPrivilegeNameW.argtypes = (
        wintypes.LPCWSTR,
        ctypes.POINTER(_LUID),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    _ADVAPI32.LookupPrivilegeNameW.restype = wintypes.BOOL
    _ADVAPI32.FreeSid.argtypes = (ctypes.c_void_p,)
    _ADVAPI32.FreeSid.restype = ctypes.c_void_p
    _ADVAPI32.CreateProcessAsUserW.argtypes = (
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    )
    _ADVAPI32.CreateProcessAsUserW.restype = wintypes.BOOL
    _USERENV.CreateAppContainerProfile.argtypes = (
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.POINTER(_SID_AND_ATTRIBUTES),
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    )
    _USERENV.CreateAppContainerProfile.restype = ctypes.c_long
    _USERENV.DeriveAppContainerSidFromAppContainerName.argtypes = (
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    )
    _USERENV.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    _USERENV.DeleteAppContainerProfile.argtypes = (wintypes.LPCWSTR,)
    _USERENV.DeleteAppContainerProfile.restype = ctypes.c_long


def _raise_windows(code: str, message: str) -> None:
    error = ctypes.get_last_error()
    raise WorkerPrivilegeError(code, f"{message} (Windows error {error})", windows_error=error)
