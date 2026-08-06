"""Fail-closed Windows policy for writable product workspaces."""

from __future__ import annotations

import ctypes
import ntpath
import os
import sys
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

try:
    import winreg
except ImportError:  # pragma: no cover - the product runtime is Windows-only
    winreg = None

DRIVE_FIXED = 3
DRIVE_REMOTE = 4

FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_PINNED = 0x00080000
FILE_ATTRIBUTE_UNPINNED = 0x00100000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
FILE_READ_ONLY_VOLUME = 0x00080000
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

_SYNC_OR_REPARSE_ATTRIBUTES = (
    FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_PINNED
    | FILE_ATTRIBUTE_UNPINNED
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
_SUPPORTED_FILESYSTEMS = frozenset({"NTFS", "REFS"})
_FOLDERID_DOCUMENTS = UUID("fdd39ad0-238f-46af-adb4-6c85480369c7")


class WorkspaceLocalityError(RuntimeError):
    """Stable, path-safe failure raised before a writable workspace is opened."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class WorkspacePathAttributes:
    path: Path
    value: int


@dataclass(frozen=True, slots=True)
class WorkspaceInspection:
    path: Path
    exists: bool
    is_directory: bool
    volume_root: str
    drive_type: int
    filesystem_name: str
    filesystem_flags: int
    volume_serial: int
    path_attributes: tuple[WorkspacePathAttributes, ...]
    documents_path: Path | None
    documents_redirected: bool | None
    sync_roots: tuple[Path, ...]


class WorkspaceProbe(Protocol):
    def inspect(self, path: Path) -> WorkspaceInspection: ...


class _Guid(ctypes.Structure):
    _fields_ = (
        ("data1", wintypes.DWORD),
        ("data2", wintypes.WORD),
        ("data3", wintypes.WORD),
        ("data4", ctypes.c_ubyte * 8),
    )


class WindowsWorkspaceProbe:
    """Read workspace locality from Win32 volume, shell and file metadata APIs."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise WorkspaceLocalityError(
                "WORKSPACE_PLATFORM_UNSUPPORTED",
                "writable workspaces require Windows",
            )
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        self._ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        self._bind_functions()

    def inspect(self, path: Path) -> WorkspaceInspection:
        normalized = _absolute_local_path(path)
        volume_root = self._volume_root(normalized)
        drive_type = int(self._kernel32.GetDriveTypeW(volume_root))
        filesystem_name, filesystem_flags, volume_serial = self._volume_information(volume_root)
        attributes = self._ancestor_attributes(normalized, volume_root)
        candidate_attributes = next(
            (item.value for item in attributes if _same_path(item.path, normalized)),
            None,
        )
        documents_path = self._known_documents_path()
        documents_redirected = self._documents_redirected(documents_path)
        return WorkspaceInspection(
            path=normalized,
            exists=candidate_attributes is not None,
            is_directory=bool(
                candidate_attributes is not None and candidate_attributes & FILE_ATTRIBUTE_DIRECTORY
            ),
            volume_root=volume_root,
            drive_type=drive_type,
            filesystem_name=filesystem_name,
            filesystem_flags=filesystem_flags,
            volume_serial=volume_serial,
            path_attributes=attributes,
            documents_path=documents_path,
            documents_redirected=documents_redirected,
            sync_roots=self._sync_roots(),
        )

    def _bind_functions(self) -> None:
        self._kernel32.GetVolumePathNameW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
        )
        self._kernel32.GetVolumePathNameW.restype = wintypes.BOOL
        self._kernel32.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
        self._kernel32.GetDriveTypeW.restype = wintypes.UINT
        self._kernel32.GetVolumeInformationW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        )
        self._kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        self._kernel32.GetFileAttributesW.argtypes = (wintypes.LPCWSTR,)
        self._kernel32.GetFileAttributesW.restype = wintypes.DWORD
        self._shell32.SHGetKnownFolderPath.argtypes = (
            ctypes.POINTER(_Guid),
            wintypes.DWORD,
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_void_p),
        )
        self._shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        self._ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
        self._ole32.CoTaskMemFree.restype = None

    def _volume_root(self, path: Path) -> str:
        buffer = ctypes.create_unicode_buffer(32768)
        if not self._kernel32.GetVolumePathNameW(str(path), buffer, len(buffer)):
            _raise_win32("WORKSPACE_VOLUME_PROBE_FAILED", "workspace volume is unavailable")
        root = buffer.value
        if not root:
            raise WorkspaceLocalityError(
                "WORKSPACE_VOLUME_PROBE_FAILED",
                "workspace volume could not be determined",
            )
        return root if root.endswith("\\") else f"{root}\\"

    def _volume_information(self, root: str) -> tuple[str, int, int]:
        filesystem = ctypes.create_unicode_buffer(261)
        serial = wintypes.DWORD()
        maximum_component = wintypes.DWORD()
        flags = wintypes.DWORD()
        if not self._kernel32.GetVolumeInformationW(
            root,
            None,
            0,
            ctypes.byref(serial),
            ctypes.byref(maximum_component),
            ctypes.byref(flags),
            filesystem,
            len(filesystem),
        ):
            _raise_win32(
                "WORKSPACE_FILESYSTEM_PROBE_FAILED",
                "workspace filesystem could not be determined",
            )
        return filesystem.value.upper(), int(flags.value), int(serial.value)

    def _ancestor_attributes(
        self,
        candidate: Path,
        volume_root: str,
    ) -> tuple[WorkspacePathAttributes, ...]:
        results: list[WorkspacePathAttributes] = []
        cursor = candidate
        volume = Path(volume_root)
        while True:
            value = int(self._kernel32.GetFileAttributesW(str(cursor)))
            if value != INVALID_FILE_ATTRIBUTES:
                results.append(WorkspacePathAttributes(cursor, value))
            else:
                error = ctypes.get_last_error()
                if error not in {2, 3}:
                    raise WorkspaceLocalityError(
                        "WORKSPACE_ATTRIBUTE_PROBE_FAILED",
                        f"workspace path attributes are unavailable (Windows error {error})",
                    )
            if _same_path(cursor, volume) or cursor.parent == cursor:
                break
            cursor = cursor.parent
        if not results:
            raise WorkspaceLocalityError(
                "WORKSPACE_ATTRIBUTE_PROBE_FAILED",
                "workspace path and its volume have no readable attributes",
            )
        return tuple(results)

    def _known_documents_path(self) -> Path | None:
        identifier = _Guid.from_buffer_copy(_FOLDERID_DOCUMENTS.bytes_le)
        pointer = ctypes.c_void_p()
        result = int(
            self._shell32.SHGetKnownFolderPath(
                ctypes.byref(identifier),
                0,
                None,
                ctypes.byref(pointer),
            )
        )
        if result < 0:
            raise WorkspaceLocalityError(
                "WORKSPACE_DOCUMENTS_PROBE_FAILED",
                f"Documents Known Folder is unavailable (HRESULT 0x{result & 0xFFFFFFFF:08x})",
            )
        try:
            value = ctypes.wstring_at(pointer.value) if pointer.value else ""
        finally:
            if pointer.value:
                self._ole32.CoTaskMemFree(pointer)
        return Path(value) if value else None

    @staticmethod
    def _documents_redirected(documents_path: Path | None) -> bool | None:
        if documents_path is None:
            return None
        user_profile = os.environ.get("USERPROFILE")
        if not user_profile:
            return None
        return not _same_path(documents_path, Path(user_profile) / "Documents")

    @staticmethod
    def _sync_roots() -> tuple[Path, ...]:
        roots: set[str] = set()
        for name in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            value = os.environ.get(name)
            if value and ntpath.isabs(value):
                roots.add(ntpath.normpath(value))
        if winreg is not None:
            roots.update(_one_drive_registry_roots())
        return tuple(Path(value) for value in sorted(roots, key=ntpath.normcase))


def validate_local_workspace(
    path: Path | str,
    *,
    allow_missing: bool = False,
    probe: WorkspaceProbe | None = None,
) -> WorkspaceInspection:
    """Validate one workspace without creating, opening or writing any product file."""

    candidate = _absolute_local_path(Path(path))
    inspection = (probe or WindowsWorkspaceProbe()).inspect(candidate)
    _evaluate_inspection(inspection, allow_missing=allow_missing)
    return inspection


def ensure_local_workspace(
    path: Path | str,
    *,
    create: bool = False,
    probe: WorkspaceProbe | None = None,
    directory_creator: Callable[[Path], None] | None = None,
) -> WorkspaceInspection:
    """Validate and optionally create a workspace, then revalidate its actual metadata."""

    selected_probe = probe or WindowsWorkspaceProbe()
    initial = validate_local_workspace(path, allow_missing=create, probe=selected_probe)
    if initial.exists or not create:
        return initial
    creator = directory_creator or _create_directory_tree
    creator(initial.path)
    final = validate_local_workspace(initial.path, probe=selected_probe)
    if not final.exists or not final.is_directory:
        raise WorkspaceLocalityError(
            "WORKSPACE_CREATE_REVALIDATION_FAILED",
            "created workspace did not pass final locality validation",
        )
    return final


def default_workspace_root(*, company: str = "Company") -> Path:
    """Return the specified local-app-data default without creating it."""

    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data or not ntpath.isabs(local_app_data):
        raise WorkspaceLocalityError(
            "WORKSPACE_DEFAULT_ROOT_UNAVAILABLE",
            "LOCALAPPDATA is unavailable",
        )
    if not company or company in {".", ".."} or any(mark in company for mark in "/\\"):
        raise ValueError("company must be one path component")
    return Path(local_app_data) / company / "NetVerifyStudio" / "Workspaces"


def _evaluate_inspection(inspection: WorkspaceInspection, *, allow_missing: bool) -> None:
    if inspection.drive_type != DRIVE_FIXED:
        code = (
            "WORKSPACE_REMOTE_DRIVE_FORBIDDEN"
            if inspection.drive_type == DRIVE_REMOTE
            else "WORKSPACE_DRIVE_NOT_FIXED"
        )
        raise WorkspaceLocalityError(code, "workspace must be on a local fixed drive")
    if inspection.filesystem_name.upper() not in _SUPPORTED_FILESYSTEMS:
        raise WorkspaceLocalityError(
            "WORKSPACE_FILESYSTEM_UNSUPPORTED",
            "workspace filesystem must be NTFS or ReFS",
        )
    if inspection.filesystem_flags & FILE_READ_ONLY_VOLUME:
        raise WorkspaceLocalityError(
            "WORKSPACE_VOLUME_READ_ONLY",
            "workspace volume is read-only",
        )
    if not inspection.exists and not allow_missing:
        raise WorkspaceLocalityError(
            "WORKSPACE_PATH_MISSING",
            "workspace directory does not exist",
        )
    if inspection.exists and not inspection.is_directory:
        raise WorkspaceLocalityError(
            "WORKSPACE_NOT_DIRECTORY",
            "workspace path is not a directory",
        )
    if any(item.value & _SYNC_OR_REPARSE_ATTRIBUTES for item in inspection.path_attributes):
        raise WorkspaceLocalityError(
            "WORKSPACE_REPARSE_OR_SYNC_FORBIDDEN",
            "workspace path has reparse, offline or sync-managed attributes",
        )
    if any(_contains(root, inspection.path) for root in inspection.sync_roots):
        raise WorkspaceLocalityError(
            "WORKSPACE_SYNC_ROOT_FORBIDDEN",
            "workspace path is inside a registered sync root",
        )
    if inspection.documents_path is not None and _contains(
        inspection.documents_path,
        inspection.path,
    ):
        if inspection.documents_redirected is None:
            raise WorkspaceLocalityError(
                "WORKSPACE_DOCUMENTS_STATUS_UNKNOWN",
                "Documents redirection state could not be determined",
            )
        if inspection.documents_redirected:
            raise WorkspaceLocalityError(
                "WORKSPACE_REDIRECTED_DOCUMENTS_FORBIDDEN",
                "redirected Documents cannot contain a writable workspace",
            )


def _absolute_local_path(path: Path) -> Path:
    raw = os.fspath(path)
    if not raw or "\x00" in raw or not ntpath.isabs(raw):
        raise WorkspaceLocalityError(
            "WORKSPACE_PATH_INVALID",
            "workspace path must be an absolute Windows path",
        )
    normalized = ntpath.normpath(raw)
    lowered = normalized.casefold()
    if normalized.startswith("\\\\") or lowered.startswith(("\\\\?\\", "\\\\.\\")):
        raise WorkspaceLocalityError(
            "WORKSPACE_UNC_OR_DEVICE_PATH_FORBIDDEN",
            "UNC and device namespace workspace paths are forbidden",
        )
    return Path(normalized)


def _contains(root: Path, candidate: Path) -> bool:
    normalized_root = ntpath.normcase(ntpath.normpath(os.fspath(root)))
    normalized_candidate = ntpath.normcase(ntpath.normpath(os.fspath(candidate)))
    try:
        return ntpath.commonpath((normalized_root, normalized_candidate)) == normalized_root
    except ValueError:
        return False


def _same_path(left: Path, right: Path) -> bool:
    return ntpath.normcase(ntpath.normpath(os.fspath(left))) == ntpath.normcase(
        ntpath.normpath(os.fspath(right))
    )


def _raise_win32(code: str, message: str) -> None:
    error = ctypes.get_last_error()
    raise WorkspaceLocalityError(code, f"{message} (Windows error {error})")


def _one_drive_registry_roots() -> set[str]:
    if winreg is None:  # pragma: no cover - guarded by the caller
        return set()
    roots: set[str] = set()
    accounts_path = r"Software\Microsoft\OneDrive\Accounts"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, accounts_path) as accounts:
            index = 0
            while True:
                try:
                    account_name = winreg.EnumKey(accounts, index)
                except OSError as cause:
                    if getattr(cause, "winerror", None) == 259:
                        break
                    raise WorkspaceLocalityError(
                        "WORKSPACE_SYNC_ROOT_PROBE_FAILED",
                        "OneDrive account registry enumeration failed",
                    ) from cause
                index += 1
                try:
                    with winreg.OpenKey(accounts, account_name) as account:
                        value, _ = winreg.QueryValueEx(account, "UserFolder")
                except FileNotFoundError:
                    continue
                except OSError as cause:
                    raise WorkspaceLocalityError(
                        "WORKSPACE_SYNC_ROOT_PROBE_FAILED",
                        "OneDrive sync root registry query failed",
                    ) from cause
                if isinstance(value, str) and ntpath.isabs(value):
                    roots.add(ntpath.normpath(value))
    except FileNotFoundError:
        return roots
    except WorkspaceLocalityError:
        raise
    except OSError as cause:
        raise WorkspaceLocalityError(
            "WORKSPACE_SYNC_ROOT_PROBE_FAILED",
            "OneDrive account registry is unavailable",
        ) from cause
    return roots


def _create_directory_tree(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=False)
