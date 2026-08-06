"""Windows-safe root jail shared by bounded file-transfer servers."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import BinaryIO

_DRIVE = re.compile(r"^[A-Za-z]:")
_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_REPARSE_ATTRIBUTE = 0x00000400


class FileTransferPathError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def resolve_ftp_path(root: Path, cwd: tuple[str, ...], requested: str) -> tuple[Path, str]:
    """Resolve an FTP virtual path and reject Windows namespace ambiguities."""

    if not requested or "\x00" in requested or "\r" in requested or "\n" in requested:
        raise FileTransferPathError(
            "ftp_path_syntax", "path is empty or contains a control character"
        )
    normalized = requested.replace("\\", "/")
    lowered = normalized.lower()
    if normalized.startswith("//") or lowered.startswith("//?/") or lowered.startswith("//./"):
        raise FileTransferPathError("ftp_path_namespace", "UNC and device paths are forbidden")
    if _DRIVE.match(normalized):
        raise FileTransferPathError("ftp_path_namespace", "drive-qualified paths are forbidden")
    absolute_virtual = normalized.startswith("/")
    parts = [] if absolute_virtual else list(cwd)
    for segment in normalized.split("/"):
        if not segment or segment == ".":
            continue
        if segment == "..":
            if not parts:
                raise FileTransferPathError("ftp_path_escape", "path escapes the user root")
            parts.pop()
            continue
        _validate_segment(segment)
        parts.append(segment)
    resolved_root = Path(root).resolve(strict=True)
    _reject_reparse_chain(resolved_root, resolved_root)
    candidate = resolved_root.joinpath(*parts)
    canonical = candidate.resolve(strict=False)
    _require_beneath(canonical, resolved_root)
    _reject_reparse_chain(candidate, resolved_root)
    virtual = "/" + "/".join(parts)
    return canonical, virtual


def verify_open_handle(file: BinaryIO, root: Path) -> Path:
    """Resolve an opened handle and prove the final target remains under root."""

    resolved_root = Path(root).resolve(strict=True)
    descriptor = file.fileno()
    if os.name == "nt":
        final = _windows_final_path(descriptor)
    else:
        link = Path(f"/proc/self/fd/{descriptor}")
        final = (
            Path(os.readlink(link)).resolve(strict=True)
            if link.exists()
            else Path(file.name).resolve(strict=True)
        )
    _require_beneath(final, resolved_root)
    _reject_reparse_chain(final, resolved_root)
    return final


def verify_existing_path(path: Path, root: Path, *, directory: bool) -> Path:
    """Open an existing file/directory and verify its handle-derived final path."""

    if not directory:
        with Path(path).open("rb") as opened:
            return verify_open_handle(opened, root)
    if os.name == "nt":
        final = _windows_directory_final_path(Path(path))
    else:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        descriptor = os.open(path, flags)
        try:
            final = Path(os.readlink(f"/proc/self/fd/{descriptor}")).resolve(strict=True)
        finally:
            os.close(descriptor)
    resolved_root = Path(root).resolve(strict=True)
    _require_beneath(final, resolved_root)
    _reject_reparse_chain(final, resolved_root)
    return final


def secure_root_usage(root: Path, *, max_entries: int = 100_000) -> int:
    """Count regular-file bytes without following links or reparse points."""

    resolved_root = Path(root).resolve(strict=True)
    total = 0
    entries = 0
    stack = [resolved_root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as iterator:
            for entry in iterator:
                entries += 1
                if entries > max_entries:
                    raise FileTransferPathError(
                        "ftp_quota_scan_limit", "root entry scan limit exceeded"
                    )
                path = Path(entry.path)
                if entry.is_symlink() or _has_reparse_attribute(path):
                    raise FileTransferPathError(
                        "ftp_path_reparse", "root contains a link or reparse point"
                    )
                if entry.is_dir(follow_symlinks=False):
                    stack.append(path)
                elif entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
    return total


def _validate_segment(segment: str) -> None:
    if segment.endswith((".", " ")):
        raise FileTransferPathError("ftp_path_trailing", "trailing dot or space is forbidden")
    if ":" in segment:
        raise FileTransferPathError("ftp_path_ads", "alternate data streams are forbidden")
    if any(ord(character) < 32 for character in segment):
        raise FileTransferPathError("ftp_path_syntax", "control characters are forbidden")
    stem = segment.split(".", 1)[0].upper()
    if stem in _RESERVED:
        raise FileTransferPathError("ftp_path_reserved", "reserved Windows name is forbidden")


def _require_beneath(candidate: Path, root: Path) -> None:
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise FileTransferPathError(
            "ftp_path_escape", "resolved path is outside the user root"
        ) from exc


def _reject_reparse_chain(candidate: Path, root: Path) -> None:
    current = candidate
    existing: list[Path] = []
    while True:
        if current.exists() or current.is_symlink():
            existing.append(current)
        if current == root:
            break
        if current.parent == current:
            raise FileTransferPathError("ftp_path_escape", "path ancestry does not reach user root")
        current = current.parent
    for path in existing:
        if path.is_symlink() or _has_reparse_attribute(path):
            raise FileTransferPathError(
                "ftp_path_reparse", "links, junctions, and reparse points are forbidden"
            )


def _has_reparse_attribute(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError as exc:
        raise FileTransferPathError(
            "ftp_path_stat", "path metadata could not be inspected"
        ) from exc
    return bool(attributes & _REPARSE_ATTRIBUTE)


def _windows_final_path(descriptor: int) -> Path:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    handle = msvcrt.get_osfhandle(descriptor)
    return _windows_final_path_from_handle(handle, ctypes=ctypes, wintypes=wintypes)


def _windows_directory_final_path(path: Path) -> Path:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(path),
        0x0080,
        0x00000001 | 0x00000002 | 0x00000004,
        None,
        3,
        0x02000000,
        None,
    )
    invalid = wintypes.HANDLE(-1).value
    if handle == invalid:
        raise FileTransferPathError("ftp_path_handle", "directory handle could not be opened")
    try:
        return _windows_final_path_from_handle(handle, ctypes=ctypes, wintypes=wintypes)
    finally:
        kernel32.CloseHandle(handle)


def _windows_final_path_from_handle(handle: int, *, ctypes: object, wintypes: object) -> Path:
    function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    function.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    function.restype = wintypes.DWORD
    size = function(handle, None, 0, 0)
    if size == 0:
        raise FileTransferPathError("ftp_path_handle", "opened handle final path query failed")
    buffer = ctypes.create_unicode_buffer(size + 1)
    written = function(handle, buffer, len(buffer), 0)
    if written == 0 or written >= len(buffer):
        raise FileTransferPathError("ftp_path_handle", "opened handle final path query failed")
    value = buffer.value
    if value.startswith("\\\\?\\UNC\\"):
        value = "\\\\" + value[8:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]
    return Path(value).resolve(strict=True)
