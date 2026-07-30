"""Windows DPAPI CurrentUser wrapping for project data keys."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import os
import secrets
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, ClassVar

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_AES_256_KEY_BYTES = 32


class DpapiError(RuntimeError):
    """Windows DPAPI operation failed."""


class DpapiUnavailableError(DpapiError):
    """DPAPI is unavailable on the current platform."""


class DpapiContextMismatch(DpapiError):
    """The supplied project context does not match the wrapped key."""


class _DataBlob(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("cb_data", wintypes.DWORD),
        ("pb_data", ctypes.POINTER(ctypes.c_ubyte)),
    ]


@dataclass(frozen=True, slots=True)
class WrappedDataKey:
    """A DPAPI-protected data key and its non-secret context binding."""

    scope: str
    protected_key_b64: str
    context_sha256: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "context_sha256": self.context_sha256,
            "description": self.description,
            "protected_key_b64": self.protected_key_b64,
            "scope": self.scope,
        }


def _require_windows() -> None:
    if os.name != "nt":
        raise DpapiUnavailableError("DPAPI CurrentUser is only available on Windows")


def _make_blob(data: bytes) -> tuple[_DataBlob, Any]:
    if not data:
        return _DataBlob(0, None), None
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    return _DataBlob(len(data), pointer), buffer


def _win_error(operation: str) -> DpapiError:
    code = ctypes.get_last_error()
    return DpapiError(f"{operation} failed with Windows error {code}")


def _protect_current_user(
    plaintext: bytes,
    *,
    entropy: bytes,
    description: str,
) -> bytes:
    _require_windows()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    input_blob, input_buffer = _make_blob(plaintext)
    entropy_blob, entropy_buffer = _make_blob(entropy)
    output_blob = _DataBlob()
    _ = (input_buffer, entropy_buffer)

    if not crypt32.CryptProtectData(
        ctypes.byref(input_blob),
        description,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    ):
        raise _win_error("CryptProtectData")

    try:
        return ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
    finally:
        kernel32.LocalFree(output_blob.pb_data)


def _unprotect_current_user(ciphertext: bytes, *, entropy: bytes) -> bytes:
    _require_windows()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    input_blob, input_buffer = _make_blob(ciphertext)
    entropy_blob, entropy_buffer = _make_blob(entropy)
    output_blob = _DataBlob()
    _ = (input_buffer, entropy_buffer)

    if not crypt32.CryptUnprotectData(
        ctypes.byref(input_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    ):
        raise _win_error("CryptUnprotectData")

    try:
        return ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
    finally:
        kernel32.LocalFree(output_blob.pb_data)


def wrap_data_key_current_user(
    data_key: bytes,
    *,
    context: bytes,
    description: str = "NetVerify Studio project data key",
) -> WrappedDataKey:
    """Protect one AES-256 data key for the logged-in Windows user."""

    if len(data_key) != _AES_256_KEY_BYTES:
        raise ValueError("data_key must be exactly 32 bytes")
    if not context:
        raise ValueError("DPAPI context cannot be empty")

    protected = _protect_current_user(
        data_key,
        entropy=context,
        description=description,
    )
    return WrappedDataKey(
        scope="CurrentUser",
        protected_key_b64=base64.b64encode(protected).decode("ascii"),
        context_sha256=hashlib.sha256(context).hexdigest(),
        description=description,
    )


def unwrap_data_key_current_user(
    wrapped: WrappedDataKey,
    *,
    context: bytes,
) -> bytes:
    """Unwrap a data key only under the same Windows user and context."""

    if wrapped.scope != "CurrentUser":
        raise DpapiError(f"unsupported DPAPI scope: {wrapped.scope}")
    if not secrets.compare_digest(
        wrapped.context_sha256,
        hashlib.sha256(context).hexdigest(),
    ):
        raise DpapiContextMismatch("DPAPI context hash does not match")
    try:
        protected = base64.b64decode(wrapped.protected_key_b64, validate=True)
    except (TypeError, ValueError) as exc:
        raise DpapiError("invalid DPAPI protected key encoding") from exc

    data_key = _unprotect_current_user(protected, entropy=context)
    if len(data_key) != _AES_256_KEY_BYTES:
        raise DpapiError("unwrapped data key has an invalid length")
    return data_key
