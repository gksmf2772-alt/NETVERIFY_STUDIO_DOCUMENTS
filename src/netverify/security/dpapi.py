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
_CRYPTPROTECT_LOCAL_MACHINE = 0x04
_AES_256_KEY_BYTES = 32
_MAX_PROTECTED_SECRET_BYTES = 1024 * 1024
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_ERROR_NO_TOKEN = 1008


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


class _SidAndAttributes(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("sid", ctypes.c_void_p),
        ("attributes", wintypes.DWORD),
    ]


class _TokenUser(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [("user", _SidAndAttributes)]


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


@dataclass(frozen=True, slots=True)
class WrappedSecret:
    """A non-empty secret protected by Windows DPAPI."""

    scope: str
    protected_value_b64: str
    context_sha256: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "context_sha256": self.context_sha256,
            "description": self.description,
            "protected_value_b64": self.protected_value_b64,
            "scope": self.scope,
        }


def _require_windows() -> None:
    if os.name != "nt":
        raise DpapiUnavailableError("Windows DPAPI is only available on Windows")


def _make_blob(data: bytes) -> tuple[_DataBlob, Any]:
    if not data:
        return _DataBlob(0, None), None
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    return _DataBlob(len(data), pointer), buffer


def _win_error(operation: str) -> DpapiError:
    code = ctypes.get_last_error()
    return DpapiError(f"{operation} failed with Windows error {code}")


def _protect_dpapi(
    plaintext: bytes,
    *,
    entropy: bytes,
    description: str,
    flags: int,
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
        flags,
        ctypes.byref(output_blob),
    ):
        raise _win_error("CryptProtectData")

    try:
        return ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
    finally:
        kernel32.LocalFree(output_blob.pb_data)


def _unprotect_dpapi(ciphertext: bytes, *, entropy: bytes) -> bytes:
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


def current_user_sid() -> str:
    """Return the effective Windows user SID, including thread impersonation."""

    _require_windows()
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    token = wintypes.HANDLE()
    advapi32.OpenThreadToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.BOOL,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenThreadToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.GetCurrentThread.restype = wintypes.HANDLE
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    if not advapi32.OpenThreadToken(
        kernel32.GetCurrentThread(),
        _TOKEN_QUERY,
        True,
        ctypes.byref(token),
    ):
        if ctypes.get_last_error() != _ERROR_NO_TOKEN or not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            _TOKEN_QUERY,
            ctypes.byref(token),
        ):
            raise _win_error("Open effective user token")

    try:
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(
            token,
            _TOKEN_USER,
            None,
            0,
            ctypes.byref(required),
        )
        if required.value == 0:
            raise _win_error("GetTokenInformation size")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token,
            _TOKEN_USER,
            buffer,
            required,
            ctypes.byref(required),
        ):
            raise _win_error("GetTokenInformation")
        token_user = ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(
            token_user.user.sid,
            ctypes.byref(sid_text),
        ):
            raise _win_error("ConvertSidToStringSidW")
        try:
            value = sid_text.value
            if not value:
                raise DpapiError("effective Windows user SID is empty")
            return value
        finally:
            kernel32.LocalFree(sid_text)
    finally:
        kernel32.CloseHandle(token)


def protect_secret_current_user(
    plaintext: bytes,
    *,
    context: bytes,
    description: str = "NetVerify Studio credential",
) -> WrappedSecret:
    """Protect a bounded secret for only the effective Windows user."""

    if not isinstance(plaintext, bytes) or not plaintext:
        raise ValueError("DPAPI plaintext must be non-empty bytes")
    if len(plaintext) > _MAX_PROTECTED_SECRET_BYTES:
        raise ValueError("DPAPI plaintext exceeds the 1 MiB limit")
    if not isinstance(context, bytes) or not context:
        raise ValueError("DPAPI context cannot be empty")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("DPAPI description is required")
    protected = _protect_dpapi(
        plaintext,
        entropy=context,
        description=description,
        flags=_CRYPTPROTECT_UI_FORBIDDEN,
    )
    return WrappedSecret(
        scope="CurrentUser",
        protected_value_b64=base64.b64encode(protected).decode("ascii"),
        context_sha256=hashlib.sha256(context).hexdigest(),
        description=description,
    )


def unprotect_secret_current_user(
    wrapped: WrappedSecret,
    *,
    context: bytes,
) -> bytes:
    """Unprotect a secret only for the same Windows user and exact context."""

    if not isinstance(wrapped, WrappedSecret):
        raise TypeError("wrapped must be WrappedSecret")
    if wrapped.scope != "CurrentUser":
        raise DpapiError(f"unsupported DPAPI scope: {wrapped.scope}")
    if not isinstance(context, bytes) or not context:
        raise ValueError("DPAPI context cannot be empty")
    if not secrets.compare_digest(
        wrapped.context_sha256,
        hashlib.sha256(context).hexdigest(),
    ):
        raise DpapiContextMismatch("DPAPI context hash does not match")
    try:
        protected = base64.b64decode(wrapped.protected_value_b64, validate=True)
    except (TypeError, ValueError) as exc:
        raise DpapiError("invalid DPAPI protected secret encoding") from exc
    plaintext = _unprotect_dpapi(protected, entropy=context)
    if not plaintext or len(plaintext) > _MAX_PROTECTED_SECRET_BYTES:
        raise DpapiError("unwrapped DPAPI secret has an invalid length")
    return plaintext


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

    wrapped = protect_secret_current_user(
        data_key,
        context=context,
        description=description,
    )
    return WrappedDataKey(
        scope=wrapped.scope,
        protected_key_b64=wrapped.protected_value_b64,
        context_sha256=wrapped.context_sha256,
        description=wrapped.description,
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
    data_key = unprotect_secret_current_user(
        WrappedSecret(
            scope=wrapped.scope,
            protected_value_b64=wrapped.protected_key_b64,
            context_sha256=wrapped.context_sha256,
            description=wrapped.description,
        ),
        context=context,
    )
    if len(data_key) != _AES_256_KEY_BYTES:
        raise DpapiError("unwrapped data key has an invalid length")
    return data_key


def protect_secret_local_machine(
    plaintext: bytes,
    *,
    context: bytes,
    description: str = "NetVerify Studio service credential",
) -> WrappedSecret:
    """Protect a bounded secret with DPAPI LocalMachine.

    LocalMachine does not isolate Windows services. Callers must enforce an exact
    service-SID DACL on the protected files and metadata.
    """

    if not isinstance(plaintext, bytes) or not plaintext:
        raise ValueError("DPAPI plaintext must be non-empty bytes")
    if len(plaintext) > _MAX_PROTECTED_SECRET_BYTES:
        raise ValueError("DPAPI plaintext exceeds the 1 MiB limit")
    if not isinstance(context, bytes) or not context:
        raise ValueError("DPAPI context cannot be empty")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("DPAPI description is required")
    protected = _protect_dpapi(
        plaintext,
        entropy=context,
        description=description,
        flags=_CRYPTPROTECT_UI_FORBIDDEN | _CRYPTPROTECT_LOCAL_MACHINE,
    )
    return WrappedSecret(
        scope="LocalMachine",
        protected_value_b64=base64.b64encode(protected).decode("ascii"),
        context_sha256=hashlib.sha256(context).hexdigest(),
        description=description,
    )


def unprotect_secret_local_machine(
    wrapped: WrappedSecret,
    *,
    context: bytes,
) -> bytes:
    """Unprotect LocalMachine data after the caller's service-SID DACL gate."""

    if not isinstance(wrapped, WrappedSecret):
        raise TypeError("wrapped must be WrappedSecret")
    if wrapped.scope != "LocalMachine":
        raise DpapiError(f"unsupported DPAPI scope: {wrapped.scope}")
    if not isinstance(context, bytes) or not context:
        raise ValueError("DPAPI context cannot be empty")
    if not secrets.compare_digest(
        wrapped.context_sha256,
        hashlib.sha256(context).hexdigest(),
    ):
        raise DpapiContextMismatch("DPAPI context hash does not match")
    try:
        protected = base64.b64decode(wrapped.protected_value_b64, validate=True)
    except (TypeError, ValueError) as exc:
        raise DpapiError("invalid DPAPI protected secret encoding") from exc
    plaintext = _unprotect_dpapi(protected, entropy=context)
    if not plaintext or len(plaintext) > _MAX_PROTECTED_SECRET_BYTES:
        raise DpapiError("unwrapped DPAPI secret has an invalid length")
    return plaintext


def wrap_data_key_local_machine(
    data_key: bytes,
    *,
    context: bytes,
    description: str = "NetVerify Studio service data key",
) -> WrappedDataKey:
    """Wrap an AES-256 key with LocalMachine without claiming service isolation."""

    if len(data_key) != _AES_256_KEY_BYTES:
        raise ValueError("data_key must be exactly 32 bytes")
    wrapped = protect_secret_local_machine(
        data_key,
        context=context,
        description=description,
    )
    return WrappedDataKey(
        wrapped.scope,
        wrapped.protected_value_b64,
        wrapped.context_sha256,
        wrapped.description,
    )


def unwrap_data_key_local_machine(
    wrapped: WrappedDataKey,
    *,
    context: bytes,
) -> bytes:
    """Unwrap a LocalMachine AES-256 key after service-SID DACL validation."""

    if not isinstance(wrapped, WrappedDataKey):
        raise TypeError("wrapped must be WrappedDataKey")
    data_key = unprotect_secret_local_machine(
        WrappedSecret(
            wrapped.scope,
            wrapped.protected_key_b64,
            wrapped.context_sha256,
            wrapped.description,
        ),
        context=context,
    )
    if len(data_key) != _AES_256_KEY_BYTES:
        raise DpapiError("unwrapped data key has an invalid length")
    return data_key
