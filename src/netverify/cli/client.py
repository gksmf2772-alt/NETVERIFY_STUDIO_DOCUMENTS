"""Authenticated IPv4-loopback HTTP client used only by the command CLI."""

from __future__ import annotations

import http.client
import json
import os
import sys
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024


class CliClientError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class CliApiResponse:
    status: int
    body: dict[str, Any]
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class CliBinaryResponse:
    status: int
    content: bytes
    headers: dict[str, str]


class LocalApiClient:
    """HTTP-only boundary; this module imports no storage, vault, or protocol code."""

    def __init__(
        self,
        api_url: str,
        token: str,
        *,
        process_id: int | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        parsed = urlsplit(api_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise CliClientError(
                "CLI_CONFIG_INVALID",
                "NVS_API_URL must be an http://127.0.0.1:<port> origin",
            )
        if not isinstance(token, str) or len(token) < 32 or token != token.strip():
            raise CliClientError(
                "CLI_CONFIG_INVALID",
                "the inherited bootstrap token is invalid",
            )
        selected_process_id = os.getpid() if process_id is None else process_id
        if (
            isinstance(selected_process_id, bool)
            or not isinstance(selected_process_id, int)
            or selected_process_id < 1
        ):
            raise CliClientError("CLI_CONFIG_INVALID", "process identity is invalid")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int | float)
            or timeout_seconds <= 0
        ):
            raise CliClientError("CLI_CONFIG_INVALID", "API timeout must be positive")
        self._host = parsed.hostname
        self._port = parsed.port
        self._token = token
        self._process_id = selected_process_id
        self._timeout_seconds = float(timeout_seconds)

    def request(
        self,
        method: str,
        target: str,
        *,
        payload: dict[str, object] | None = None,
        if_match: int | None = None,
        mutation: bool = False,
    ) -> CliApiResponse:
        if target != "/v1" and not target.startswith("/v1/"):
            raise CliClientError("CLI_REQUEST_INVALID", "API target must remain under /v1")
        request_id = f"cli-{uuid.uuid4()}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token}",
            "X-NetVerify-Process-ID": str(self._process_id),
            "X-Request-ID": request_id,
        }
        body: bytes | None = None
        if payload is not None:
            body = _canonical_json(payload).encode()
            headers["Content-Type"] = "application/json"
        if mutation:
            headers["Idempotency-Key"] = f"{request_id}:{method.upper()}:{target}"
        if if_match is not None:
            headers["If-Match"] = f'"{if_match}"'
        connection = http.client.HTTPConnection(
            self._host,
            self._port,
            timeout=self._timeout_seconds,
        )
        try:
            connection.request(method.upper(), target, body=body, headers=headers)
            response = connection.getresponse()
            content = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(content) > _MAX_RESPONSE_BYTES:
                raise CliClientError(
                    "CLI_API_RESPONSE_TOO_LARGE",
                    "Local API response exceeded the CLI limit",
                )
            try:
                decoded = json.loads(content)
            except (UnicodeError, json.JSONDecodeError) as cause:
                raise CliClientError(
                    "CLI_API_RESPONSE_INVALID",
                    "Local API returned an invalid JSON response",
                ) from cause
            if not isinstance(decoded, dict):
                raise CliClientError(
                    "CLI_API_RESPONSE_INVALID",
                    "Local API response root must be an object",
                )
            return CliApiResponse(
                status=response.status,
                body=decoded,
                headers={name.lower(): value for name, value in response.getheaders()},
            )
        except (OSError, TimeoutError, http.client.HTTPException) as cause:
            raise CliClientError(
                "CLI_TRANSPORT_ERROR",
                "the authenticated Local API could not be reached",
            ) from cause
        finally:
            connection.close()

    def download(self, target: str) -> CliBinaryResponse:
        if target != "/v1" and not target.startswith("/v1/"):
            raise CliClientError("CLI_REQUEST_INVALID", "API target must remain under /v1")
        headers = {
            "Accept": "application/zip, application/octet-stream",
            "Authorization": f"Bearer {self._token}",
            "X-NetVerify-Process-ID": str(self._process_id),
            "X-Request-ID": f"cli-{uuid.uuid4()}",
        }
        connection = http.client.HTTPConnection(
            self._host,
            self._port,
            timeout=self._timeout_seconds,
        )
        try:
            connection.request("GET", target, headers=headers)
            response = connection.getresponse()
            content = response.read(_MAX_DOWNLOAD_BYTES + 1)
            if len(content) > _MAX_DOWNLOAD_BYTES:
                raise CliClientError(
                    "CLI_API_DOWNLOAD_TOO_LARGE",
                    "Local API download exceeded 256 MiB",
                )
            response_headers = {
                name.lower(): value for name, value in response.getheaders()
            }
            if not 200 <= response.status < 300:
                try:
                    problem = json.loads(content)
                    error = problem.get("error", {}) if isinstance(problem, dict) else {}
                    code = str(error.get("code", "CLI_API_DOWNLOAD_FAILED"))
                    message = str(error.get("message", "Local API download failed"))
                except (UnicodeError, json.JSONDecodeError):
                    code, message = "CLI_API_DOWNLOAD_FAILED", "Local API download failed"
                raise CliClientError(code, message)
            return CliBinaryResponse(response.status, content, response_headers)
        except CliClientError:
            raise
        except (OSError, TimeoutError, http.client.HTTPException) as cause:
            raise CliClientError(
                "CLI_TRANSPORT_ERROR",
                "the authenticated Local API download could not be reached",
            ) from cause
        finally:
            connection.close()


def read_inherited_bootstrap_token() -> str:
    stdin_mode = os.environ.pop("NVS_BOOTSTRAP_TOKEN_STDIN", None)
    if stdin_mode is not None:
        if stdin_mode != "1":
            raise CliClientError(
                "CLI_CONFIG_INVALID",
                "NVS_BOOTSTRAP_TOKEN_STDIN must be 1 when enabled",
            )
        token_bytes = sys.stdin.buffer.read(4097)
        return _decode_bootstrap_token(token_bytes)
    descriptor_text = os.environ.pop("NVS_BOOTSTRAP_TOKEN_FD", None)
    if descriptor_text is None:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "NVS_BOOTSTRAP_TOKEN_FD is required",
        )
    try:
        descriptor = int(descriptor_text)
    except ValueError as cause:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "NVS_BOOTSTRAP_TOKEN_FD must identify an inherited descriptor",
        ) from cause
    if descriptor < 0:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "NVS_BOOTSTRAP_TOKEN_FD must identify an inherited descriptor",
        )
    try:
        token_bytes = os.read(descriptor, 4097)
    except OSError as cause:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "the inherited bootstrap token could not be read",
        ) from cause
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    return _decode_bootstrap_token(token_bytes)


def _decode_bootstrap_token(token_bytes: bytes) -> str:
    if len(token_bytes) > 4096:
        raise CliClientError("CLI_CONFIG_INVALID", "the inherited bootstrap token is too large")
    try:
        token = token_bytes.decode("utf-8").removesuffix("\n").removesuffix("\r")
    except UnicodeError as cause:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "the inherited bootstrap token is not UTF-8",
        ) from cause
    return token


def _canonical_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as cause:
        raise CliClientError("CLI_REQUEST_INVALID", "request body is not canonical JSON") from cause
