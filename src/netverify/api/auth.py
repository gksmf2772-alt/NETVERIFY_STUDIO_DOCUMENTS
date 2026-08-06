"""Process-bound bootstrap authentication for the loopback Local API."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass


class AuthenticationError(RuntimeError):
    """Deliberately generic authentication failure."""


@dataclass(frozen=True, slots=True)
class BootstrapCredential:
    """One-time return value delivered through the caller's protected channel."""

    token: str
    process_id: int
    expires_at_ns: int


class BootstrapTokenAuthority:
    """Issue one process-bound token without retaining its plaintext form."""

    def __init__(
        self,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        token_factory: Callable[[], str] = lambda: secrets.token_urlsafe(32),
    ) -> None:
        if not callable(clock_ns) or not callable(token_factory):
            raise TypeError("clock_ns and token_factory must be callable")
        self._clock_ns = clock_ns
        self._token_factory = token_factory
        self._token_digest: bytes | None = None
        self._process_id: int | None = None
        self._expires_at_ns = 0

    def issue(
        self,
        *,
        process_id: int | None = None,
        ttl_seconds: int = 3600,
    ) -> BootstrapCredential:
        """Replace any prior token and bind the new one to a single process."""

        selected_process_id = os.getpid() if process_id is None else process_id
        if (
            isinstance(selected_process_id, bool)
            or not isinstance(selected_process_id, int)
            or selected_process_id < 1
        ):
            raise ValueError("process_id must be a positive integer")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
            raise ValueError("ttl_seconds must be a positive integer")
        token = self._token_factory()
        if not isinstance(token, str) or len(token) < 32 or token != token.strip():
            raise ValueError("token_factory must return at least 32 trimmed characters")
        expires_at_ns = self._clock_ns() + ttl_seconds * 1_000_000_000
        self._token_digest = hashlib.sha256(token.encode("utf-8")).digest()
        self._process_id = selected_process_id
        self._expires_at_ns = expires_at_ns
        return BootstrapCredential(
            token=token,
            process_id=selected_process_id,
            expires_at_ns=expires_at_ns,
        )

    def authenticate(
        self,
        *,
        authorization: str | None,
        process_id: str | None,
        peer_ip: str,
    ) -> None:
        """Authenticate without revealing which check failed."""

        try:
            is_loopback = ipaddress.ip_address(peer_ip).is_loopback
        except ValueError:
            is_loopback = False
        supplied_token = ""
        if isinstance(authorization, str) and authorization.startswith("Bearer "):
            supplied_token = authorization[7:]
        try:
            supplied_process_id = int(process_id or "")
        except ValueError:
            supplied_process_id = -1
        supplied_digest = hashlib.sha256(supplied_token.encode("utf-8")).digest()
        expected_digest = self._token_digest or bytes(hashlib.sha256().digest_size)
        valid = (
            is_loopback
            and self._token_digest is not None
            and self._clock_ns() < self._expires_at_ns
            and supplied_process_id == self._process_id
            and hmac.compare_digest(supplied_digest, expected_digest)
        )
        if not valid:
            raise AuthenticationError("authentication failed")
