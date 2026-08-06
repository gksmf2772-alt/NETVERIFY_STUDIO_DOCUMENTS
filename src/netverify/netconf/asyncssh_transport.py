"""Strict AsyncSSH transport adapter for the NETCONF session worker.

The adapter is the only layer allowed to resolve plaintext SSH credentials.
It establishes an authenticated, host-key-verified connection before exposing
the dependency-free ``NetconfSshTransport`` contract to ``NetconfSession``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

import asyncssh

from netverify.security import SecretValue

from .session import (
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NetconfSshContext,
)

_SHA256_FINGERPRINT_LENGTH = 43
_PINNED_HOST_EMPTY_KNOWN_HOSTS = asyncssh.import_known_hosts("")
_AEAD_CIPHERS = frozenset(
    {
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    }
)
_WEAK_KEX_ALGORITHMS = frozenset(
    {
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
    }
)
_WEAK_HOST_KEY_ALGORITHMS = frozenset({"ssh-dss", "ssh-rsa"})
_WEAK_MAC_ALGORITHMS = frozenset(
    {
        "hmac-md5",
        "hmac-md5-96",
        "hmac-sha1",
        "hmac-sha1-96",
    }
)


class NetconfSshAdapterError(RuntimeError):
    """Stable error raised without retaining credential-bearing exceptions."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class NetconfHostKeyTrustMode(str, Enum):
    """Supported fail-closed server identity policies."""

    PINNED_SHA256 = "pinned-sha256"
    KNOWN_HOSTS = "known-hosts"


type KnownHostsSource = str | bytes | Path


def _validate_sha256_fingerprint(value: str) -> None:
    prefix = "SHA256:"
    payload = value.removeprefix(prefix)
    if (
        not value.startswith(prefix)
        or len(payload) != _SHA256_FINGERPRINT_LENGTH
        or any(
            character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            for character in payload
        )
    ):
        raise ValueError("Pinned SSH fingerprints must use canonical SHA256 base64 form")


@dataclass(frozen=True, slots=True)
class NetconfHostKeyTrust:
    """Exactly one explicit pinned-key or known-hosts trust source."""

    mode: NetconfHostKeyTrustMode
    pinned_sha256: str | None = None
    known_hosts: KnownHostsSource | None = None

    def __post_init__(self) -> None:
        if self.mode is NetconfHostKeyTrustMode.PINNED_SHA256:
            if self.pinned_sha256 is None or self.known_hosts is not None:
                raise ValueError("Pinned trust requires only pinned_sha256")
            _validate_sha256_fingerprint(self.pinned_sha256)
        elif self.mode is NetconfHostKeyTrustMode.KNOWN_HOSTS:
            if self.pinned_sha256 is not None or self.known_hosts is None:
                raise ValueError("Known-hosts trust requires only a known_hosts source")
            if isinstance(self.known_hosts, bytes):
                if not self.known_hosts.strip():
                    raise ValueError("Known-hosts data cannot be empty")
            elif not str(self.known_hosts).strip():
                raise ValueError("Known-hosts path cannot be empty")
        else:  # pragma: no cover - Enum construction prevents this
            raise ValueError("Unsupported SSH host-key trust mode")


def _validate_exact_algorithm_list(
    label: str,
    algorithms: Sequence[str],
    *,
    weak: frozenset[str] = frozenset(),
    reject_cbc: bool = False,
) -> None:
    if not algorithms:
        raise ValueError(f"SSH {label} allowlist cannot be empty")
    if len(set(algorithms)) != len(algorithms):
        raise ValueError(f"SSH {label} allowlist cannot contain duplicates")
    for algorithm in algorithms:
        if (
            not algorithm
            or algorithm != algorithm.strip()
            or algorithm.startswith(("+", "-", "^"))
            or "*" in algorithm
            or "?" in algorithm
        ):
            raise ValueError(f"SSH {label} entries must be exact algorithm names")
        if algorithm in weak or (reject_cbc and "-cbc" in algorithm):
            raise ValueError(f"Weak SSH {label} algorithm is not permitted: {algorithm}")


@dataclass(frozen=True, slots=True)
class NetconfSshAlgorithmPolicy:
    """Versioned exact allowlists passed directly to AsyncSSH negotiation."""

    policy_id: str
    kex_algorithms: tuple[str, ...]
    host_key_algorithms: tuple[str, ...]
    encryption_algorithms: tuple[str, ...]
    mac_algorithms: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.policy_id.strip():
            raise ValueError("SSH algorithm policy_id is required")
        _validate_exact_algorithm_list(
            "KEX",
            self.kex_algorithms,
            weak=_WEAK_KEX_ALGORITHMS,
        )
        _validate_exact_algorithm_list(
            "host-key",
            self.host_key_algorithms,
            weak=_WEAK_HOST_KEY_ALGORITHMS,
        )
        _validate_exact_algorithm_list(
            "cipher",
            self.encryption_algorithms,
            reject_cbc=True,
        )
        _validate_exact_algorithm_list(
            "MAC",
            self.mac_algorithms,
            weak=_WEAK_MAC_ALGORITHMS,
        )
        try:
            asyncssh.SSHClientConnectionOptions(
                config=None,
                kex_algs=self.kex_algorithms,
                server_host_key_algs=self.host_key_algorithms,
                encryption_algs=self.encryption_algorithms,
                mac_algs=self.mac_algorithms,
                compression_algs=("none",),
            )
        except ValueError as cause:
            raise ValueError("SSH algorithm policy contains an unsupported algorithm") from cause

    @property
    def sha256(self) -> str:
        payload = json.dumps(
            {
                "encryption_algorithms": self.encryption_algorithms,
                "host_key_algorithms": self.host_key_algorithms,
                "kex_algorithms": self.kex_algorithms,
                "mac_algorithms": self.mac_algorithms,
                "policy_id": self.policy_id,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        return hashlib.sha256(payload).hexdigest()


DEFAULT_NETCONF_SSH_ALGORITHM_POLICY = NetconfSshAlgorithmPolicy(
    policy_id="NETCONF-SSH-V1-2026-07",
    kex_algorithms=(
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
    ),
    host_key_algorithms=(
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ),
    encryption_algorithms=(
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ),
    mac_algorithms=(
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "hmac-sha2-256",
    ),
)


@dataclass(frozen=True, slots=True)
class NetconfSshEndpoint:
    """Connection inputs which contain references and policy, never secrets."""

    endpoint_id: str
    remote_host: str
    credential_ref: str
    trust: NetconfHostKeyTrust
    remote_port: int = NETCONF_SSH_PORT
    connect_timeout_seconds: float = 10.0
    login_timeout_seconds: float = 30.0
    algorithm_policy: NetconfSshAlgorithmPolicy = DEFAULT_NETCONF_SSH_ALGORITHM_POLICY

    def __post_init__(self) -> None:
        if not self.endpoint_id.strip():
            raise ValueError("NETCONF SSH endpoint_id is required")
        if not self.remote_host.strip():
            raise ValueError("NETCONF SSH remote_host is required")
        if not self.credential_ref.strip():
            raise ValueError("NETCONF SSH credential_ref is required")
        if self.remote_port != NETCONF_SSH_PORT:
            raise ValueError("V1 NETCONF SSH endpoints must use port 830")
        for timeout in (self.connect_timeout_seconds, self.login_timeout_seconds):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not math.isfinite(timeout)
                or timeout <= 0
            ):
                raise ValueError("NETCONF SSH timeouts must be finite and positive")


@dataclass(frozen=True, slots=True)
class NetconfPasswordCredential:
    """Owned password credential resolved for exactly one connection attempt."""

    username: str
    password: SecretValue

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("SSH credential username is required")

    def clear(self) -> None:
        self.password.clear()


@dataclass(frozen=True, slots=True)
class NetconfPrivateKeyCredential:
    """Owned private-key material resolved for exactly one connection attempt."""

    username: str
    private_key: SecretValue
    passphrase: SecretValue | None = None

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("SSH credential username is required")

    def clear(self) -> None:
        self.private_key.clear()
        if self.passphrase is not None:
            self.passphrase.clear()


type NetconfSshCredential = NetconfPasswordCredential | NetconfPrivateKeyCredential


class NetconfSshCredentialResolver(Protocol):
    """Resolve an owned typed credential which the adapter will always clear."""

    async def resolve(self, credential_ref: str) -> NetconfSshCredential:
        """Return one credential owned by the current connection attempt."""


type AsyncSshConnector = Callable[..., Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class NetconfSshNegotiationEvidence:
    """Non-secret trust and negotiated transport evidence."""

    library: str
    library_version: str
    algorithm_policy_id: str
    algorithm_policy_sha256: str
    trust_mode: NetconfHostKeyTrustMode
    server_host_key_fingerprint: str
    server_host_key_type: str
    send_cipher: str
    recv_cipher: str
    send_mac: str
    recv_mac: str


class _PinnedHostKeyClient(asyncssh.SSHClient):
    def __init__(self, expected_fingerprint: str) -> None:
        self._expected_fingerprint = expected_fingerprint

    def validate_host_public_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        del host, addr, port
        return hmac.compare_digest(
            key.get_fingerprint("sha256"),
            self._expected_fingerprint,
        )


def _trust_options(trust: NetconfHostKeyTrust) -> dict[str, object]:
    if trust.mode is NetconfHostKeyTrustMode.PINNED_SHA256:
        assert trust.pinned_sha256 is not None
        expected = trust.pinned_sha256
        return {
            # A falsy AsyncSSH known_hosts value falls back to ~/.ssh/known_hosts.
            # A truthy, explicitly empty parsed object prevents that credential-
            # disclosure-prone fallback and routes validation only to the pin.
            "known_hosts": _PINNED_HOST_EMPTY_KNOWN_HOSTS,
            "client_factory": lambda: _PinnedHostKeyClient(expected),
        }
    assert trust.known_hosts is not None
    source = str(trust.known_hosts) if isinstance(trust.known_hosts, Path) else trust.known_hosts
    return {"known_hosts": source}


def _credential_options(credential: NetconfSshCredential) -> dict[str, object]:
    common: dict[str, object] = {
        "agent_path": None,
        "gss_auth": False,
        "gss_kex": False,
        "host_based_auth": False,
        "kbdint_auth": False,
    }
    if isinstance(credential, NetconfPasswordCredential):
        invalid_encoding = False
        try:
            password = credential.password.reveal_bytes().decode("utf-8")
        except UnicodeDecodeError:
            invalid_encoding = True
            password = ""
        if invalid_encoding:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CREDENTIAL_ENCODING_INVALID",
                "SSH password credentials must be valid UTF-8.",
            )
        return {
            **common,
            "username": credential.username,
            "password": password,
            "client_keys": [],
            "password_auth": True,
            "public_key_auth": False,
            "preferred_auth": ("password",),
        }

    private_key = credential.private_key.reveal_bytes()
    passphrase = credential.passphrase.reveal_bytes() if credential.passphrase is not None else None
    return {
        **common,
        "username": credential.username,
        "password": None,
        "client_keys": [private_key],
        "passphrase": passphrase,
        "password_auth": False,
        "public_key_auth": True,
        "preferred_auth": ("publickey",),
    }


def _adapter_error_for_connect(cause: Exception) -> NetconfSshAdapterError:
    if isinstance(cause, asyncssh.HostKeyNotVerifiable):
        return NetconfSshAdapterError(
            "NETCONF_SSH_HOST_KEY_REJECTED",
            "The NETCONF SSH server host key was not trusted.",
        )
    if isinstance(cause, asyncssh.PermissionDenied):
        return NetconfSshAdapterError(
            "NETCONF_SSH_AUTH_FAILED",
            "NETCONF SSH authentication failed.",
        )
    if isinstance(cause, asyncssh.KeyExchangeFailed):
        return NetconfSshAdapterError(
            "NETCONF_SSH_ALGORITHM_NEGOTIATION_FAILED",
            "The NETCONF SSH peer did not match the approved algorithm policy.",
        )
    return NetconfSshAdapterError(
        "NETCONF_SSH_CONNECT_FAILED",
        "The NETCONF SSH connection could not be established.",
    )


class AsyncSshNetconfTransport:
    """AsyncSSH-backed, verified raw-byte ``netconf`` subsystem transport."""

    def __init__(
        self,
        connection: Any,
        endpoint: NetconfSshEndpoint,
        context: NetconfSshContext,
        negotiation: NetconfSshNegotiationEvidence,
    ) -> None:
        self._connection = connection
        self._endpoint = endpoint
        self._context = context
        self._negotiation = negotiation
        self._writer: Any | None = None
        self._reader: Any | None = None
        self._stderr: Any | None = None
        self._stderr_eof = False
        self._closed = False

    @classmethod
    async def connect(
        cls,
        endpoint: NetconfSshEndpoint,
        credential_resolver: NetconfSshCredentialResolver,
        *,
        connector: AsyncSshConnector = asyncssh.connect,
    ) -> AsyncSshNetconfTransport:
        """Resolve one credential and return only after trust and auth succeed."""

        resolution_failed = False
        try:
            credential = await credential_resolver.resolve(endpoint.credential_ref)
        except asyncio.CancelledError:
            raise
        except Exception:
            resolution_failed = True
            credential = None
        if resolution_failed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CREDENTIAL_RESOLUTION_FAILED",
                "The NETCONF SSH credential reference could not be resolved.",
            )

        if not isinstance(
            credential,
            NetconfPasswordCredential | NetconfPrivateKeyCredential,
        ):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CREDENTIAL_TYPE_UNSUPPORTED",
                "The resolved NETCONF SSH credential type is not supported.",
            )
        expected_username = credential.username

        policy = endpoint.algorithm_policy
        connect_options: dict[str, object] = {
            "config": None,
            "connect_timeout": endpoint.connect_timeout_seconds,
            "login_timeout": endpoint.login_timeout_seconds,
            "kex_algs": policy.kex_algorithms,
            "server_host_key_algs": policy.host_key_algorithms,
            "encryption_algs": policy.encryption_algorithms,
            "mac_algs": policy.mac_algorithms,
            "compression_algs": ("none",),
            "tcp_keepalive": False,
            "keepalive_interval": 0,
            "disable_trivial_auth": True,
            **_trust_options(endpoint.trust),
        }
        connection: Any | None = None
        connect_error: NetconfSshAdapterError | None = None
        try:
            connect_options.update(_credential_options(credential))
            connection = await connector(
                endpoint.remote_host,
                endpoint.remote_port,
                **connect_options,
            )
        except asyncio.CancelledError:
            raise
        except NetconfSshAdapterError as error:
            connect_error = error
        except Exception as cause:
            connect_error = _adapter_error_for_connect(cause)
        finally:
            credential.clear()
            connect_options.clear()
        if connect_error is not None:
            raise connect_error
        if connection is None:  # pragma: no cover - defensive connector contract
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CONNECT_FAILED",
                "The NETCONF SSH connection could not be established.",
            )

        verification_error: NetconfSshAdapterError | None = None
        try:
            context, negotiation = cls._verified_evidence(
                connection,
                endpoint,
                expected_username,
            )
        except NetconfSshAdapterError as error:
            verification_error = error
            context = negotiation = None
        except Exception:
            verification_error = NetconfSshAdapterError(
                "NETCONF_SSH_NEGOTIATION_EVIDENCE_INVALID",
                "The authenticated SSH connection returned invalid negotiation evidence.",
            )
            context = negotiation = None
        if verification_error is not None:
            await cls._close_connection_safely(connection)
            raise verification_error
        assert context is not None
        assert negotiation is not None
        return cls(connection, endpoint, context, negotiation)

    @staticmethod
    def _verified_evidence(
        connection: Any,
        endpoint: NetconfSshEndpoint,
        expected_username: str,
    ) -> tuple[NetconfSshContext, NetconfSshNegotiationEvidence]:
        policy = endpoint.algorithm_policy
        server_key = connection.get_server_host_key()
        if server_key is None:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_HOST_KEY_EVIDENCE_MISSING",
                "The authenticated SSH connection did not expose its server host key.",
            )
        fingerprint = server_key.get_fingerprint("sha256")
        fingerprint_invalid = not isinstance(fingerprint, str)
        if not fingerprint_invalid:
            try:
                _validate_sha256_fingerprint(fingerprint)
            except ValueError:
                fingerprint_invalid = True
        if fingerprint_invalid:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_HOST_KEY_EVIDENCE_INVALID",
                "The authenticated SSH connection returned an invalid host-key fingerprint.",
            )
        if endpoint.trust.mode is NetconfHostKeyTrustMode.PINNED_SHA256 and not hmac.compare_digest(
            fingerprint, endpoint.trust.pinned_sha256 or ""
        ):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_HOST_KEY_REJECTED",
                "The NETCONF SSH server host key did not match its pin.",
            )

        username = connection.get_extra_info("username")
        if not isinstance(username, str) or username != expected_username:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_AUTH_EVIDENCE_MISSING",
                "The authenticated SSH connection did not expose the expected username.",
            )

        server_host_key_type = server_key.get_algorithm()
        if (
            not isinstance(server_host_key_type, str)
            or server_host_key_type not in policy.host_key_algorithms
        ):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_HOST_KEY_POLICY_VIOLATION",
                "The SSH connection used a host-key algorithm outside the approved policy.",
            )
        send_cipher = connection.get_extra_info("send_cipher")
        recv_cipher = connection.get_extra_info("recv_cipher")
        send_mac = connection.get_extra_info("send_mac")
        recv_mac = connection.get_extra_info("recv_mac")
        cls_values = (send_cipher, recv_cipher, send_mac, recv_mac)
        if any(not isinstance(value, str) for value in cls_values):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_NEGOTIATION_EVIDENCE_MISSING",
                "The SSH connection did not expose complete cipher and MAC evidence.",
            )
        if send_cipher not in policy.encryption_algorithms or recv_cipher not in (
            policy.encryption_algorithms
        ):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CIPHER_POLICY_VIOLATION",
                "The SSH connection negotiated a cipher outside the approved policy.",
            )
        if (send_cipher not in _AEAD_CIPHERS and send_mac not in policy.mac_algorithms) or (
            recv_cipher not in _AEAD_CIPHERS and recv_mac not in policy.mac_algorithms
        ):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_MAC_POLICY_VIOLATION",
                "The SSH connection negotiated a MAC outside the approved policy.",
            )

        context = NetconfSshContext(
            endpoint_id=endpoint.endpoint_id,
            remote_host=endpoint.remote_host,
            remote_port=endpoint.remote_port,
            subsystem=NETCONF_SSH_SUBSYSTEM,
            host_key_verified=True,
            host_key_fingerprint=fingerprint,
            authenticated=True,
            credential_ref=endpoint.credential_ref,
        )
        negotiation = NetconfSshNegotiationEvidence(
            library="AsyncSSH",
            library_version=asyncssh.__version__,
            algorithm_policy_id=policy.policy_id,
            algorithm_policy_sha256=policy.sha256,
            trust_mode=endpoint.trust.mode,
            server_host_key_fingerprint=fingerprint,
            server_host_key_type=server_host_key_type,
            send_cipher=send_cipher,
            recv_cipher=recv_cipher,
            send_mac=send_mac,
            recv_mac=recv_mac,
        )
        return context, negotiation

    @property
    def context(self) -> NetconfSshContext:
        return self._context

    @property
    def negotiation(self) -> NetconfSshNegotiationEvidence:
        return self._negotiation

    async def open_subsystem(self, subsystem: str) -> None:
        if subsystem != NETCONF_SSH_SUBSYSTEM:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_SUBSYSTEM_INVALID",
                "The AsyncSSH NETCONF adapter only opens the netconf subsystem.",
            )
        if self._closed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_TRANSPORT_CLOSED",
                "The AsyncSSH NETCONF transport is closed.",
            )
        if self._writer is not None:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_SUBSYSTEM_ALREADY_OPEN",
                "The NETCONF SSH subsystem is already open.",
            )
        open_failed = False
        try:
            writer, reader, stderr = await self._connection.open_session(
                subsystem=NETCONF_SSH_SUBSYSTEM,
                encoding=None,
            )
        except asyncio.CancelledError:
            await self.close()
            raise
        except Exception:
            open_failed = True
            writer = reader = stderr = None
        if open_failed:
            await self.close()
            raise NetconfSshAdapterError(
                "NETCONF_SSH_SUBSYSTEM_OPEN_FAILED",
                "The authenticated SSH connection could not open the netconf subsystem.",
            )
        self._writer = writer
        self._reader = reader
        self._stderr = stderr

    async def read(self, max_bytes: int) -> bytes:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("NETCONF SSH read size must be a positive integer")
        if self._reader is None or self._stderr is None or self._closed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_SUBSYSTEM_NOT_OPEN",
                "The NETCONF SSH subsystem must be open before reading.",
            )
        read_failed = False
        try:
            data = await self._read_with_extended_data_guard(max_bytes)
        except asyncio.CancelledError:
            raise
        except NetconfSshAdapterError:
            raise
        except Exception:
            read_failed = True
            data = b""
        if read_failed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_READ_FAILED",
                "Reading from the NETCONF SSH subsystem failed.",
            )
        if not isinstance(data, bytes):
            raise NetconfSshAdapterError(
                "NETCONF_SSH_NON_BINARY_DATA",
                "The NETCONF SSH subsystem returned non-binary data.",
            )
        return data

    async def _read_with_extended_data_guard(self, max_bytes: int) -> bytes:
        assert self._reader is not None
        assert self._stderr is not None
        if self._stderr_eof:
            return await self._reader.read(max_bytes)

        data_task = asyncio.create_task(self._reader.read(max_bytes))
        stderr_task = asyncio.create_task(self._stderr.read(1))
        tasks = (data_task, stderr_task)
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if stderr_task in done:
                extended_data = stderr_task.result()
                if extended_data:
                    raise NetconfSshAdapterError(
                        "NETCONF_SSH_EXTENDED_DATA_RECEIVED",
                        "The NETCONF SSH subsystem emitted unexpected extended data.",
                    )
                self._stderr_eof = True
            if data_task in done:
                return data_task.result()
            return await data_task
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def write(self, data: bytes) -> None:
        if not isinstance(data, bytes):
            raise TypeError("NETCONF SSH writes require bytes")
        if self._writer is None or self._closed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_SUBSYSTEM_NOT_OPEN",
                "The NETCONF SSH subsystem must be open before writing.",
            )
        write_failed = False
        try:
            self._writer.write(data)
            await self._writer.drain()
        except asyncio.CancelledError:
            raise
        except Exception:
            write_failed = True
        if write_failed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_WRITE_FAILED",
                "Writing to the NETCONF SSH subsystem failed.",
            )

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        close_failed = False
        writer = self._writer
        self._writer = None
        self._reader = None
        self._stderr = None
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except asyncio.CancelledError:
                await self._close_connection(self._connection)
                raise
            except Exception:
                close_failed = True
        try:
            await self._close_connection(self._connection)
        except asyncio.CancelledError:
            raise
        except Exception:
            close_failed = True
        if close_failed:
            raise NetconfSshAdapterError(
                "NETCONF_SSH_CLOSE_FAILED",
                "The NETCONF SSH adapter did not close cleanly.",
            )

    @staticmethod
    async def _close_connection(connection: Any) -> None:
        connection.close()
        await connection.wait_closed()

    @staticmethod
    async def _close_connection_safely(connection: Any) -> None:
        try:
            await AsyncSshNetconfTransport._close_connection(connection)
        except asyncio.CancelledError:
            raise
        except Exception:
            return
