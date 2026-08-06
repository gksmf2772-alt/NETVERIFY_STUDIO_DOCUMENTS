"""Fail-closed SSH host identity policies for device CLI sessions."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import asyncssh

from .hardening import DEFAULT_CLI_SSH_ALGORITHM_POLICY, CliSshAlgorithmPolicy

_EMPTY_KNOWN_HOSTS = asyncssh.import_known_hosts("")
_SHA256_FINGERPRINT_LENGTH = 43
_MAX_TRUST_MATERIAL_BYTES = 4_194_304
_MAX_TOFU_VALIDITY_NS = 365 * 24 * 60 * 60 * 1_000_000_000


class CliHostTrustError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CliHostTrustMode(str, Enum):
    PINNED_SHA256 = "pinned-sha256"
    KNOWN_HOSTS = "known-hosts"
    HOST_CA = "host-ca"
    APPROVED_TOFU = "approved-tofu"


def _validate_fingerprint(value: str, *, label: str = "SSH fingerprint") -> str:
    payload = value.removeprefix("SHA256:")
    if (
        not value.startswith("SHA256:")
        or len(payload) != _SHA256_FINGERPRINT_LENGTH
        or any(
            character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            for character in payload
        )
    ):
        raise CliHostTrustError(
            "CLI_SSH_TRUST_FINGERPRINT_INVALID",
            f"{label} must use canonical SHA256 base64 form.",
        )
    return value


def _validate_endpoint(host: str, port: int) -> None:
    if not isinstance(host, str) or not host.strip() or len(host) > 253:
        raise CliHostTrustError("CLI_SSH_TRUST_HOST_INVALID", "SSH trust host is invalid.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise CliHostTrustError("CLI_SSH_TRUST_PORT_INVALID", "SSH trust port is invalid.")


def _public_key(value: bytes, *, label: str) -> asyncssh.SSHKey:
    if not isinstance(value, bytes) or not value or len(value) > 65_536:
        raise CliHostTrustError(
            "CLI_SSH_TRUST_KEY_INVALID", f"{label} must be bounded public-key bytes."
        )
    try:
        return asyncssh.import_public_key(value)
    except (KeyError, ValueError):
        raise CliHostTrustError(
            "CLI_SSH_TRUST_KEY_INVALID", f"{label} is not a valid SSH public key."
        ) from None


def _canonical_public_key(key: asyncssh.SSHKey) -> bytes:
    return key.export_public_key("openssh").strip()


@dataclass(frozen=True, slots=True)
class CliHostKeyObservation:
    remote_host: str
    remote_port: int
    key_type: str
    sha256_fingerprint: str
    public_key_openssh: bytes
    observed_at_ns: int

    def __post_init__(self) -> None:
        _validate_endpoint(self.remote_host, self.remote_port)
        _validate_fingerprint(self.sha256_fingerprint)
        key = _public_key(self.public_key_openssh, label="Observed host key")
        if key.get_algorithm() != self.key_type:
            raise CliHostTrustError(
                "CLI_SSH_TRUST_OBSERVATION_INVALID",
                "Observed SSH host-key type does not match its public key.",
            )
        if not hmac.compare_digest(key.get_fingerprint("sha256"), self.sha256_fingerprint):
            raise CliHostTrustError(
                "CLI_SSH_TRUST_OBSERVATION_INVALID",
                "Observed SSH host-key fingerprint does not match its public key.",
            )
        if (
            isinstance(self.observed_at_ns, bool)
            or not isinstance(self.observed_at_ns, int)
            or self.observed_at_ns <= 0
        ):
            raise CliHostTrustError(
                "CLI_SSH_TRUST_OBSERVATION_INVALID", "Observation time is invalid."
            )


@dataclass(frozen=True, slots=True)
class CliTofuApproval:
    approval_id: str
    endpoint_id: str
    remote_host: str
    remote_port: int
    key_type: str
    sha256_fingerprint: str
    public_key_openssh: bytes
    observed_at_ns: int
    approved_at_ns: int
    expires_at_ns: int
    approved_by: str

    def __post_init__(self) -> None:
        if not self.approval_id.startswith("tofu-sha256:"):
            raise CliHostTrustError("CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU approval ID is invalid.")
        if not self.endpoint_id.strip() or not self.approved_by.strip():
            raise CliHostTrustError(
                "CLI_SSH_TOFU_APPROVAL_INVALID",
                "TOFU endpoint and approver are required.",
            )
        observation = CliHostKeyObservation(
            remote_host=self.remote_host,
            remote_port=self.remote_port,
            key_type=self.key_type,
            sha256_fingerprint=self.sha256_fingerprint,
            public_key_openssh=self.public_key_openssh,
            observed_at_ns=self.observed_at_ns,
        )
        del observation
        if not self.observed_at_ns <= self.approved_at_ns < self.expires_at_ns:
            raise CliHostTrustError(
                "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU approval time range is invalid."
            )
        expected = _tofu_approval_id(
            endpoint_id=self.endpoint_id,
            remote_host=self.remote_host,
            remote_port=self.remote_port,
            key_type=self.key_type,
            sha256_fingerprint=self.sha256_fingerprint,
            public_key_openssh=self.public_key_openssh,
            observed_at_ns=self.observed_at_ns,
            approved_at_ns=self.approved_at_ns,
            expires_at_ns=self.expires_at_ns,
            approved_by=self.approved_by,
        )
        if not hmac.compare_digest(self.approval_id, expected):
            raise CliHostTrustError(
                "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU approval content hash is invalid."
            )


def _tofu_approval_id(**payload: object) -> str:
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
        default=lambda value: value.decode("ascii") if isinstance(value, bytes) else value,
    ).encode("ascii")
    return "tofu-sha256:" + hashlib.sha256(encoded).hexdigest()


def approve_tofu_observation(
    observation: CliHostKeyObservation,
    *,
    endpoint_id: str,
    approved_by: str,
    validity_seconds: float,
    approved_at_ns: int | None = None,
) -> CliTofuApproval:
    """Create an explicit, endpoint-bound approval. Observation alone never grants trust."""

    if not endpoint_id.strip() or not approved_by.strip():
        raise CliHostTrustError(
            "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU endpoint and approver are required."
        )
    if (
        isinstance(validity_seconds, bool)
        or not isinstance(validity_seconds, int | float)
        or not math.isfinite(validity_seconds)
        or validity_seconds <= 0
    ):
        raise CliHostTrustError(
            "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU validity must be finite and positive."
        )
    validity_ns = int(validity_seconds * 1_000_000_000)
    if validity_ns > _MAX_TOFU_VALIDITY_NS:
        raise CliHostTrustError(
            "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU approval cannot exceed one year."
        )
    approved = time.time_ns() if approved_at_ns is None else approved_at_ns
    if approved < observation.observed_at_ns:
        raise CliHostTrustError(
            "CLI_SSH_TOFU_APPROVAL_INVALID", "TOFU approval predates its observation."
        )
    payload: dict[str, object] = {
        "endpoint_id": endpoint_id,
        "remote_host": observation.remote_host,
        "remote_port": observation.remote_port,
        "key_type": observation.key_type,
        "sha256_fingerprint": observation.sha256_fingerprint,
        "public_key_openssh": observation.public_key_openssh,
        "observed_at_ns": observation.observed_at_ns,
        "approved_at_ns": approved,
        "expires_at_ns": approved + validity_ns,
        "approved_by": approved_by,
    }
    return CliTofuApproval(approval_id=_tofu_approval_id(**payload), **payload)


type KnownHostsSource = bytes | Path


@dataclass(frozen=True, slots=True)
class CliHostTrustPolicy:
    policy_id: str
    mode: CliHostTrustMode
    pinned_sha256: str | None = None
    known_hosts: KnownHostsSource | None = None
    ca_public_keys: tuple[bytes, ...] = ()
    expected_principals: tuple[str, ...] = ()
    tofu_approval: CliTofuApproval | None = None
    revoked_public_keys: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if not self.policy_id.strip() or len(self.policy_id) > 128:
            raise CliHostTrustError(
                "CLI_SSH_TRUST_POLICY_INVALID", "SSH trust policy_id is invalid."
            )
        if self.mode is CliHostTrustMode.PINNED_SHA256:
            if (
                self.pinned_sha256 is None
                or self.known_hosts is not None
                or self.ca_public_keys
                or self.expected_principals
                or self.tofu_approval is not None
            ):
                raise CliHostTrustError(
                    "CLI_SSH_TRUST_POLICY_INVALID",
                    "Pinned trust requires only one SHA256 fingerprint.",
                )
            _validate_fingerprint(self.pinned_sha256)
        elif self.mode is CliHostTrustMode.KNOWN_HOSTS:
            if (
                self.known_hosts is None
                or self.pinned_sha256 is not None
                or self.ca_public_keys
                or self.expected_principals
                or self.tofu_approval is not None
            ):
                raise CliHostTrustError(
                    "CLI_SSH_TRUST_POLICY_INVALID",
                    "Known-hosts trust requires only a known_hosts source.",
                )
        elif self.mode is CliHostTrustMode.HOST_CA:
            if (
                not self.ca_public_keys
                or not self.expected_principals
                or self.pinned_sha256 is not None
                or self.known_hosts is not None
                or self.tofu_approval is not None
            ):
                raise CliHostTrustError(
                    "CLI_SSH_TRUST_POLICY_INVALID",
                    "Host-CA trust requires CA keys and exact expected principals.",
                )
            if len(set(self.expected_principals)) != len(self.expected_principals) or any(
                not principal.strip()
                or principal != principal.strip()
                or len(principal) > 253
                or any(token in principal for token in ("*", "?", "!", ","))
                for principal in self.expected_principals
            ):
                raise CliHostTrustError(
                    "CLI_SSH_TRUST_POLICY_INVALID",
                    "Host certificate principals must be unique exact host names.",
                )
        elif self.mode is CliHostTrustMode.APPROVED_TOFU:
            if (
                self.tofu_approval is None
                or self.pinned_sha256 is not None
                or self.known_hosts is not None
                or self.ca_public_keys
                or self.expected_principals
            ):
                raise CliHostTrustError(
                    "CLI_SSH_TRUST_POLICY_INVALID",
                    "Approved TOFU trust requires only one approval receipt.",
                )
        else:  # pragma: no cover
            raise CliHostTrustError(
                "CLI_SSH_TRUST_POLICY_INVALID", "SSH trust mode is unsupported."
            )
        if len(self.revoked_public_keys) > 1_024:
            raise CliHostTrustError(
                "CLI_SSH_TRUST_POLICY_INVALID", "SSH revoked-key list is too large."
            )
        all_keys = self.ca_public_keys + self.revoked_public_keys
        canonical = [
            _canonical_public_key(_public_key(item, label="SSH trust key")) for item in all_keys
        ]
        if len(set(canonical)) != len(canonical):
            raise CliHostTrustError(
                "CLI_SSH_TRUST_POLICY_INVALID", "SSH trust keys cannot contain duplicates."
            )


@dataclass(frozen=True, slots=True)
class ResolvedCliHostTrust:
    policy_id: str
    policy_sha256: str
    mode: CliHostTrustMode
    remote_host: str
    remote_port: int
    known_hosts: object
    allowed_host_fingerprints: frozenset[str]
    allowed_ca_fingerprints: frozenset[str]
    revoked_fingerprints: frozenset[str]

    def _same_endpoint(self, host: str, port: int) -> bool:
        return hmac.compare_digest(host, self.remote_host) and port == self.remote_port

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        del addr
        fingerprint = key.get_fingerprint("sha256")
        return (
            self._same_endpoint(host, port)
            and fingerprint not in self.revoked_fingerprints
            and fingerprint in self.allowed_host_fingerprints
        )

    def validate_host_ca_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        del addr
        fingerprint = key.get_fingerprint("sha256")
        return (
            self._same_endpoint(host, port)
            and fingerprint not in self.revoked_fingerprints
            and fingerprint in self.allowed_ca_fingerprints
        )


def _known_hosts_bytes(source: KnownHostsSource) -> bytes:
    try:
        data = source.read_bytes() if isinstance(source, Path) else source
    except OSError:
        raise CliHostTrustError(
            "CLI_SSH_KNOWN_HOSTS_READ_FAILED", "The known-hosts source could not be read."
        ) from None
    if not data or len(data) > _MAX_TRUST_MATERIAL_BYTES:
        raise CliHostTrustError(
            "CLI_SSH_KNOWN_HOSTS_INVALID", "Known-hosts data is empty or exceeds its limit."
        )
    return data


def resolve_cli_host_trust(
    policy: CliHostTrustPolicy,
    *,
    endpoint_id: str,
    remote_host: str,
    remote_port: int,
    now_ns: int | None = None,
) -> ResolvedCliHostTrust:
    """Resolve immutable trust material before credential resolution or transmission."""

    _validate_endpoint(remote_host, remote_port)
    if not endpoint_id.strip():
        raise CliHostTrustError(
            "CLI_SSH_TRUST_ENDPOINT_INVALID", "SSH trust endpoint_id is required."
        )
    revoked_keys = [
        _public_key(value, label="Revoked SSH key") for value in policy.revoked_public_keys
    ]
    revoked = frozenset(key.get_fingerprint("sha256") for key in revoked_keys)
    revoked_lines = "".join(
        "@revoked * " + _canonical_public_key(key).decode("ascii") + "\n" for key in revoked_keys
    )
    known_hosts: object = (
        asyncssh.import_known_hosts(revoked_lines) if revoked_lines else _EMPTY_KNOWN_HOSTS
    )
    host_fingerprints: frozenset[str] = frozenset()
    ca_fingerprints: frozenset[str] = frozenset()
    material: dict[str, object] = {
        "mode": policy.mode.value,
        "policy_id": policy.policy_id,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "revoked": sorted(revoked),
    }
    if policy.mode is CliHostTrustMode.PINNED_SHA256:
        assert policy.pinned_sha256 is not None
        if policy.pinned_sha256 in revoked:
            raise CliHostTrustError(
                "CLI_SSH_HOST_KEY_REVOKED", "The pinned SSH host key is revoked."
            )
        host_fingerprints = frozenset({policy.pinned_sha256})
        material["pinned_sha256"] = policy.pinned_sha256
    elif policy.mode is CliHostTrustMode.KNOWN_HOSTS:
        assert policy.known_hosts is not None
        data = _known_hosts_bytes(policy.known_hosts)
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            raise CliHostTrustError(
                "CLI_SSH_KNOWN_HOSTS_INVALID", "Known-hosts data must be ASCII."
            ) from None
        if any(line.lstrip().startswith("@cert-authority") for line in text.splitlines()):
            raise CliHostTrustError(
                "CLI_SSH_KNOWN_HOSTS_MODE_MISMATCH",
                "Host CA entries require the separate host-ca trust mode.",
            )
        text += "\n" + revoked_lines
        try:
            known_hosts = asyncssh.import_known_hosts(text)
        except (ValueError, KeyError):
            raise CliHostTrustError(
                "CLI_SSH_KNOWN_HOSTS_INVALID", "Known-hosts data could not be parsed."
            ) from None
        material["known_hosts_sha256"] = hashlib.sha256(data).hexdigest()
    elif policy.mode is CliHostTrustMode.HOST_CA:
        if remote_host not in policy.expected_principals:
            raise CliHostTrustError(
                "CLI_SSH_HOST_PRINCIPAL_REJECTED",
                "The endpoint host is outside the approved certificate principals.",
            )
        ca_keys = [_public_key(value, label="SSH host CA key") for value in policy.ca_public_keys]
        ca_fingerprints = frozenset(key.get_fingerprint("sha256") for key in ca_keys)
        if ca_fingerprints & revoked:
            raise CliHostTrustError(
                "CLI_SSH_HOST_CA_REVOKED", "An approved SSH host CA key is revoked."
            )
        material["ca_fingerprints"] = sorted(ca_fingerprints)
        material["expected_principals"] = policy.expected_principals
    else:
        approval = policy.tofu_approval
        assert approval is not None
        current = time.time_ns() if now_ns is None else now_ns
        if approval.endpoint_id != endpoint_id:
            raise CliHostTrustError(
                "CLI_SSH_TOFU_ENDPOINT_MISMATCH",
                "The TOFU approval belongs to another endpoint.",
            )
        if approval.remote_host != remote_host or approval.remote_port != remote_port:
            raise CliHostTrustError(
                "CLI_SSH_TOFU_ENDPOINT_MISMATCH",
                "The TOFU approval host or port does not match.",
            )
        if not approval.approved_at_ns <= current < approval.expires_at_ns:
            raise CliHostTrustError(
                "CLI_SSH_TOFU_APPROVAL_EXPIRED", "The TOFU approval is not currently valid."
            )
        if approval.sha256_fingerprint in revoked:
            raise CliHostTrustError(
                "CLI_SSH_HOST_KEY_REVOKED", "The approved TOFU host key is revoked."
            )
        host_fingerprints = frozenset({approval.sha256_fingerprint})
        material["tofu_approval_id"] = approval.approval_id
    policy_sha256 = hashlib.sha256(
        json.dumps(
            material,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    ).hexdigest()
    return ResolvedCliHostTrust(
        policy_id=policy.policy_id,
        policy_sha256=policy_sha256,
        mode=policy.mode,
        remote_host=remote_host,
        remote_port=remote_port,
        known_hosts=known_hosts,
        allowed_host_fingerprints=host_fingerprints,
        allowed_ca_fingerprints=ca_fingerprints,
        revoked_fingerprints=revoked,
    )


type AsyncSshConnector = Callable[..., Awaitable[Any]]


class _HostKeyObserver(asyncssh.SSHClient):
    def __init__(self, remote_host: str, remote_port: int) -> None:
        self._remote_host = remote_host
        self._remote_port = remote_port
        self.observation: CliHostKeyObservation | None = None

    def validate_host_public_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        del addr
        if host == self._remote_host and port == self._remote_port:
            self.observation = CliHostKeyObservation(
                remote_host=host,
                remote_port=port,
                key_type=key.get_algorithm(),
                sha256_fingerprint=key.get_fingerprint("sha256"),
                public_key_openssh=_canonical_public_key(key),
                observed_at_ns=time.time_ns(),
            )
        return False

    def validate_host_ca_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        del host, addr, port, key
        return False


async def observe_cli_host_key(
    remote_host: str,
    remote_port: int,
    *,
    connect_timeout_seconds: float = 10.0,
    algorithm_policy: CliSshAlgorithmPolicy = DEFAULT_CLI_SSH_ALGORITHM_POLICY,
    connector: AsyncSshConnector = asyncssh.connect,
) -> CliHostKeyObservation:
    """Observe a direct host key while deliberately rejecting it before authentication."""

    _validate_endpoint(remote_host, remote_port)
    if (
        isinstance(connect_timeout_seconds, bool)
        or not isinstance(connect_timeout_seconds, int | float)
        or not math.isfinite(connect_timeout_seconds)
        or connect_timeout_seconds <= 0
        or connect_timeout_seconds > 300
    ):
        raise CliHostTrustError(
            "CLI_SSH_TRUST_TIMEOUT_INVALID", "Host-key observation timeout is invalid."
        )
    observers: list[_HostKeyObserver] = []

    def client_factory() -> _HostKeyObserver:
        observer = _HostKeyObserver(remote_host, remote_port)
        observers.append(observer)
        return observer

    try:
        connection = await connector(
            remote_host,
            remote_port,
            config=None,
            known_hosts=_EMPTY_KNOWN_HOSTS,
            client_factory=client_factory,
            username="host-key-observer",
            password=None,
            client_keys=[],
            agent_path=None,
            password_auth=False,
            public_key_auth=False,
            kbdint_auth=False,
            host_based_auth=False,
            gss_auth=False,
            gss_kex=False,
            disable_trivial_auth=True,
            connect_timeout=connect_timeout_seconds,
            login_timeout=connect_timeout_seconds,
            kex_algs=algorithm_policy.kex_algorithms,
            server_host_key_algs=tuple(
                algorithm
                for algorithm in algorithm_policy.host_key_algorithms
                if "-cert-" not in algorithm
            ),
            encryption_algs=algorithm_policy.encryption_algorithms,
            mac_algs=algorithm_policy.mac_algorithms,
            compression_algs=("none",),
        )
    except asyncio.CancelledError:
        raise
    except asyncssh.HostKeyNotVerifiable:
        connection = None
    except Exception:
        raise CliHostTrustError(
            "CLI_SSH_HOST_KEY_OBSERVATION_FAILED",
            "The SSH host key could not be observed without authentication.",
        ) from None
    else:
        connection.close()
        await connection.wait_closed()
        raise CliHostTrustError(
            "CLI_SSH_HOST_KEY_OBSERVATION_UNSAFE",
            "Host-key observation unexpectedly reached an authenticated connection.",
        )
    observations = [observer.observation for observer in observers if observer.observation]
    if len(observations) != 1:
        raise CliHostTrustError(
            "CLI_SSH_HOST_KEY_OBSERVATION_FAILED",
            "Exactly one direct SSH host key was not observed.",
        )
    return observations[0]
