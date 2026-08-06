"""Signed lab policy for the local SNMP v1/v2c agent."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class SnmpAgentPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpAgentLegacyPolicy:
    policy_id: str
    listener_host: str
    listener_port: int
    client_cidr: str
    allowed_versions: tuple[str, ...]
    secret_policy_id: str
    safety_classes: tuple[str, ...]
    max_rate_per_second: float
    max_response_bytes: int
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        for label, value in (
            ("policy ID", self.policy_id),
            ("secret policy ID", self.secret_policy_id),
            ("lease ID", self.lease_id),
        ):
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"{label} is required")
        try:
            listener = ipaddress.ip_address(self.listener_host)
            clients = ipaddress.ip_network(self.client_cidr, strict=True)
        except ValueError as cause:
            raise ValueError("SNMP agent policy addresses must be IP literals") from cause
        if listener.version != clients.version:
            raise ValueError("SNMP agent listener and client CIDR versions must match")
        if (
            isinstance(self.listener_port, bool)
            or not isinstance(self.listener_port, int)
            or not 1 <= self.listener_port <= 65535
        ):
            raise ValueError("SNMP agent listener port must be from 1 through 65535")
        if not self.allowed_versions or any(
            version not in {"v1", "v2c"} for version in self.allowed_versions
        ):
            raise ValueError("SNMP agent versions must be v1 and/or v2c")
        if tuple(sorted(self.safety_classes)) != (
            "EXTERNAL_LISTENER",
            "LEGACY_PROTOCOL",
        ):
            raise ValueError("SNMP agent policy requires both listener safety classes")
        if (
            isinstance(self.max_rate_per_second, bool)
            or not isinstance(self.max_rate_per_second, int | float)
            or self.max_rate_per_second <= 0
        ):
            raise ValueError("SNMP agent policy rate must be positive")
        if (
            isinstance(self.max_response_bytes, bool)
            or not isinstance(self.max_response_bytes, int)
            or not 64 <= self.max_response_bytes <= 65507
        ):
            raise ValueError("SNMP agent response limit must be from 64 through 65507")
        for label, value in (
            ("issued_at_ns", self.issued_at_ns),
            ("expires_at_ns", self.expires_at_ns),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be non-negative integer nanoseconds")
        if self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("SNMP agent policy expiry must be after issue time")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("SNMP agent policy signature must be Ed25519 64 bytes")

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "allowed_versions": list(self.allowed_versions),
                "client_cidr": self.client_cidr,
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "lease_id": self.lease_id,
                "listener_host": self.listener_host,
                "listener_port": self.listener_port,
                "max_rate_per_second": self.max_rate_per_second,
                "max_response_bytes": self.max_response_bytes,
                "policy_id": self.policy_id,
                "safety_classes": list(self.safety_classes),
                "secret_policy_id": self.secret_policy_id,
            },
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


def sign_agent_legacy_policy(
    *,
    policy_id: str,
    listener_host: str,
    listener_port: int,
    client_cidr: str,
    allowed_versions: tuple[str, ...],
    secret_policy_id: str,
    max_rate_per_second: float,
    max_response_bytes: int,
    lease_id: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> SnmpAgentLegacyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("SNMP agent policy signer must be Ed25519PrivateKey")
    unsigned = SnmpAgentLegacyPolicy(
        policy_id=policy_id,
        listener_host=listener_host,
        listener_port=listener_port,
        client_cidr=client_cidr,
        allowed_versions=allowed_versions,
        secret_policy_id=secret_policy_id,
        safety_classes=("EXTERNAL_LISTENER", "LEGACY_PROTOCOL"),
        max_rate_per_second=max_rate_per_second,
        max_response_bytes=max_response_bytes,
        lease_id=lease_id,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        signature=b"\0" * 64,
    )
    return SnmpAgentLegacyPolicy(
        policy_id=unsigned.policy_id,
        listener_host=unsigned.listener_host,
        listener_port=unsigned.listener_port,
        client_cidr=unsigned.client_cidr,
        allowed_versions=unsigned.allowed_versions,
        secret_policy_id=unsigned.secret_policy_id,
        safety_classes=unsigned.safety_classes,
        max_rate_per_second=unsigned.max_rate_per_second,
        max_response_bytes=unsigned.max_response_bytes,
        lease_id=unsigned.lease_id,
        issued_at_ns=unsigned.issued_at_ns,
        expires_at_ns=unsigned.expires_at_ns,
        signature=private_key.sign(unsigned.canonical_bytes()),
    )


def validate_agent_legacy_policy(
    policy: SnmpAgentLegacyPolicy | None,
    public_key: Ed25519PublicKey | None,
    *,
    now_ns: int,
    listener_host: str,
    listener_port: int,
    secret_policy_id: str,
) -> None:
    if policy is None or public_key is None:
        raise SnmpAgentPolicyError(
            "SNMP_AGENT_LEGACY_POLICY_REQUIRED",
            "legacy SNMP agent requires a signed safety policy",
        )
    if not isinstance(policy, SnmpAgentLegacyPolicy) or not isinstance(
        public_key, Ed25519PublicKey
    ):
        raise TypeError("SNMP agent policy and Ed25519 public key are required")
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise SnmpAgentPolicyError(
            "SNMP_AGENT_POLICY_EXPIRED",
            "SNMP agent safety policy or lease is not currently valid",
        )
    if (listener_host, listener_port) != (policy.listener_host, policy.listener_port):
        raise SnmpAgentPolicyError(
            "SNMP_AGENT_LISTENER_MISMATCH",
            "SNMP agent listener does not match the signed endpoint",
        )
    if secret_policy_id != policy.secret_policy_id:
        raise SnmpAgentPolicyError(
            "SNMP_AGENT_SECRET_POLICY_MISMATCH",
            "SNMP agent secret policy does not match the signed policy",
        )
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature as cause:
        raise SnmpAgentPolicyError(
            "SNMP_AGENT_POLICY_SIGNATURE_INVALID",
            "SNMP agent safety policy signature did not verify",
        ) from cause
