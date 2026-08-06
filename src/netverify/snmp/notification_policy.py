"""Signed safety policy for legacy SNMP notification traffic."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class SnmpNotificationPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpNotificationLegacyPolicy:
    policy_id: str
    direction: Literal["receiver", "originator"]
    allowed_cidr: str
    allowed_versions: tuple[str, ...]
    secret_policy_id: str
    safety_classes: tuple[str, ...]
    max_count: int
    max_rate_per_second: float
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
        if self.direction not in {"receiver", "originator"}:
            raise ValueError("notification policy direction is invalid")
        try:
            ipaddress.ip_network(self.allowed_cidr, strict=True)
        except ValueError as cause:
            raise ValueError("notification policy CIDR is invalid") from cause
        if not self.allowed_versions or any(
            version not in {"v1", "v2c"} for version in self.allowed_versions
        ):
            raise ValueError("legacy notification versions must be v1 and/or v2c")
        expected_classes = (
            ("EXTERNAL_LISTENER", "LEGACY_PROTOCOL")
            if self.direction == "receiver"
            else ("LEGACY_PROTOCOL", "TEST_TRAFFIC")
        )
        if tuple(sorted(self.safety_classes)) != expected_classes:
            raise ValueError("notification policy safety classes do not match its direction")
        if (
            isinstance(self.max_count, bool)
            or not isinstance(self.max_count, int)
            or self.max_count < 1
        ):
            raise ValueError("notification policy max_count must be positive")
        if (
            isinstance(self.max_rate_per_second, bool)
            or not isinstance(self.max_rate_per_second, int | float)
            or self.max_rate_per_second <= 0
        ):
            raise ValueError("notification policy rate must be positive")
        for label, value in (
            ("issued_at_ns", self.issued_at_ns),
            ("expires_at_ns", self.expires_at_ns),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be non-negative integer nanoseconds")
        if self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("notification policy expiry must be after issue time")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("notification policy signature must be Ed25519 64 bytes")

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "allowed_cidr": self.allowed_cidr,
                "allowed_versions": list(self.allowed_versions),
                "direction": self.direction,
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "lease_id": self.lease_id,
                "max_count": self.max_count,
                "max_rate_per_second": self.max_rate_per_second,
                "policy_id": self.policy_id,
                "safety_classes": list(self.safety_classes),
                "secret_policy_id": self.secret_policy_id,
            },
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


def sign_notification_legacy_policy(
    *,
    policy_id: str,
    direction: Literal["receiver", "originator"],
    allowed_cidr: str,
    allowed_versions: tuple[str, ...],
    secret_policy_id: str,
    max_count: int,
    max_rate_per_second: float,
    lease_id: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> SnmpNotificationLegacyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("notification policy signer must be Ed25519PrivateKey")
    safety_classes = (
        ("EXTERNAL_LISTENER", "LEGACY_PROTOCOL")
        if direction == "receiver"
        else ("LEGACY_PROTOCOL", "TEST_TRAFFIC")
    )
    unsigned = SnmpNotificationLegacyPolicy(
        policy_id=policy_id,
        direction=direction,
        allowed_cidr=allowed_cidr,
        allowed_versions=allowed_versions,
        secret_policy_id=secret_policy_id,
        safety_classes=safety_classes,
        max_count=max_count,
        max_rate_per_second=max_rate_per_second,
        lease_id=lease_id,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        signature=b"\0" * 64,
    )
    return SnmpNotificationLegacyPolicy(
        policy_id=unsigned.policy_id,
        direction=unsigned.direction,
        allowed_cidr=unsigned.allowed_cidr,
        allowed_versions=unsigned.allowed_versions,
        secret_policy_id=unsigned.secret_policy_id,
        safety_classes=unsigned.safety_classes,
        max_count=unsigned.max_count,
        max_rate_per_second=unsigned.max_rate_per_second,
        lease_id=unsigned.lease_id,
        issued_at_ns=unsigned.issued_at_ns,
        expires_at_ns=unsigned.expires_at_ns,
        signature=private_key.sign(unsigned.canonical_bytes()),
    )


def validate_notification_legacy_policy(
    policy: SnmpNotificationLegacyPolicy | None,
    public_key: Ed25519PublicKey | None,
    *,
    direction: Literal["receiver", "originator"],
    now_ns: int,
    address: str,
    version: str,
    secret_policy_id: str,
    requested_count: int = 1,
    requested_rate_per_second: float = 1.0,
) -> None:
    if policy is None or public_key is None:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_LEGACY_POLICY_REQUIRED",
            "legacy SNMP notification requires a signed safety policy",
        )
    if not isinstance(policy, SnmpNotificationLegacyPolicy) or not isinstance(
        public_key,
        Ed25519PublicKey,
    ):
        raise TypeError("notification policy and Ed25519 public key are required")
    if policy.direction != direction:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_POLICY_DIRECTION_MISMATCH",
            "notification policy direction does not match the operation",
        )
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_POLICY_EXPIRED",
            "notification safety policy or lease is not currently valid",
        )
    if version not in policy.allowed_versions:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_VERSION_NOT_ALLOWED",
            "notification version is not allowed by policy",
        )
    if secret_policy_id != policy.secret_policy_id:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_SECRET_POLICY_MISMATCH",
            "notification secret policy does not match the signed policy",
        )
    try:
        selected_address = ipaddress.ip_address(address)
    except ValueError as cause:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_ADDRESS_INVALID",
            "notification address is not an IP literal",
        ) from cause
    if selected_address not in ipaddress.ip_network(policy.allowed_cidr, strict=True):
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_ADDRESS_NOT_ALLOWED",
            "notification address is outside the signed lab CIDR",
        )
    if requested_count > policy.max_count:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_COUNT_NOT_ALLOWED",
            "notification count exceeds the signed limit",
        )
    if requested_rate_per_second > policy.max_rate_per_second:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_RATE_NOT_ALLOWED",
            "notification rate exceeds the signed limit",
        )
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature as cause:
        raise SnmpNotificationPolicyError(
            "SNMP_NOTIFICATION_POLICY_SIGNATURE_INVALID",
            "notification safety policy signature did not verify",
        ) from cause
