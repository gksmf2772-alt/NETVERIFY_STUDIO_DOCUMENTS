"""Fail-closed SNMP SET allowlist, approval, and legacy-profile policy."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .codec import SnmpValue, SnmpVarBind, parse_oid


class SnmpSetPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def snmp_value_fingerprint(value: SnmpValue) -> str:
    if not isinstance(value, SnmpValue):
        raise TypeError("value must be SnmpValue")
    return hashlib.sha256(bytes((value.tag,)) + value.raw).hexdigest()


@dataclass(frozen=True, slots=True)
class SnmpSetRule:
    oid: tuple[int, ...]
    allowed_tag: int
    allowed_value_fingerprints: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "oid", parse_oid(self.oid))
        if (
            isinstance(self.allowed_tag, bool)
            or not isinstance(self.allowed_tag, int)
            or not 0 <= self.allowed_tag <= 255
        ):
            raise ValueError("allowed SNMP tag must fit one octet")
        if not self.allowed_value_fingerprints:
            raise ValueError("SET rule requires at least one allowed value")
        for fingerprint in self.allowed_value_fingerprints:
            if (
                not isinstance(fingerprint, str)
                or len(fingerprint) != 64
                or any(character not in "0123456789abcdef" for character in fingerprint)
            ):
                raise ValueError("allowed value fingerprint must be lowercase SHA-256")


@dataclass(frozen=True, slots=True)
class SnmpSetApproval:
    approval_id: str
    plan_hash: str
    approver: str
    issued_at_ns: int
    expires_at_ns: int
    rollback_approved: bool
    no_auto_retry: bool

    def __post_init__(self) -> None:
        for label, value in (
            ("approval ID", self.approval_id),
            ("approver", self.approver),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label} is required")
        if (
            not isinstance(self.plan_hash, str)
            or len(self.plan_hash) != 64
            or any(character not in "0123456789abcdef" for character in self.plan_hash)
        ):
            raise ValueError("approval plan hash must be lowercase SHA-256")
        for label, value in (
            ("issued_at_ns", self.issued_at_ns),
            ("expires_at_ns", self.expires_at_ns),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be non-negative integer nanoseconds")
        if self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("approval expiry must be after issue time")
        if (
            not isinstance(self.rollback_approved, bool)
            or not isinstance(self.no_auto_retry, bool)
            or not self.rollback_approved
            or not self.no_auto_retry
        ):
            raise ValueError("SNMP SET approval must authorize rollback and no-auto-retry")


@dataclass(frozen=True, slots=True)
class SnmpSetPlan:
    action_id: str
    target_host: str
    target_port: int
    changes: tuple[SnmpVarBind, ...]
    rules: tuple[SnmpSetRule, ...]
    impact_plan: str
    recovery_plan: str

    def __post_init__(self) -> None:
        if not isinstance(self.action_id, str) or not self.action_id.strip():
            raise ValueError("SNMP SET action ID is required")
        try:
            ipaddress.ip_address(self.target_host)
        except ValueError as cause:
            raise ValueError("SNMP SET target must be a literal IP address") from cause
        if (
            isinstance(self.target_port, bool)
            or not isinstance(self.target_port, int)
            or not 1 <= self.target_port <= 65535
        ):
            raise ValueError("SNMP SET target port must be from 1 through 65535")
        if not self.changes or not self.rules:
            raise ValueError("SNMP SET plan requires changes and allowlist rules")
        if any(not isinstance(change, SnmpVarBind) for change in self.changes):
            raise TypeError("SNMP SET changes must be SnmpVarBind values")
        if any(not isinstance(rule, SnmpSetRule) for rule in self.rules):
            raise TypeError("SNMP SET rules must be SnmpSetRule values")
        if len({change.oid for change in self.changes}) != len(self.changes):
            raise ValueError("SNMP SET plan contains duplicate OIDs")
        if len({rule.oid for rule in self.rules}) != len(self.rules):
            raise ValueError("SNMP SET plan contains duplicate allowlist rules")
        for label, value in (
            ("impact plan", self.impact_plan),
            ("recovery plan", self.recovery_plan),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"SNMP SET {label} is required")

    def canonical_payload(self) -> dict[str, object]:
        return {
            "action_id": self.action_id,
            "changes": [
                {
                    "oid": change.oid_text,
                    "tag": change.value.tag,
                    "value_sha256": snmp_value_fingerprint(change.value),
                }
                for change in self.changes
            ],
            "impact_plan": self.impact_plan,
            "recovery_plan": self.recovery_plan,
            "target_host": self.target_host,
            "target_port": self.target_port,
        }

    @property
    def plan_hash(self) -> str:
        encoded = json.dumps(
            self.canonical_payload(),
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class SnmpLegacyPolicy:
    policy_id: str
    allowed_target_cidr: str
    allowed_versions: tuple[str, ...]
    secret_policy_id: str
    warning_acknowledged: bool
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        for label, value in (
            ("policy ID", self.policy_id),
            ("secret policy ID", self.secret_policy_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label} is required")
        try:
            ipaddress.ip_network(self.allowed_target_cidr, strict=True)
        except ValueError as cause:
            raise ValueError("legacy policy target CIDR is invalid") from cause
        if not self.allowed_versions or any(
            version not in {"v1", "v2c"} for version in self.allowed_versions
        ):
            raise ValueError("legacy policy versions must be v1 and/or v2c")
        if not isinstance(self.warning_acknowledged, bool) or not self.warning_acknowledged:
            raise ValueError("legacy protocol warning must be acknowledged")
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or self.issued_at_ns < 0
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ValueError("legacy policy issue/expiry time is invalid")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("legacy policy signature must be Ed25519 64 bytes")

    def canonical_bytes(self) -> bytes:
        payload = {
            "allowed_target_cidr": self.allowed_target_cidr,
            "allowed_versions": list(self.allowed_versions),
            "expires_at_ns": self.expires_at_ns,
            "issued_at_ns": self.issued_at_ns,
            "policy_id": self.policy_id,
            "secret_policy_id": self.secret_policy_id,
            "warning_acknowledged": self.warning_acknowledged,
        }
        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")


def sign_legacy_policy(
    *,
    policy_id: str,
    allowed_target_cidr: str,
    allowed_versions: tuple[str, ...],
    secret_policy_id: str,
    warning_acknowledged: bool,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> SnmpLegacyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("legacy policy signer must be Ed25519PrivateKey")
    unsigned = SnmpLegacyPolicy(
        policy_id,
        allowed_target_cidr,
        allowed_versions,
        secret_policy_id,
        warning_acknowledged,
        issued_at_ns,
        expires_at_ns,
        b"\x00" * 64,
    )
    return SnmpLegacyPolicy(
        policy_id,
        allowed_target_cidr,
        allowed_versions,
        secret_policy_id,
        warning_acknowledged,
        issued_at_ns,
        expires_at_ns,
        private_key.sign(unsigned.canonical_bytes()),
    )


def validate_set_preflight(
    plan: SnmpSetPlan,
    approval: SnmpSetApproval,
    *,
    now_ns: int,
    actual_host: str,
    actual_port: int,
    version: str,
    legacy_policy: SnmpLegacyPolicy | None = None,
    legacy_policy_public_key: Ed25519PublicKey | None = None,
) -> None:
    if not isinstance(plan, SnmpSetPlan) or not isinstance(approval, SnmpSetApproval):
        raise TypeError("SET preflight requires plan and approval")
    if isinstance(now_ns, bool) or not isinstance(now_ns, int) or now_ns < 0:
        raise ValueError("SET preflight time must be non-negative integer nanoseconds")
    if (plan.target_host, plan.target_port) != (actual_host, actual_port):
        raise SnmpSetPolicyError(
            "SNMP_SET_TARGET_MISMATCH",
            "approved SNMP SET target does not match the live manager",
        )
    if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
        raise SnmpSetPolicyError(
            "SNMP_SET_APPROVAL_EXPIRED",
            "SNMP SET approval is not currently valid",
        )
    if approval.plan_hash != plan.plan_hash:
        raise SnmpSetPolicyError(
            "SNMP_SET_APPROVAL_HASH_MISMATCH",
            "SNMP SET approval is not bound to this exact plan",
        )
    rules = {rule.oid: rule for rule in plan.rules}
    for change in plan.changes:
        rule = rules.get(change.oid)
        if rule is None:
            raise SnmpSetPolicyError(
                "SNMP_SET_OID_NOT_ALLOWED",
                "SNMP SET OID is not allowlisted",
            )
        if change.value.tag != rule.allowed_tag:
            raise SnmpSetPolicyError(
                "SNMP_SET_TYPE_NOT_ALLOWED",
                "SNMP SET value type is not allowlisted",
            )
        if snmp_value_fingerprint(change.value) not in rule.allowed_value_fingerprints:
            raise SnmpSetPolicyError(
                "SNMP_SET_VALUE_NOT_ALLOWED",
                "SNMP SET value is not allowlisted",
            )
    if version in {"v1", "v2c"}:
        _validate_legacy_policy(
            legacy_policy,
            legacy_policy_public_key,
            now_ns=now_ns,
            target_host=actual_host,
            version=version,
        )
    elif version != "v3":
        raise SnmpSetPolicyError(
            "SNMP_SET_VERSION_UNSUPPORTED",
            "SNMP SET version is unsupported",
        )


def _validate_legacy_policy(
    policy: SnmpLegacyPolicy | None,
    public_key: Ed25519PublicKey | None,
    *,
    now_ns: int,
    target_host: str,
    version: str,
) -> None:
    if policy is None or public_key is None:
        raise SnmpSetPolicyError(
            "SNMP_LEGACY_POLICY_REQUIRED",
            "v1/v2c SNMP SET requires a signed legacy policy",
        )
    if not isinstance(policy, SnmpLegacyPolicy) or not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("legacy policy and Ed25519 public key are required")
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise SnmpSetPolicyError(
            "SNMP_LEGACY_POLICY_EXPIRED",
            "legacy SNMP policy is not currently valid",
        )
    if version not in policy.allowed_versions:
        raise SnmpSetPolicyError(
            "SNMP_LEGACY_VERSION_NOT_ALLOWED",
            "legacy policy does not allow this SNMP version",
        )
    if ipaddress.ip_address(target_host) not in ipaddress.ip_network(
        policy.allowed_target_cidr,
        strict=True,
    ):
        raise SnmpSetPolicyError(
            "SNMP_LEGACY_TARGET_NOT_ALLOWED",
            "SNMP target is outside the signed lab CIDR",
        )
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature as cause:
        raise SnmpSetPolicyError(
            "SNMP_LEGACY_SIGNATURE_INVALID",
            "legacy SNMP policy signature did not verify",
        ) from cause
