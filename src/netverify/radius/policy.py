"""Secret-safe RADIUS identities, ordered policy, and signed listener leases."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import secrets
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from netverify.security import SecretValue

REQUIRED_SAFETY_CLASSES = ("AAA_DECISION", "EXTERNAL_LISTENER", "LEGACY_PROTOCOL")
STRICT_DRAFT_SNAPSHOT = "draft-ietf-radext-deprecating-radius-10"


class RadiusPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class RadiusDictionaryEntry:
    name: str
    attribute_type: int
    value_kind: str
    vendor_id: int | None = None
    vendor_type: int | None = None

    def __post_init__(self) -> None:
        _text(self.name, "dictionary entry name")
        if not 1 <= self.attribute_type <= 255:
            raise ValueError("RADIUS dictionary attribute type is invalid")
        if self.value_kind not in {"bytes", "text", "integer", "ipv4", "vsa"}:
            raise ValueError("RADIUS dictionary value kind is invalid")
        if self.attribute_type == 26:
            if self.vendor_id is None or self.vendor_type is None:
                raise ValueError("RADIUS VSA dictionary entry requires vendor ID/type")
        elif self.vendor_id is not None or self.vendor_type is not None:
            raise ValueError("only RADIUS VSA entries may define vendor ID/type")


@dataclass(frozen=True, slots=True)
class RadiusDictionaryMetadata:
    version: str
    source: str
    source_sha256: str
    provenance: str
    entries: tuple[RadiusDictionaryEntry, ...] = ()

    def __post_init__(self) -> None:
        for value, name in (
            (self.version, "version"),
            (self.source, "source"),
            (self.provenance, "provenance"),
        ):
            _text(value, f"dictionary {name}")
        _sha256(self.source_sha256, "dictionary source hash")
        identities = tuple(
            (item.attribute_type, item.vendor_id, item.vendor_type) for item in self.entries
        )
        if len(identities) != len(set(identities)):
            raise ValueError("RADIUS dictionary entries must be unique")
        if len({item.name for item in self.entries}) != len(self.entries):
            raise ValueError("RADIUS dictionary names must be unique")

    @property
    def profile_sha256(self) -> str:
        return _json_hash(
            {
                "entries": [
                    {
                        "attribute_type": item.attribute_type,
                        "name": item.name,
                        "value_kind": item.value_kind,
                        "vendor_id": item.vendor_id,
                        "vendor_type": item.vendor_type,
                    }
                    for item in self.entries
                ],
                "provenance": self.provenance,
                "source": self.source,
                "source_sha256": self.source_sha256,
                "type": "netverify.radius.dictionary.v1",
                "version": self.version,
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusClientBinding:
    client_id: str
    source_cidrs: tuple[str, ...]
    secret_reference: str
    shared_secret: SecretValue
    role: str = "primary"
    failover_group: str = "default"

    def __post_init__(self) -> None:
        _text(self.client_id, "client ID")
        _text(self.secret_reference, "secret reference")
        _text(self.failover_group, "failover group")
        if not isinstance(self.shared_secret, SecretValue):
            raise TypeError("RADIUS shared secret must be SecretValue")
        if self.role not in {"primary", "secondary"}:
            raise ValueError("RADIUS client role must be primary or secondary")
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in self.source_cidrs)
        if not networks or tuple(str(item) for item in networks) != self.source_cidrs:
            raise ValueError("RADIUS client CIDRs must be non-empty and canonical")

    def contains(self, address: ipaddress._BaseAddress) -> bool:
        return any(address in ipaddress.ip_network(cidr) for cidr in self.source_cidrs)


@dataclass(frozen=True, slots=True)
class RadiusUser:
    username: str
    groups: tuple[str, ...]
    password_salt: bytes
    password_digest: bytes
    password_iterations: int
    chap_secret: SecretValue | None = None

    @classmethod
    def from_secret(
        cls,
        username: str,
        password: SecretValue,
        *,
        groups: tuple[str, ...] = (),
        enable_chap: bool = False,
        iterations: int = 200_000,
    ) -> RadiusUser:
        if not isinstance(password, SecretValue):
            raise TypeError("RADIUS password must be SecretValue")
        raw = password.reveal_bytes()
        salt = secrets.token_bytes(16)
        try:
            digest = hashlib.pbkdf2_hmac("sha256", raw, salt, iterations, dklen=32)
            chap = SecretValue(raw) if enable_chap else None
        finally:
            _wipe(raw)
        return cls(username, groups, salt, digest, iterations, chap)

    def __post_init__(self) -> None:
        _text(self.username, "username")
        if len(self.groups) != len(set(self.groups)) or any(not item for item in self.groups):
            raise ValueError("RADIUS groups must be unique non-empty values")
        if (
            len(self.password_salt) < 16
            or len(self.password_digest) != 32
            or self.password_iterations < 100_000
        ):
            raise ValueError("RADIUS password verifier is invalid")
        if self.chap_secret is not None and not isinstance(self.chap_secret, SecretValue):
            raise TypeError("RADIUS CHAP secret must be SecretValue")

    def verify_password(self, candidate: bytes) -> bool:
        digest = hashlib.pbkdf2_hmac(
            "sha256", candidate, self.password_salt, self.password_iterations, dklen=32
        )
        return hmac.compare_digest(digest, self.password_digest)

    def verify_chap(self, chap_id: int, response: bytes, challenge: bytes) -> bool:
        if self.chap_secret is None or len(response) != 16:
            return False
        raw = self.chap_secret.reveal_bytes()
        try:
            expected = hashlib.md5(
                bytes((chap_id,)) + raw + challenge, usedforsecurity=False
            ).digest()
            return hmac.compare_digest(expected, response)
        finally:
            _wipe(raw)


@dataclass(frozen=True, slots=True)
class RadiusAvpPredicate:
    attribute_type: int
    expected_value: bytes
    vendor_id: int | None = None
    vendor_type: int | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.attribute_type <= 255 or len(self.expected_value) > 253:
            raise ValueError("RADIUS AVP predicate is invalid")


@dataclass(frozen=True, slots=True)
class RadiusAccessRule:
    rule_id: str
    outcome: str
    client_ids: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    nas_identifiers: tuple[str, ...] = ()
    nas_ips: tuple[str, ...] = ()
    service_types: tuple[int, ...] = ()
    avp_predicates: tuple[RadiusAvpPredicate, ...] = ()
    response_attributes: tuple[bytes, ...] = ()
    challenge_message: str = "Additional authentication required"

    def __post_init__(self) -> None:
        _text(self.rule_id, "rule ID")
        if self.outcome not in {"accept", "reject", "challenge"}:
            raise ValueError("RADIUS rule outcome must be accept, reject, or challenge")
        for values in (self.client_ids, self.users, self.groups, self.nas_identifiers):
            if len(values) != len(set(values)) or any(not item for item in values):
                raise ValueError("RADIUS rule selectors must be unique non-empty values")
        for item in self.nas_ips:
            ipaddress.ip_address(item)
        if len(self.service_types) != len(set(self.service_types)):
            raise ValueError("RADIUS service selectors must be unique")
        if any(len(item) < 2 or item[1] != len(item) for item in self.response_attributes):
            raise ValueError("RADIUS response attributes must be encoded TLVs")

    def matches(
        self,
        *,
        client_id: str,
        username: str,
        groups: tuple[str, ...],
        nas_identifier: str,
        nas_ip: str,
        service_type: int | None,
        attributes: tuple[object, ...],
    ) -> tuple[bool, tuple[str, ...]]:
        predicates = all(
            any(
                getattr(item, "type", None) == predicate.attribute_type
                and getattr(item, "value", None) == predicate.expected_value
                and (
                    predicate.vendor_id is None
                    or getattr(item, "vendor_id", None) == predicate.vendor_id
                )
                and (
                    predicate.vendor_type is None
                    or getattr(item, "vendor_type", None) == predicate.vendor_type
                )
                for item in attributes
            )
            for predicate in self.avp_predicates
        )
        checks = (
            ("client", not self.client_ids or client_id in self.client_ids),
            ("user", not self.users or username in self.users),
            ("group", not self.groups or bool(set(groups) & set(self.groups))),
            ("nas_id", not self.nas_identifiers or nas_identifier in self.nas_identifiers),
            ("nas_ip", not self.nas_ips or nas_ip in self.nas_ips),
            ("service", not self.service_types or service_type in self.service_types),
            ("avp", predicates),
        )
        return all(value for _, value in checks), tuple(
            f"{name}={'match' if value else 'miss'}" for name, value in checks
        )


@dataclass(frozen=True, slots=True)
class RadiusPolicySet:
    clients: tuple[RadiusClientBinding, ...]
    users: tuple[RadiusUser, ...]
    access_rules: tuple[RadiusAccessRule, ...]
    dictionary: RadiusDictionaryMetadata

    def __post_init__(self) -> None:
        if not self.clients or len({item.client_id for item in self.clients}) != len(self.clients):
            raise ValueError("RADIUS policy requires unique clients")
        if len({item.username for item in self.users}) != len(self.users):
            raise ValueError("RADIUS usernames must be unique")
        if not self.access_rules or len({item.rule_id for item in self.access_rules}) != len(
            self.access_rules
        ):
            raise ValueError("RADIUS policy requires unique ordered rules")
        networks: list[tuple[str, ipaddress._BaseNetwork]] = []
        for client in self.clients:
            for cidr in client.source_cidrs:
                current = ipaddress.ip_network(cidr)
                if any(
                    current.version == other.version and current.overlaps(other)
                    for _, other in networks
                ):
                    raise ValueError("RADIUS client source bindings overlap")
                networks.append((client.client_id, current))

    def client_for(self, address: str) -> RadiusClientBinding | None:
        parsed = ipaddress.ip_address(address)
        return next((item for item in self.clients if item.contains(parsed)), None)

    def user_for(self, username: str) -> RadiusUser | None:
        return next((item for item in self.users if item.username == username), None)

    @property
    def profile_sha256(self) -> str:
        return _json_hash(
            {
                "clients": [
                    {
                        "client_id": item.client_id,
                        "failover_group": item.failover_group,
                        "role": item.role,
                        "secret_reference": item.secret_reference,
                        "source_cidrs": list(item.source_cidrs),
                    }
                    for item in self.clients
                ],
                "dictionary_sha256": self.dictionary.profile_sha256,
                "rules": [
                    {
                        "avp_predicates": [
                            {
                                "attribute_type": predicate.attribute_type,
                                "expected_value_sha256": hashlib.sha256(
                                    predicate.expected_value
                                ).hexdigest(),
                                "vendor_id": predicate.vendor_id,
                                "vendor_type": predicate.vendor_type,
                            }
                            for predicate in item.avp_predicates
                        ],
                        "challenge_message_sha256": hashlib.sha256(
                            item.challenge_message.encode("utf-8")
                        ).hexdigest(),
                        "client_ids": list(item.client_ids),
                        "groups": list(item.groups),
                        "nas_identifiers": list(item.nas_identifiers),
                        "nas_ips": list(item.nas_ips),
                        "outcome": item.outcome,
                        "response_attributes_sha256": [
                            hashlib.sha256(value).hexdigest() for value in item.response_attributes
                        ],
                        "rule_id": item.rule_id,
                        "service_types": list(item.service_types),
                        "users": list(item.users),
                    }
                    for item in self.access_rules
                ],
                "type": "netverify.radius.policy-set.v1",
                "users": [
                    {
                        "groups": list(item.groups),
                        "username": item.username,
                        "verifier_sha256": hashlib.sha256(item.password_digest).hexdigest(),
                    }
                    for item in self.users
                ],
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusStrictDraftApproval:
    snapshot: str
    published_date: str
    content_sha256: str
    applicable_clauses: tuple[str, ...]
    approver_role: str
    signature: bytes

    def __post_init__(self) -> None:
        if self.snapshot != STRICT_DRAFT_SNAPSHOT or self.published_date != "2026-07-03":
            raise ValueError("RADIUS strict approval must pin the project draft -10 snapshot")
        _sha256(self.content_sha256, "strict draft content hash")
        if self.approver_role != "O-02" or not self.applicable_clauses:
            raise ValueError("RADIUS strict approval requires O-02 and applicable clauses")
        if len(self.signature) != 64:
            raise ValueError("RADIUS strict approval signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return _json_bytes(
            {
                "applicable_clauses": list(self.applicable_clauses),
                "approver_role": self.approver_role,
                "content_sha256": self.content_sha256,
                "published_date": self.published_date,
                "snapshot": self.snapshot,
            }
        )

    def validate(self, public_key: Ed25519PublicKey) -> None:
        try:
            public_key.verify(self.signature, self.canonical_bytes())
        except InvalidSignature as cause:
            raise RadiusPolicyError(
                "radius_strict_approval_signature", "strict draft approval signature is invalid"
            ) from cause


@dataclass(frozen=True, slots=True)
class RadiusLegacyMissingMaPolicy:
    policy_id: str
    client_cidrs: tuple[str, ...]
    reason: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        _text(self.policy_id, "legacy policy ID")
        _text(self.reason, "legacy policy reason")
        networks = tuple(ipaddress.ip_network(item, strict=False) for item in self.client_cidrs)
        if not networks or tuple(str(item) for item in networks) != self.client_cidrs:
            raise ValueError("RADIUS legacy exception CIDRs must be non-empty and canonical")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("RADIUS legacy exception time window is invalid")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("RADIUS legacy exception signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return _json_bytes(
            {
                "client_cidrs": list(self.client_cidrs),
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "policy_id": self.policy_id,
                "reason": self.reason,
            }
        )

    def allows(self, address: str, now_ns: int, public_key: Ed25519PublicKey) -> bool:
        if not self.issued_at_ns <= now_ns < self.expires_at_ns:
            return False
        try:
            public_key.verify(self.signature, self.canonical_bytes())
        except InvalidSignature:
            return False
        parsed = ipaddress.ip_address(address)
        return any(parsed in ipaddress.ip_network(item) for item in self.client_cidrs)


def sign_radius_legacy_missing_ma_policy(
    *,
    policy_id: str,
    client_cidrs: tuple[str, ...],
    reason: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> RadiusLegacyMissingMaPolicy:
    unsigned = RadiusLegacyMissingMaPolicy(
        policy_id, client_cidrs, reason, issued_at_ns, expires_at_ns, bytes(64)
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


@dataclass(frozen=True, slots=True)
class RadiusSafetyPolicy:
    policy_id: str
    listener_host: str
    listener_port: int
    client_cidrs: tuple[str, ...]
    secret_policy_id: str
    aaa_policy_sha256: str
    dictionary_sha256: str
    fault_profile_sha256: str
    safety_classes: tuple[str, ...]
    firewall_scope_id: str
    max_rate_per_second: float
    max_packets: int
    max_packet_bytes: int
    max_cache_entries: int
    max_state_entries: int
    max_ledger_entries: int
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        host = ipaddress.ip_address(self.listener_host)
        if host.is_unspecified or host.is_multicast or not 0 <= self.listener_port <= 65535:
            raise ValueError("RADIUS listener endpoint is invalid")
        if tuple(sorted(self.safety_classes)) != REQUIRED_SAFETY_CLASSES:
            raise ValueError("RADIUS server requires all three safety classes")
        networks = tuple(ipaddress.ip_network(item, strict=False) for item in self.client_cidrs)
        if not networks or tuple(str(item) for item in networks) != self.client_cidrs:
            raise ValueError("RADIUS signed client CIDRs must be non-empty and canonical")
        if any(item.version != host.version for item in networks):
            raise ValueError("RADIUS signed client CIDRs must match listener family")
        for value, label in (
            (self.aaa_policy_sha256, "AAA policy hash"),
            (self.dictionary_sha256, "dictionary hash"),
            (self.fault_profile_sha256, "fault profile hash"),
        ):
            _sha256(value, label)
        if not math.isfinite(self.max_rate_per_second) or self.max_rate_per_second <= 0:
            raise ValueError("RADIUS request rate must be finite and positive")
        if any(
            getattr(self, name) <= 0
            for name in (
                "max_packets",
                "max_packet_bytes",
                "max_cache_entries",
                "max_state_entries",
                "max_ledger_entries",
            )
        ):
            raise ValueError("RADIUS bounded limits must be positive")
        if (
            self.max_packet_bytes > 4095
            or self.expires_at_ns <= self.issued_at_ns
            or len(self.signature) != 64
        ):
            raise ValueError("RADIUS safety policy bounds, time, or signature are invalid")

    def canonical_bytes(self) -> bytes:
        return _json_bytes(
            {
                name: (list(value) if isinstance(value, tuple) else value)
                for name, value in (
                    (field, getattr(self, field))
                    for field in self.__dataclass_fields__
                    if field != "signature"
                )
            }
        )


def sign_radius_safety_policy(
    *, private_key: Ed25519PrivateKey, **values: object
) -> RadiusSafetyPolicy:
    unsigned = RadiusSafetyPolicy(
        **values, safety_classes=REQUIRED_SAFETY_CLASSES, signature=bytes(64)
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


def validate_radius_safety_policy(
    policy: RadiusSafetyPolicy,
    public_key: Ed25519PublicKey,
    *,
    now_ns: int,
    listener_host: str,
    listener_port: int,
    secret_policy_id: str,
    policy_set: RadiusPolicySet,
    fault_profile_sha256: str,
) -> None:
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise RadiusPolicyError("radius_policy_expired", "RADIUS safety lease is expired")
    if (policy.listener_host, policy.listener_port) != (listener_host, listener_port):
        raise RadiusPolicyError("radius_listener_mismatch", "listener differs from signed policy")
    if (
        policy.secret_policy_id != secret_policy_id
        or policy.aaa_policy_sha256 != policy_set.profile_sha256
        or policy.dictionary_sha256 != policy_set.dictionary.profile_sha256
        or policy.fault_profile_sha256 != fault_profile_sha256
    ):
        raise RadiusPolicyError("radius_policy_binding", "signed policy hash/reference differs")
    signed = {ipaddress.ip_network(item) for item in policy.client_cidrs}
    configured = {
        ipaddress.ip_network(cidr) for client in policy_set.clients for cidr in client.source_cidrs
    }
    if signed != configured:
        raise RadiusPolicyError("radius_client_scope_mismatch", "client source scope differs")
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature as cause:
        raise RadiusPolicyError(
            "radius_policy_signature", "RADIUS policy signature is invalid"
        ) from cause


def _text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required")


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(item not in "0123456789abcdef" for item in value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _json_hash(value: object) -> str:
    return hashlib.sha256(_json_bytes(value)).hexdigest()


def _wipe(value: bytes) -> None:
    mutable = bytearray(value)
    for index in range(len(mutable)):
        mutable[index] = 0
