"""Secret-safe TACACS+ identities, ordered AAA policy, and signed safety lease."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from netverify.security import SecretValue

_REQUIRED_SAFETY_CLASSES = (
    "AAA_DECISION",
    "EXTERNAL_LISTENER",
    "LEGACY_PROTOCOL",
)


class TacacsPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class TacacsClientBinding:
    client_id: str
    source_cidrs: tuple[str, ...]
    secret_reference: str
    shared_secret: SecretValue

    def __post_init__(self) -> None:
        _required_text(self.client_id, "client ID")
        _required_text(self.secret_reference, "secret reference")
        if not isinstance(self.shared_secret, SecretValue):
            raise TypeError("TACACS+ shared secret must be SecretValue")
        if not self.source_cidrs:
            raise ValueError("TACACS+ client binding requires source CIDRs")
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in self.source_cidrs)
        if tuple(str(network) for network in networks) != self.source_cidrs:
            raise ValueError("TACACS+ client CIDRs must be canonical")
        if len(networks) != len(set(networks)):
            raise ValueError("TACACS+ client CIDRs must be unique")

    def contains(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(address in ipaddress.ip_network(cidr) for cidr in self.source_cidrs)


@dataclass(frozen=True, slots=True)
class TacacsUser:
    username: str
    groups: tuple[str, ...]
    password_salt: bytes
    password_digest: bytes
    password_iterations: int
    data_salt: bytes | None = None
    data_digest: bytes | None = None

    def __post_init__(self) -> None:
        _required_text(self.username, "username")
        if len(self.groups) != len(set(self.groups)) or any(not group for group in self.groups):
            raise ValueError("TACACS+ user groups must be unique non-empty values")
        if len(self.password_salt) < 16 or len(self.password_digest) != 32:
            raise ValueError("TACACS+ password verifier is invalid")
        if self.password_iterations < 100_000:
            raise ValueError("TACACS+ password verifier iteration count is too low")
        if (self.data_salt is None) != (self.data_digest is None):
            raise ValueError("TACACS+ GETDATA verifier must be complete")
        if self.data_salt is not None and (
            len(self.data_salt) < 16 or self.data_digest is None or len(self.data_digest) != 32
        ):
            raise ValueError("TACACS+ GETDATA verifier is invalid")

    @classmethod
    def from_secrets(
        cls,
        username: str,
        password: SecretValue,
        *,
        groups: tuple[str, ...] = (),
        data_response: SecretValue | None = None,
        iterations: int = 200_000,
    ) -> TacacsUser:
        if not isinstance(password, SecretValue):
            raise TypeError("TACACS+ user password must be SecretValue")
        password_salt = secrets.token_bytes(16)
        password_bytes = password.reveal_bytes()
        try:
            password_digest = hashlib.pbkdf2_hmac(
                "sha256", password_bytes, password_salt, iterations, dklen=32
            )
        finally:
            _wipe_copy(password_bytes)
        data_salt: bytes | None = None
        data_digest: bytes | None = None
        if data_response is not None:
            if not isinstance(data_response, SecretValue):
                raise TypeError("TACACS+ GETDATA response must be SecretValue")
            data_salt = secrets.token_bytes(16)
            data_bytes = data_response.reveal_bytes()
            try:
                data_digest = hashlib.pbkdf2_hmac(
                    "sha256", data_bytes, data_salt, iterations, dklen=32
                )
            finally:
                _wipe_copy(data_bytes)
        return cls(
            username=username,
            groups=groups,
            password_salt=password_salt,
            password_digest=password_digest,
            password_iterations=iterations,
            data_salt=data_salt,
            data_digest=data_digest,
        )

    def verify_password(self, candidate: bytes) -> bool:
        digest = hashlib.pbkdf2_hmac(
            "sha256", candidate, self.password_salt, self.password_iterations, dklen=32
        )
        return hmac.compare_digest(digest, self.password_digest)

    def verify_data(self, candidate: bytes) -> bool:
        if self.data_salt is None or self.data_digest is None:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", candidate, self.data_salt, self.password_iterations, dklen=32
        )
        return hmac.compare_digest(digest, self.data_digest)


@dataclass(frozen=True, slots=True)
class TacacsAuthorizationRule:
    rule_id: str
    effect: str
    users: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    privileges: tuple[int, ...] = ()
    commands: tuple[str, ...] = ()
    ordered_arguments: tuple[str, ...] = ()
    response_arguments: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _required_text(self.rule_id, "rule ID")
        if self.effect not in {"allow", "deny"}:
            raise ValueError("TACACS+ authorization rule effect must be allow or deny")
        for values in (self.users, self.groups, self.services, self.commands):
            if len(values) != len(set(values)) or any(not value for value in values):
                raise ValueError("TACACS+ rule selectors must be unique non-empty values")
        if len(self.privileges) != len(set(self.privileges)) or any(
            not 0 <= value <= 15 for value in self.privileges
        ):
            raise ValueError("TACACS+ rule privilege selectors are invalid")
        for argument in self.ordered_arguments + self.response_arguments:
            _validate_argument(argument)

    def matches(
        self,
        *,
        username: str,
        user_groups: tuple[str, ...],
        service: str,
        privilege: int,
        command: str,
        arguments: tuple[str, ...],
    ) -> tuple[bool, tuple[str, ...]]:
        checks = (
            ("user", not self.users or username in self.users),
            ("group", not self.groups or bool(set(user_groups) & set(self.groups))),
            ("service", not self.services or service in self.services),
            ("privilege", not self.privileges or privilege in self.privileges),
            ("command", not self.commands or command in self.commands),
            ("arguments", not self.ordered_arguments or arguments == self.ordered_arguments),
        )
        return all(value for _name, value in checks), tuple(
            f"{name}={'match' if value else 'miss'}" for name, value in checks
        )


@dataclass(frozen=True, slots=True)
class TacacsPolicySet:
    clients: tuple[TacacsClientBinding, ...]
    users: tuple[TacacsUser, ...]
    authorization_rules: tuple[TacacsAuthorizationRule, ...]

    def __post_init__(self) -> None:
        if not self.clients:
            raise ValueError("TACACS+ policy requires at least one client")
        if len({client.client_id for client in self.clients}) != len(self.clients):
            raise ValueError("TACACS+ client IDs must be unique")
        networks: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        for client in self.clients:
            for cidr in client.source_cidrs:
                network = ipaddress.ip_network(cidr)
                for other_id, other in networks:
                    if network.version == other.version and network.overlaps(other):
                        raise ValueError(
                            f"TACACS+ client source bindings overlap: {client.client_id}/{other_id}"
                        )
                networks.append((client.client_id, network))
        if len({user.username for user in self.users}) != len(self.users):
            raise ValueError("TACACS+ usernames must be unique")
        if len({rule.rule_id for rule in self.authorization_rules}) != len(
            self.authorization_rules
        ):
            raise ValueError("TACACS+ authorization rule IDs must be unique")

    def client_for(self, address: str) -> TacacsClientBinding | None:
        parsed = ipaddress.ip_address(address)
        matches = tuple(client for client in self.clients if client.contains(parsed))
        if len(matches) > 1:
            raise TacacsPolicyError(
                "tacacs_client_ambiguous", "multiple TACACS+ source bindings matched"
            )
        return matches[0] if matches else None

    def user_for(self, username: str) -> TacacsUser | None:
        return next((user for user in self.users if user.username == username), None)

    @property
    def profile_sha256(self) -> str:
        payload = {
            "clients": [
                {
                    "client_id": client.client_id,
                    "secret_reference": client.secret_reference,
                    "source_cidrs": list(client.source_cidrs),
                }
                for client in self.clients
            ],
            "rules": [
                {
                    "commands": list(rule.commands),
                    "effect": rule.effect,
                    "groups": list(rule.groups),
                    "ordered_arguments": list(rule.ordered_arguments),
                    "privileges": list(rule.privileges),
                    "response_arguments": list(rule.response_arguments),
                    "rule_id": rule.rule_id,
                    "services": list(rule.services),
                    "users": list(rule.users),
                }
                for rule in self.authorization_rules
            ],
            "type": "netverify.tacacs.policy-set.v1",
            "users": [
                {
                    "data_verifier": (
                        None
                        if user.data_digest is None
                        else hashlib.sha256(user.data_digest).hexdigest()
                    ),
                    "groups": list(user.groups),
                    "password_verifier": hashlib.sha256(user.password_digest).hexdigest(),
                    "username": user.username,
                }
                for user in self.users
            ],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsSafetyPolicy:
    policy_id: str
    listener_host: str
    listener_port: int
    client_cidrs: tuple[str, ...]
    secret_policy_id: str
    aaa_policy_sha256: str
    fixture_profile_sha256: str
    safety_classes: tuple[str, ...]
    fail_mode_intent: str
    firewall_scope_id: str
    max_rate_per_second: float
    max_connections: int
    max_sessions_per_connection: int
    max_body_bytes: int
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        for label, value in (
            ("policy ID", self.policy_id),
            ("secret policy ID", self.secret_policy_id),
            ("firewall scope ID", self.firewall_scope_id),
            ("lease ID", self.lease_id),
        ):
            _required_text(value, label)
        address = ipaddress.ip_address(self.listener_host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("TACACS+ listener must be one exact IP address")
        if not 1 <= self.listener_port <= 65535:
            raise ValueError("TACACS+ listener port must be between 1 and 65535")
        networks = tuple(ipaddress.ip_network(cidr, strict=False) for cidr in self.client_cidrs)
        if not networks or any(network.version != address.version for network in networks):
            raise ValueError("TACACS+ signed client CIDRs are invalid")
        if tuple(str(network) for network in networks) != self.client_cidrs:
            raise ValueError("TACACS+ signed client CIDRs must be canonical")
        if tuple(sorted(self.safety_classes)) != _REQUIRED_SAFETY_CLASSES:
            raise ValueError("TACACS+ server requires all three AAA safety classes")
        if self.fail_mode_intent != "fail_closed":
            raise ValueError("TACACS+ server fail mode must be fail_closed")
        _sha256(self.aaa_policy_sha256, "AAA policy hash")
        _sha256(self.fixture_profile_sha256, "fixture profile hash")
        if (
            isinstance(self.max_rate_per_second, bool)
            or not isinstance(self.max_rate_per_second, int | float)
            or not math.isfinite(self.max_rate_per_second)
            or self.max_rate_per_second <= 0
        ):
            raise ValueError("TACACS+ request rate must be finite and positive")
        for name in (
            "max_connections",
            "max_sessions_per_connection",
            "max_body_bytes",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if not 12 <= self.max_body_bytes <= 16 * 1024 * 1024:
            raise ValueError("TACACS+ body limit is outside policy")
        if self.expires_at_ns <= self.issued_at_ns or self.issued_at_ns < 0:
            raise ValueError("TACACS+ safety policy time window is invalid")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("TACACS+ safety policy signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "aaa_policy_sha256": self.aaa_policy_sha256,
                "client_cidrs": list(self.client_cidrs),
                "expires_at_ns": self.expires_at_ns,
                "fail_mode_intent": self.fail_mode_intent,
                "firewall_scope_id": self.firewall_scope_id,
                "fixture_profile_sha256": self.fixture_profile_sha256,
                "issued_at_ns": self.issued_at_ns,
                "lease_id": self.lease_id,
                "listener_host": self.listener_host,
                "listener_port": self.listener_port,
                "max_body_bytes": self.max_body_bytes,
                "max_connections": self.max_connections,
                "max_rate_per_second": self.max_rate_per_second,
                "max_sessions_per_connection": self.max_sessions_per_connection,
                "policy_id": self.policy_id,
                "safety_classes": list(self.safety_classes),
                "secret_policy_id": self.secret_policy_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")


def sign_tacacs_safety_policy(
    *,
    policy_id: str,
    listener_host: str,
    listener_port: int,
    client_cidrs: tuple[str, ...],
    secret_policy_id: str,
    aaa_policy_sha256: str,
    fixture_profile_sha256: str,
    firewall_scope_id: str,
    max_rate_per_second: float,
    max_connections: int,
    max_sessions_per_connection: int,
    max_body_bytes: int,
    lease_id: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> TacacsSafetyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("TACACS+ safety policy signer must be Ed25519")
    unsigned = TacacsSafetyPolicy(
        policy_id=policy_id,
        listener_host=listener_host,
        listener_port=listener_port,
        client_cidrs=client_cidrs,
        secret_policy_id=secret_policy_id,
        aaa_policy_sha256=aaa_policy_sha256,
        fixture_profile_sha256=fixture_profile_sha256,
        safety_classes=_REQUIRED_SAFETY_CLASSES,
        fail_mode_intent="fail_closed",
        firewall_scope_id=firewall_scope_id,
        max_rate_per_second=max_rate_per_second,
        max_connections=max_connections,
        max_sessions_per_connection=max_sessions_per_connection,
        max_body_bytes=max_body_bytes,
        lease_id=lease_id,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        signature=b"\0" * 64,
    )
    return TacacsSafetyPolicy(
        **{
            name: getattr(unsigned, name)
            for name in unsigned.__dataclass_fields__
            if name != "signature"
        },
        signature=private_key.sign(unsigned.canonical_bytes()),
    )


def validate_tacacs_safety_policy(
    policy: TacacsSafetyPolicy,
    public_key: Ed25519PublicKey,
    *,
    now_ns: int,
    listener_host: str,
    listener_port: int,
    secret_policy_id: str,
    policy_set: TacacsPolicySet,
    fixture_profile_sha256: str,
) -> None:
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("TACACS+ safety policy verifier must be Ed25519")
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise TacacsPolicyError("tacacs_policy_expired", "TACACS+ safety lease is expired")
    if (policy.listener_host, policy.listener_port) != (listener_host, listener_port):
        raise TacacsPolicyError("tacacs_listener_mismatch", "listener differs from signed policy")
    if policy.secret_policy_id != secret_policy_id:
        raise TacacsPolicyError("tacacs_secret_policy_mismatch", "secret policy differs")
    if policy.aaa_policy_sha256 != policy_set.profile_sha256:
        raise TacacsPolicyError("tacacs_aaa_policy_mismatch", "AAA policy hash differs")
    if policy.fixture_profile_sha256 != fixture_profile_sha256:
        raise TacacsPolicyError("tacacs_fixture_policy_mismatch", "fixture profile hash differs")
    signed_networks = {ipaddress.ip_network(cidr) for cidr in policy.client_cidrs}
    configured_networks = {
        ipaddress.ip_network(cidr) for client in policy_set.clients for cidr in client.source_cidrs
    }
    if signed_networks != configured_networks:
        raise TacacsPolicyError("tacacs_client_scope_mismatch", "client source scope differs")
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature as cause:
        raise TacacsPolicyError("tacacs_policy_signature", "policy signature is invalid") from cause


def _validate_argument(argument: str) -> None:
    if not isinstance(argument, str) or not 2 <= len(argument.encode("ascii")) <= 255:
        raise ValueError("TACACS+ argument must be 2..255 ASCII bytes")
    if "=" not in argument and "*" not in argument:
        raise ValueError("TACACS+ argument requires '=' or '*' separator")
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in argument):
        raise ValueError("TACACS+ argument must be printable US-ASCII")


def _required_text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required")


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _wipe_copy(value: bytes) -> None:
    mutable = bytearray(value)
    for index in range(len(mutable)):
        mutable[index] = 0
