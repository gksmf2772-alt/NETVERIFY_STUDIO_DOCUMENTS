"""mTLS client-certificate authentication and signed local service ACLs."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from .auth import AuthenticationError


@dataclass(frozen=True, slots=True)
class ServiceClientAcl:
    actor: str
    certificate_sha256: str
    client_cidrs: tuple[str, ...]
    methods: tuple[str, ...]
    path_prefixes: tuple[str, ...]
    issued_at_ns: int
    expires_at_ns: int
    signature_hex: str

    def signed_payload(self) -> Mapping[str, object]:
        return {
            "actor": self.actor,
            "certificate_sha256": self.certificate_sha256,
            "client_cidrs": list(self.client_cidrs),
            "expires_at_ns": self.expires_at_ns,
            "issued_at_ns": self.issued_at_ns,
            "methods": list(self.methods),
            "path_prefixes": list(self.path_prefixes),
            "schema": "netverify.service-client-acl/v1",
        }


def sign_service_client_acl(
    *,
    actor: str,
    certificate_der: bytes,
    client_cidrs: Sequence[str],
    methods: Sequence[str],
    path_prefixes: Sequence[str],
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> ServiceClientAcl:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be Ed25519PrivateKey")
    unsigned = ServiceClientAcl(
        actor=actor,
        certificate_sha256=hashlib.sha256(certificate_der).hexdigest(),
        client_cidrs=tuple(client_cidrs),
        methods=tuple(method.upper() for method in methods),
        path_prefixes=tuple(path_prefixes),
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        signature_hex="",
    )
    _validate_acl_shape(unsigned)
    signature = private_key.sign(_canonical_json(unsigned.signed_payload()).encode()).hex()
    return ServiceClientAcl(
        actor=unsigned.actor,
        certificate_sha256=unsigned.certificate_sha256,
        client_cidrs=unsigned.client_cidrs,
        methods=unsigned.methods,
        path_prefixes=unsigned.path_prefixes,
        issued_at_ns=unsigned.issued_at_ns,
        expires_at_ns=unsigned.expires_at_ns,
        signature_hex=signature,
    )


class ServiceClientAuthority:
    """Authenticate a TLS peer before resource lookup or mutation."""

    def __init__(
        self,
        policies: Sequence[ServiceClientAcl],
        public_key: Ed25519PublicKey,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("public_key must be Ed25519PublicKey")
        if not callable(clock_ns):
            raise TypeError("clock_ns must be callable")
        selected = tuple(policies)
        if not selected or any(not isinstance(item, ServiceClientAcl) for item in selected):
            raise ValueError("at least one service client ACL is required")
        self._policies = selected
        self._public_key = public_key
        self._clock_ns = clock_ns

    def authenticate(
        self,
        *,
        certificate_der: bytes | None,
        peer_ip: str,
        method: str,
        path: str,
    ) -> str:
        try:
            if not certificate_der:
                raise ValueError
            certificate = x509.load_der_x509_certificate(certificate_der)
            _validate_client_certificate(certificate)
            fingerprint = hashlib.sha256(certificate_der).hexdigest()
            peer = ipaddress.ip_address(peer_ip)
            now_ns = self._clock_ns()
            for policy in self._policies:
                if not _policy_matches(
                    policy,
                    public_key=self._public_key,
                    fingerprint=fingerprint,
                    peer=peer,
                    method=method,
                    path=path,
                    now_ns=now_ns,
                ):
                    continue
                return policy.actor
        except (InvalidSignature, TypeError, ValueError, x509.ExtensionNotFound):
            pass
        raise AuthenticationError("authentication failed")


def _policy_matches(
    policy: ServiceClientAcl,
    *,
    public_key: Ed25519PublicKey,
    fingerprint: str,
    peer: ipaddress.IPv4Address | ipaddress.IPv6Address,
    method: str,
    path: str,
    now_ns: int,
) -> bool:
    try:
        _validate_acl_shape(policy)
        signature = bytes.fromhex(policy.signature_hex)
        public_key.verify(signature, _canonical_json(policy.signed_payload()).encode())
        networks = tuple(ipaddress.ip_network(value, strict=True) for value in policy.client_cidrs)
    except (InvalidSignature, TypeError, ValueError):
        return False
    return (
        policy.issued_at_ns <= now_ns < policy.expires_at_ns
        and hmac.compare_digest(fingerprint, policy.certificate_sha256)
        and any(peer in network for network in networks)
        and method.upper() in policy.methods
        and any(
            path == prefix or path.startswith(f"{prefix.rstrip('/')}/")
            for prefix in policy.path_prefixes
        )
    )


def _validate_acl_shape(policy: ServiceClientAcl) -> None:
    if not policy.actor or policy.actor != policy.actor.strip():
        raise ValueError("ACL actor is invalid")
    if len(policy.certificate_sha256) != 64:
        raise ValueError("ACL certificate fingerprint is invalid")
    int(policy.certificate_sha256, 16)
    if not policy.client_cidrs:
        raise ValueError("ACL client CIDR is required")
    for value in policy.client_cidrs:
        network = ipaddress.ip_network(value, strict=True)
        if not network.is_loopback:
            raise ValueError("ACL client CIDR must be loopback")
    if not policy.methods or any(
        method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} for method in policy.methods
    ):
        raise ValueError("ACL methods are invalid")
    if not policy.path_prefixes or any(
        not value.startswith("/v1") for value in policy.path_prefixes
    ):
        raise ValueError("ACL path prefixes are invalid")
    if policy.issued_at_ns < 0 or policy.expires_at_ns <= policy.issued_at_ns:
        raise ValueError("ACL validity is invalid")
    if policy.signature_hex and len(bytes.fromhex(policy.signature_hex)) != 64:
        raise ValueError("ACL signature is invalid")


def _validate_client_certificate(certificate: x509.Certificate) -> None:
    now = datetime.now(UTC)
    if now < certificate.not_valid_before_utc or now >= certificate.not_valid_after_utc:
        raise ValueError("certificate is outside its validity period")
    eku = certificate.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise ValueError("certificate is not valid for client authentication")


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
