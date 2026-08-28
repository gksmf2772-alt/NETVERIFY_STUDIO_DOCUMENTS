"""Mutual-TLS profile and loopback Syslog TLS collector."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

from .framing import SyslogTcpProfile
from .ingest import SyslogIngestService
from .tcp import SyslogTcpCollector

_TLS_VERSIONS = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


@dataclass(frozen=True, slots=True)
class SyslogTlsProfile:
    certificate_path: Path
    private_key_path: Path
    trust_store_path: Path
    expected_peer_identity: str
    cipher_allowlist: tuple[str, ...]
    minimum_version: str = "TLSv1.2"
    maximum_version: str = "TLSv1.2"
    require_client_auth: bool = True
    required_peer_eku_oid: str = "1.3.6.1.5.5.7.3.2"

    def __post_init__(self) -> None:
        for label, path in (
            ("certificate_path", self.certificate_path),
            ("private_key_path", self.private_key_path),
            ("trust_store_path", self.trust_store_path),
        ):
            if not isinstance(path, Path) or not path.is_file():
                raise ValueError(f"{label} must identify an existing local file")
        if (
            not isinstance(self.expected_peer_identity, str)
            or not self.expected_peer_identity.strip()
        ):
            raise ValueError("expected_peer_identity is required")
        if (
            not isinstance(self.cipher_allowlist, tuple)
            or not self.cipher_allowlist
            or len(set(self.cipher_allowlist)) != len(self.cipher_allowlist)
            or any(not isinstance(cipher, str) or not cipher for cipher in self.cipher_allowlist)
        ):
            raise ValueError("cipher_allowlist must contain unique cipher names")
        if self.minimum_version not in _TLS_VERSIONS:
            raise ValueError("minimum TLS version is unsupported")
        if self.maximum_version not in _TLS_VERSIONS:
            raise ValueError("maximum TLS version is unsupported")
        if _TLS_VERSIONS[self.maximum_version] < _TLS_VERSIONS[self.minimum_version]:
            raise ValueError("maximum TLS version precedes minimum version")
        if not self.require_client_auth:
            raise ValueError("Syslog TLS collector requires client authentication")
        try:
            ObjectIdentifier(self.required_peer_eku_oid)
        except ValueError as cause:
            raise ValueError("required_peer_eku_oid must be a valid OID") from cause

    def to_payload(self) -> dict[str, object]:
        return {
            "certificate_sha256": _file_sha256(self.certificate_path),
            "cipher_allowlist": list(self.cipher_allowlist),
            "expected_peer_identity": self.expected_peer_identity,
            "maximum_version": self.maximum_version,
            "minimum_version": self.minimum_version,
            "require_client_auth": self.require_client_auth,
            "required_peer_eku_oid": self.required_peer_eku_oid,
            "trust_store_sha256": _file_sha256(self.trust_store_path),
        }

    @property
    def profile_sha256(self) -> str:
        serialized = json.dumps(
            self.to_payload(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return hashlib.sha256(serialized).hexdigest()

    def build_server_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = _TLS_VERSIONS[self.minimum_version]
        context.maximum_version = _TLS_VERSIONS[self.maximum_version]
        context.set_ciphers(":".join(self.cipher_allowlist))
        context.load_cert_chain(
            certfile=str(self.certificate_path),
            keyfile=str(self.private_key_path),
        )
        context.load_verify_locations(cafile=str(self.trust_store_path))
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = False
        return context

    def peer_context(self, writer) -> dict[str, object]:
        tls_object = writer.get_extra_info("ssl_object")
        if not isinstance(tls_object, ssl.SSLObject | ssl.SSLSocket):
            raise ValueError("TLS connection does not expose negotiated state")
        version = tls_object.version()
        cipher = tls_object.cipher()
        peer_der = tls_object.getpeercert(binary_form=True)
        if version is None or cipher is None or peer_der is None:
            raise ValueError("TLS peer negotiation evidence is incomplete")
        if cipher[0] not in self.cipher_allowlist:
            raise ValueError("negotiated TLS cipher is outside the allowlist")
        certificate = x509.load_der_x509_certificate(peer_der)
        _validate_validity(certificate)
        _validate_identity(certificate, self.expected_peer_identity)
        _validate_eku(certificate, self.required_peer_eku_oid)
        peer_sha256 = hashlib.sha256(peer_der).hexdigest()
        negotiated = {
            "cipher": cipher[0],
            "peer_certificate_sha256": peer_sha256,
            "profile_sha256": self.profile_sha256,
            "version": version,
        }
        negotiated_bytes = json.dumps(
            negotiated,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return {
            "tls_cipher": cipher[0],
            "tls_peer_certificate_sha256": peer_sha256,
            "tls_profile_sha256": self.profile_sha256,
            "tls_version": version,
            "tls_negotiated_context_sha256": hashlib.sha256(negotiated_bytes).hexdigest(),
        }


class SyslogTlsCollector(SyslogTcpCollector):
    def __init__(
        self,
        service: SyslogIngestService,
        tcp_profile: SyslogTcpProfile,
        tls_profile: SyslogTlsProfile,
        *,
        result_queue_size: int = 200,
    ) -> None:
        if not isinstance(tls_profile, SyslogTlsProfile):
            raise TypeError("tls_profile must be SyslogTlsProfile")
        self._tls_profile = tls_profile
        super().__init__(
            service,
            tcp_profile,
            result_queue_size=result_queue_size,
            transport_name="tls",
            ssl_context=tls_profile.build_server_context(),
            peer_context_factory=tls_profile.peer_context,
        )

    @classmethod
    async def start(
        cls,
        service: SyslogIngestService,
        tcp_profile: SyslogTcpProfile,
        tls_profile: SyslogTlsProfile,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        result_queue_size: int = 200,
        allow_non_loopback: bool = False,
    ) -> SyslogTlsCollector:
        collector = cls(
            service,
            tcp_profile,
            tls_profile,
            result_queue_size=result_queue_size,
        )
        await collector._start(
            host=host,
            port=port,
            allow_non_loopback=allow_non_loopback,
        )
        return collector

    @property
    def tls_profile(self) -> SyslogTlsProfile:
        return self._tls_profile


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_validity(certificate: x509.Certificate) -> None:
    now = datetime.now(UTC)
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise ValueError("TLS peer certificate is expired or not yet valid")


def _validate_identity(certificate: x509.Certificate, expected: str) -> None:
    try:
        subject_alt_name = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound as cause:
        raise ValueError("TLS peer certificate has no subjectAltName") from cause
    try:
        expected_ip = ipaddress.ip_address(expected)
    except ValueError:
        expected_ip = None
    if expected_ip is not None:
        identities = subject_alt_name.get_values_for_type(x509.IPAddress)
        matched = expected_ip in identities
    else:
        identities = subject_alt_name.get_values_for_type(x509.DNSName)
        matched = expected.casefold() in {identity.casefold() for identity in identities}
    if not matched:
        raise ValueError("TLS peer identity does not match the profile")


def _validate_eku(certificate: x509.Certificate, required_oid: str) -> None:
    try:
        usage = certificate.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
    except x509.ExtensionNotFound as cause:
        raise ValueError("TLS peer certificate has no extended key usage") from cause
    if ObjectIdentifier(required_oid) not in usage:
        raise ValueError("TLS peer certificate lacks the required EKU")
