"""RFC 4217 explicit FTPS client layered on the bounded FTP state machine."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from netverify.security import SecretValue

from .ftp_client import (
    FtpClient,
    FtpClientConfig,
    FtpClientError,
    FtpCredentials,
    FtpDataMode,
    _DataChannel,
    _validate_control_argument,
)

_TLS_VERSIONS = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


@dataclass(frozen=True, slots=True)
class ExplicitFtpsTlsPolicy:
    trust_store_path: Path
    expected_server_identity: str
    cipher_allowlist: tuple[str, ...]
    minimum_version: str = "TLSv1.2"
    maximum_version: str = "TLSv1.3"
    pinned_certificate_sha256: str | None = None
    client_certificate_path: Path | None = None
    client_private_key_path: Path | None = None
    client_private_key_password: SecretValue | None = None
    handshake_timeout: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.trust_store_path, Path) or not self.trust_store_path.is_file():
            raise ValueError("FTPS trust store must identify an existing file")
        if not self.expected_server_identity or "\x00" in self.expected_server_identity:
            raise ValueError("expected FTPS server identity is required")
        if not self.cipher_allowlist or len(set(self.cipher_allowlist)) != len(
            self.cipher_allowlist
        ):
            raise ValueError("FTPS cipher allowlist must contain unique values")
        if self.minimum_version not in _TLS_VERSIONS or self.maximum_version not in _TLS_VERSIONS:
            raise ValueError("unsupported FTPS TLS version")
        if _TLS_VERSIONS[self.maximum_version] < _TLS_VERSIONS[self.minimum_version]:
            raise ValueError("FTPS maximum TLS version precedes minimum version")
        if self.handshake_timeout <= 0:
            raise ValueError("FTPS handshake timeout must be positive")
        if (self.client_certificate_path is None) != (self.client_private_key_path is None):
            raise ValueError("FTPS client certificate and private key must be supplied together")
        for label, path in (
            ("client certificate", self.client_certificate_path),
            ("client private key", self.client_private_key_path),
        ):
            if path is not None and (not isinstance(path, Path) or not path.is_file()):
                raise ValueError(f"FTPS {label} must identify an existing file")
        if self.pinned_certificate_sha256 is not None:
            normalized = self.pinned_certificate_sha256.replace(":", "").lower()
            if len(normalized) != 64 or any(
                character not in "0123456789abcdef" for character in normalized
            ):
                raise ValueError("FTPS certificate pin must be a SHA-256 hex digest")

    @property
    def profile_sha256(self) -> str:
        payload = {
            "cipher_allowlist": list(self.cipher_allowlist),
            "client_certificate_sha256": _optional_file_hash(self.client_certificate_path),
            "expected_server_identity": self.expected_server_identity,
            "maximum_version": self.maximum_version,
            "minimum_version": self.minimum_version,
            "pinned_certificate_sha256": self.normalized_pin,
            "protection": "PROT P",
            "trust_store_sha256": _file_hash(self.trust_store_path),
            "type": "netverify.ftps.explicit.v1",
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    @property
    def normalized_pin(self) -> str | None:
        if self.pinned_certificate_sha256 is None:
            return None
        return self.pinned_certificate_sha256.replace(":", "").lower()

    def build_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH,
            cafile=str(self.trust_store_path),
        )
        context.minimum_version = _TLS_VERSIONS[self.minimum_version]
        context.maximum_version = _TLS_VERSIONS[self.maximum_version]
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        configurable = tuple(
            cipher for cipher in self.cipher_allowlist if not cipher.startswith("TLS_")
        )
        if configurable:
            context.set_ciphers(":".join(configurable))
        if self.client_certificate_path is not None and self.client_private_key_path is not None:
            password: str | None = None
            if self.client_private_key_password is not None:
                password = self.client_private_key_password.reveal_bytes().decode(
                    "utf-8", errors="strict"
                )
            context.load_cert_chain(
                certfile=str(self.client_certificate_path),
                keyfile=str(self.client_private_key_path),
                password=password,
            )
        return context

    def validate_channel(
        self, writer: asyncio.StreamWriter, *, channel: str
    ) -> FtpsChannelEvidence:
        tls_object = writer.get_extra_info("ssl_object")
        if not isinstance(tls_object, ssl.SSLObject | ssl.SSLSocket):
            raise FtpClientError("ftps_tls_state", "FTPS channel has no negotiated TLS state")
        version = tls_object.version()
        cipher = tls_object.cipher()
        peer_der = tls_object.getpeercert(binary_form=True)
        if version is None or cipher is None or peer_der is None:
            raise FtpClientError("ftps_tls_evidence", "FTPS negotiation evidence is incomplete")
        negotiated_version = _TLS_VERSIONS.get(version)
        if (
            negotiated_version is None
            or negotiated_version < _TLS_VERSIONS[self.minimum_version]
            or negotiated_version > _TLS_VERSIONS[self.maximum_version]
        ):
            raise FtpClientError("ftps_tls_version", "negotiated TLS version is outside policy")
        if cipher[0] not in self.cipher_allowlist:
            raise FtpClientError("ftps_tls_cipher", "negotiated TLS cipher is outside allowlist")
        certificate_hash = hashlib.sha256(peer_der).hexdigest()
        if self.normalized_pin is not None and not hmac_compare(
            certificate_hash, self.normalized_pin
        ):
            raise FtpClientError("ftps_tls_pin", "FTPS server certificate pin mismatch")
        certificate = x509.load_der_x509_certificate(peer_der)
        now = datetime.now(UTC)
        if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
            raise FtpClientError(
                "ftps_tls_validity", "FTPS server certificate is not currently valid"
            )
        _validate_identity(certificate, self.expected_server_identity)
        try:
            usages = certificate.extensions.get_extension_for_oid(
                ExtensionOID.EXTENDED_KEY_USAGE
            ).value
        except x509.ExtensionNotFound as exc:
            raise FtpClientError("ftps_tls_eku", "FTPS server certificate has no EKU") from exc
        if ExtendedKeyUsageOID.SERVER_AUTH not in usages:
            raise FtpClientError("ftps_tls_eku", "FTPS server certificate lacks serverAuth EKU")
        negotiated_payload = {
            "channel": channel,
            "cipher": cipher[0],
            "peer_certificate_sha256": certificate_hash,
            "profile_sha256": self.profile_sha256,
            "tls_version": version,
        }
        return FtpsChannelEvidence(
            channel=channel,
            tls_version=version,
            cipher=cipher[0],
            peer_certificate_sha256=certificate_hash,
            profile_sha256=self.profile_sha256,
            negotiated_context_sha256=hashlib.sha256(
                json.dumps(negotiated_payload, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            ).hexdigest(),
            protection="private",
        )


@dataclass(frozen=True, slots=True)
class FtpsChannelEvidence:
    channel: str
    tls_version: str
    cipher: str
    peer_certificate_sha256: str
    profile_sha256: str
    negotiated_context_sha256: str
    protection: str


@dataclass(frozen=True, slots=True)
class FtpsSupportBoundary:
    explicit_ftps: str = "supported"
    implicit_ftps_990: str = "unsupported(v1)"
    clear_data_protection: str = "unsupported"


class ExplicitFtpsClient(FtpClient):
    """Explicit FTPS only; authentication and all data channels require TLS."""

    support_boundary = FtpsSupportBoundary()

    def __init__(self, config: FtpClientConfig, tls_policy: ExplicitFtpsTlsPolicy) -> None:
        super().__init__(config)
        self.tls_policy = tls_policy
        self._tls_context = tls_policy.build_context()
        self.control_tls_evidence: FtpsChannelEvidence | None = None
        self.data_tls_evidence: list[FtpsChannelEvidence] = []

    @classmethod
    async def connect(
        cls,
        config: FtpClientConfig,
        credentials: FtpCredentials,
        tls_policy: ExplicitFtpsTlsPolicy,
    ) -> ExplicitFtpsClient:
        client = cls(config, tls_policy)
        try:
            client._reader, client._writer = await asyncio.wait_for(
                asyncio.open_connection(config.host, config.port),
                timeout=config.connect_timeout,
            )
            greeting = await client._read_reply()
            client._expect(greeting, {220}, "greeting")
            auth = await client._command("AUTH", "TLS")
            client._expect(auth, {234}, "AUTH TLS")
            await client._writer.start_tls(
                client._tls_context,
                server_hostname=tls_policy.expected_server_identity,
                ssl_handshake_timeout=tls_policy.handshake_timeout,
            )
            client.control_tls_evidence = tls_policy.validate_channel(
                client._writer,
                channel="control",
            )
            user_reply = await client._command("USER", credentials.username)
            if user_reply.code == 331:
                password_bytes = credentials.password.reveal_bytes()
                try:
                    password = password_bytes.decode("utf-8", errors="strict")
                    _validate_control_argument(password, "password")
                    login = await client._command("PASS", password)
                finally:
                    del password_bytes
                client._expect(login, {230}, "login")
            else:
                client._expect(user_reply, {230}, "login")
            pbsz = await client._command("PBSZ", "0")
            client._expect(pbsz, {200}, "PBSZ")
            prot = await client._command("PROT", "P")
            client._expect(prot, {200}, "PROT P")
            return client
        except Exception:
            await client.close(send_quit=False)
            raise

    @property
    def tls_evidence(self) -> tuple[FtpsChannelEvidence, ...]:
        if self.control_tls_evidence is None:
            return tuple(self.data_tls_evidence)
        return (self.control_tls_evidence, *self.data_tls_evidence)

    async def _prepare_data_channel(self, mode: FtpDataMode) -> _DataChannel:
        channel = await super()._prepare_data_channel(mode)
        channel.client_tls_upgrade = self._upgrade_data_channel
        return channel

    async def _upgrade_data_channel(self, writer: asyncio.StreamWriter) -> None:
        await _start_tls_as_client(
            writer,
            self._tls_context,
            server_hostname=self.tls_policy.expected_server_identity,
            timeout=self.tls_policy.handshake_timeout,
        )
        evidence = self.tls_policy.validate_channel(
            writer,
            channel=f"data-{len(self.data_tls_evidence) + 1}",
        )
        self.data_tls_evidence.append(evidence)


async def _start_tls_as_client(
    writer: asyncio.StreamWriter,
    context: ssl.SSLContext,
    *,
    server_hostname: str,
    timeout: float,
) -> None:
    """Upgrade either connected or accepted FTP data streams in TLS-client role."""

    if getattr(writer._protocol, "_client_connected_cb", None) is None:
        await writer.start_tls(
            context,
            server_hostname=server_hostname,
            ssl_handshake_timeout=timeout,
        )
        return
    loop = asyncio.get_running_loop()
    protocol = writer._protocol
    transport = writer.transport
    upgraded = await loop.start_tls(
        transport,
        protocol,
        context,
        server_side=False,
        server_hostname=server_hostname,
        ssl_handshake_timeout=timeout,
    )
    if upgraded is None:
        raise FtpClientError("ftps_tls_upgrade", "FTPS data TLS upgrade failed")
    writer._transport = upgraded


def _validate_identity(certificate: x509.Certificate, expected: str) -> None:
    try:
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound as exc:
        raise FtpClientError("ftps_tls_identity", "FTPS server certificate has no SAN") from exc
    try:
        expected_ip = ipaddress.ip_address(expected)
    except ValueError:
        expected_ip = None
    if expected_ip is not None:
        matched = expected_ip in san.get_values_for_type(x509.IPAddress)
    else:
        matched = expected.casefold() in {
            name.casefold() for name in san.get_values_for_type(x509.DNSName)
        }
    if not matched:
        raise FtpClientError("ftps_tls_identity", "FTPS server identity does not match policy")


def hmac_compare(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left, right)


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _optional_file_hash(path: Path | None) -> str | None:
    return None if path is None else _file_hash(path)
