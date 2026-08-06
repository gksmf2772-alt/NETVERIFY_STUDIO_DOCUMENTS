from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    SyslogDestination,
    SyslogFraming,
    SyslogGenerator,
    SyslogGeneratorPlan,
    SyslogGeneratorPolicy,
    SyslogGeneratorTransport,
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogReplayMode,
    SyslogTcpProfile,
    SyslogTlsCollector,
    SyslogTlsProfile,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "syslog-tls-profile.json"
_CIPHER = "ECDHE-RSA-AES256-GCM-SHA384"
_NOW_NS = 1_783_542_800_000_000_000


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_300_300_000 + sequence,
            random_bits=sequence,
        )


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _certificate(
    *,
    subject: str,
    subject_key,
    issuer_name: x509.Name,
    issuer_key,
    san_dns: str,
    eku,
    not_before: datetime,
    not_after: datetime,
    is_ca: bool = False,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None),
            critical=True,
        )
    )
    if not is_ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
            critical=False,
        ).add_extension(
            x509.ExtendedKeyUsage([eku]),
            critical=False,
        )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _write_key(path: Path, key) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _write_cert(path: Path, certificate: x509.Certificate) -> None:
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


class SyslogTlsCollectorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        root = Path(self._temporary_directory.name)
        self.repository = SqliteRepository(root / "syslog-tls.sqlite3")
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog-tls",
                owner="operator",
                timezone="UTC",
            )
        )
        self.service = SyslogIngestService(
            self.project_id,
            SyslogParser(
                SyslogParserProfile(
                    timezone_name="UTC-fixed",
                    timezone_offset_minutes=0,
                )
            ),
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: _NOW_NS,
        )
        now = datetime.now(UTC)
        self.ca_key = _key()
        self.ca_cert = _certificate(
            subject="NetVerify Test CA",
            subject_key=self.ca_key,
            issuer_name=_name("NetVerify Test CA"),
            issuer_key=self.ca_key,
            san_dns="ca.invalid",
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
            is_ca=True,
        )
        self.server_key = _key()
        self.server_cert = _certificate(
            subject="localhost",
            subject_key=self.server_key,
            issuer_name=self.ca_cert.subject,
            issuer_key=self.ca_key,
            san_dns="localhost",
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=10),
        )
        self.client_key = _key()
        self.client_cert = _certificate(
            subject="generator.local",
            subject_key=self.client_key,
            issuer_name=self.ca_cert.subject,
            issuer_key=self.ca_key,
            san_dns="generator.local",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=10),
        )
        self.ca_path = root / "ca.pem"
        self.server_cert_path = root / "server.pem"
        self.server_key_path = root / "server-key.pem"
        self.client_cert_path = root / "client.pem"
        self.client_key_path = root / "client-key.pem"
        _write_cert(self.ca_path, self.ca_cert)
        _write_cert(self.server_cert_path, self.server_cert)
        _write_key(self.server_key_path, self.server_key)
        _write_cert(self.client_cert_path, self.client_cert)
        _write_key(self.client_key_path, self.client_key)
        self.tls_profile = SyslogTlsProfile(
            certificate_path=self.server_cert_path,
            private_key_path=self.server_key_path,
            trust_store_path=self.ca_path,
            expected_peer_identity="generator.local",
            cipher_allowlist=(_CIPHER,),
        )
        self.tcp_profile = SyslogTcpProfile(SyslogFraming.OCTET_COUNTING)
        self.collector = await SyslogTlsCollector.start(
            self.service,
            self.tcp_profile,
            self.tls_profile,
        )

    async def asyncTearDown(self) -> None:
        await self.collector.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _client_context(
        self,
        *,
        certificate_path: Path | None = None,
        key_path: Path | None = None,
        trust_path: Path | None = None,
        cipher: str = _CIPHER,
    ) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(cipher)
        context.load_verify_locations(cafile=str(trust_path or self.ca_path))
        context.load_cert_chain(
            certfile=str(certificate_path or self.client_cert_path),
            keyfile=str(key_path or self.client_key_path),
        )
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    async def _send(
        self,
        context: ssl.SSLContext,
        *,
        server_hostname: str = "localhost",
    ):
        reader, writer = await asyncio.open_connection(
            *self.collector.local_address,
            ssl=context,
            server_hostname=server_hostname,
        )
        message = b"<13>1 - host app - - - secure"
        writer.write(str(len(message)).encode() + b" " + message)
        await writer.drain()
        return reader, writer

    async def test_mutual_tls_stores_negotiated_profile_evidence(self) -> None:
        destination = SyslogDestination(
            SyslogGeneratorTransport.TLS,
            *self.collector.local_address,
        )
        plan = SyslogGeneratorPlan(
            seed=7,
            destination=destination,
            source_host="127.0.0.1",
            source_port=0,
            count=1,
            rate_per_second=100,
            replay_mode=SyslogReplayMode.GENERATE,
            forwarding_loop_marker="tls-loop-a",
            framing=SyslogFraming.OCTET_COUNTING,
        )
        policy = SyslogGeneratorPolicy(
            policy_id="tls-generator-policy",
            allowed_destinations=(destination,),
            allowed_source_hosts=("127.0.0.1",),
            max_count=1,
            max_rate_per_second=100,
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=_NOW_NS + 1_000_000,
        )

        generated = await SyslogGenerator(clock_ns=lambda: _NOW_NS).execute(
            plan,
            policy,
            tls_context=self._client_context(),
            tls_server_hostname="localhost",
        )
        result = await self.collector.receive()

        payload = json.loads(result.observation.payload_json)
        context = payload["transport_context"]
        self.assertEqual(payload["transport"], "tls")
        self.assertEqual(context["tls_version"], "TLSv1.2")
        self.assertEqual(context["tls_cipher"], _CIPHER)
        self.assertEqual(
            context["tls_profile_sha256"],
            self.tls_profile.profile_sha256,
        )
        self.assertEqual(len(context["tls_peer_certificate_sha256"]), 64)
        self.assertEqual(len(context["tls_negotiated_context_sha256"]), 64)
        self.assertEqual(generated.transport, "tls")
        self.assertEqual(
            generated.ledger[0].raw_sha256,
            result.event.raw_sha256,
        )

    async def test_expected_client_identity_mismatch_hard_fails_before_ingest(self) -> None:
        root = Path(self._temporary_directory.name)
        other_key = _key()
        other_cert = _certificate(
            subject="other.local",
            subject_key=other_key,
            issuer_name=self.ca_cert.subject,
            issuer_key=self.ca_key,
            san_dns="other.local",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
            not_before=datetime.now(UTC) - timedelta(days=1),
            not_after=datetime.now(UTC) + timedelta(days=1),
        )
        cert_path = root / "other.pem"
        key_path = root / "other-key.pem"
        _write_cert(cert_path, other_cert)
        _write_key(key_path, other_key)

        reader, writer = await self._send(
            self._client_context(
                certificate_path=cert_path,
                key_path=key_path,
            )
        )
        await reader.read()
        writer.close()
        await writer.wait_closed()

        self.assertEqual(
            len(self.repository.list_observations(self.project_id, protocol="syslog")),
            0,
        )
        self.assertEqual(self.collector.stats.connections_failed, 1)

    async def test_expired_untrusted_and_wrong_eku_client_certificates_fail(self) -> None:
        now = datetime.now(UTC)
        root = Path(self._temporary_directory.name)
        variants = []

        expired_key = _key()
        expired_cert = _certificate(
            subject="generator.local",
            subject_key=expired_key,
            issuer_name=self.ca_cert.subject,
            issuer_key=self.ca_key,
            san_dns="generator.local",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
            not_before=now - timedelta(days=10),
            not_after=now - timedelta(days=1),
        )
        variants.append(("expired", expired_key, expired_cert))

        wrong_eku_key = _key()
        wrong_eku_cert = _certificate(
            subject="generator.local",
            subject_key=wrong_eku_key,
            issuer_name=self.ca_cert.subject,
            issuer_key=self.ca_key,
            san_dns="generator.local",
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=1),
        )
        variants.append(("wrong-eku", wrong_eku_key, wrong_eku_cert))

        rogue_ca_key = _key()
        rogue_ca = _certificate(
            subject="Rogue CA",
            subject_key=rogue_ca_key,
            issuer_name=_name("Rogue CA"),
            issuer_key=rogue_ca_key,
            san_dns="rogue.invalid",
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=10),
            is_ca=True,
        )
        rogue_key = _key()
        rogue_cert = _certificate(
            subject="generator.local",
            subject_key=rogue_key,
            issuer_name=rogue_ca.subject,
            issuer_key=rogue_ca_key,
            san_dns="generator.local",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=1),
        )
        variants.append(("untrusted", rogue_key, rogue_cert))

        for name, key, certificate in variants:
            cert_path = root / f"{name}.pem"
            key_path = root / f"{name}-key.pem"
            _write_cert(cert_path, certificate)
            _write_key(key_path, key)
            try:
                reader, writer = await self._send(
                    self._client_context(
                        certificate_path=cert_path,
                        key_path=key_path,
                    )
                )
            except (ConnectionError, OSError, ssl.SSLError):
                continue
            await reader.read()
            writer.close()
            await writer.wait_closed()

        self.assertEqual(
            len(self.repository.list_observations(self.project_id, protocol="syslog")),
            0,
        )

    async def test_server_identity_and_cipher_policy_mismatch_hard_fail(self) -> None:
        with self.assertRaises((ConnectionError, OSError, ssl.SSLError)):
            await self._send(
                self._client_context(),
                server_hostname="wrong.local",
            )
        with self.assertRaises((ConnectionError, OSError, ssl.SSLError)):
            await self._send(
                self._client_context(
                    cipher="ECDHE-RSA-AES128-GCM-SHA256",
                )
            )

        self.assertEqual(
            len(self.repository.list_observations(self.project_id, protocol="syslog")),
            0,
        )

    def test_profile_hash_binds_trust_identity_eku_and_algorithm_policy(self) -> None:
        payload = self.tls_profile.to_payload()

        self.assertEqual(payload["expected_peer_identity"], "generator.local")
        self.assertEqual(payload["required_peer_eku_oid"], "1.3.6.1.5.5.7.3.2")
        self.assertEqual(payload["minimum_version"], "TLSv1.2")
        self.assertEqual(payload["maximum_version"], "TLSv1.2")
        self.assertEqual(payload["cipher_allowlist"], [_CIPHER])
        self.assertEqual(len(self.tls_profile.profile_sha256), 64)

    def test_profile_binds_tls_sources_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/syslog/framing.py",
            "src/netverify/syslog/tcp.py",
            "src/netverify/syslog/tls.py",
            "src/netverify/syslog/ingest.py",
            "src/netverify/syslog/__init__.py",
            "tests/test_syslog_tls.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
