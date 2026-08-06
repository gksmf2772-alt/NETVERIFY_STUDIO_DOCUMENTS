from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from netverify.file_transfer import (
    ExplicitFtpsClient,
    ExplicitFtpsTlsPolicy,
    FtpClientConfig,
    FtpClientError,
    FtpCredentials,
    FtpDataMode,
)
from netverify.security import SecretValue

_CIPHER = "ECDHE-RSA-AES256-GCM-SHA384"


class _ExplicitFtpsFixture:
    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        self.files: dict[str, bytes] = {"seed.bin": b"explicit ftps seed"}
        self.server: asyncio.AbstractServer | None = None
        self.commands: list[str] = []
        self.data_tls_versions: list[str] = []

    async def start(self) -> tuple[str, int]:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        host, port = self.server.sockets[0].getsockname()[:2]
        return str(host), int(port)

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tls_active = False
        private_data = False
        passive_socket: socket.socket | None = None
        active_endpoint: tuple[str, int] | None = None
        rename_source: str | None = None

        async def reply(line: str) -> None:
            writer.write(line.encode("ascii") + b"\r\n")
            await writer.drain()

        def open_passive() -> int:
            nonlocal passive_socket
            passive_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            passive_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            passive_socket.bind(("127.0.0.1", 0))
            passive_socket.listen(1)
            passive_socket.settimeout(3)
            return int(passive_socket.getsockname()[1])

        async def protected_send(payload: bytes) -> None:
            nonlocal passive_socket
            if not private_data:
                raise AssertionError("data transfer attempted before PROT P")
            listener = passive_socket
            passive_socket = None
            await asyncio.to_thread(self._send_tls_data, listener, active_endpoint, payload)

        async def protected_receive() -> bytes:
            nonlocal passive_socket
            if not private_data:
                raise AssertionError("data transfer attempted before PROT P")
            listener = passive_socket
            passive_socket = None
            return await asyncio.to_thread(self._receive_tls_data, listener, active_endpoint)

        await reply("220 explicit FTPS fixture")
        try:
            while raw := await reader.readline():
                line = raw.rstrip(b"\r\n").decode("utf-8")
                verb, _, argument = line.partition(" ")
                verb = verb.upper()
                self.commands.append(verb if verb != "PASS" else "PASS")
                if verb == "AUTH" and argument.upper() == "TLS" and not tls_active:
                    await reply("234 proceed with TLS")
                    await writer.start_tls(self.context, ssl_handshake_timeout=3)
                    tls_active = True
                elif not tls_active:
                    await reply("534 TLS required")
                elif verb == "USER":
                    await reply("331 password required")
                elif verb == "PASS":
                    await reply("230 logged in")
                elif verb == "PBSZ" and argument == "0":
                    await reply("200 PBSZ set")
                elif verb == "PROT" and argument == "P":
                    private_data = True
                    await reply("200 private data protection set")
                elif verb == "TYPE":
                    await reply("200 type set")
                elif verb == "EPSV":
                    port = open_passive()
                    await reply(f"229 entering extended passive mode (|||{port}|)")
                elif verb == "PORT":
                    values = [int(value) for value in argument.split(",")]
                    address = ".".join(str(value) for value in values[:4])
                    if address != str(writer.get_extra_info("peername")[0]):
                        await reply("501 bounce rejected")
                    else:
                        active_endpoint = (address, values[4] * 256 + values[5])
                        await reply("200 active endpoint accepted")
                elif verb == "LIST":
                    await reply("150 opening protected data")
                    await protected_send(b"-rw-r--r-- 1 user group 18 Jan 01 00:00 seed.bin\r\n")
                    await reply("226 list complete")
                elif verb == "RETR":
                    await reply("150 opening protected data")
                    await protected_send(self.files[argument])
                    await reply("226 download complete")
                elif verb == "STOR":
                    await reply("150 opening protected data")
                    self.files[argument] = await protected_receive()
                    await reply("226 upload complete")
                elif verb == "RNFR":
                    rename_source = argument
                    await reply("350 destination required")
                elif verb == "RNTO":
                    self.files[argument] = self.files.pop(rename_source)
                    rename_source = None
                    await reply("250 renamed")
                elif verb == "DELE":
                    self.files.pop(argument, None)
                    await reply("250 deleted")
                elif verb == "QUIT":
                    await reply("221 goodbye")
                    break
                else:
                    await reply("502 unsupported")
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            pass
        finally:
            if passive_socket is not None:
                passive_socket.close()
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass

    def _tls_socket(
        self,
        listener: socket.socket | None,
        active_endpoint: tuple[str, int] | None,
    ) -> ssl.SSLSocket:
        if listener is not None:
            raw, _peer = listener.accept()
            listener.close()
        elif active_endpoint is not None:
            raw = socket.create_connection(active_endpoint, timeout=3)
        else:
            raise AssertionError("data transfer has no endpoint")
        raw.settimeout(3)
        protected = self.context.wrap_socket(raw, server_side=True)
        self.data_tls_versions.append(protected.version())
        return protected

    def _send_tls_data(
        self,
        listener: socket.socket | None,
        active_endpoint: tuple[str, int] | None,
        payload: bytes,
    ) -> None:
        with self._tls_socket(listener, active_endpoint) as protected:
            protected.sendall(payload)

    def _receive_tls_data(
        self,
        listener: socket.socket | None,
        active_endpoint: tuple[str, int] | None,
    ) -> bytes:
        chunks: list[bytes] = []
        with self._tls_socket(listener, active_endpoint) as protected:
            while chunk := protected.recv(65536):
                chunks.append(chunk)
        return b"".join(chunks)


class ExplicitFtpsClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        paths, self.certificate_der = _write_certificates(Path(self.temp.name))
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.maximum_version = ssl.TLSVersion.TLSv1_2
        server_context.set_ciphers(_CIPHER)
        server_context.load_cert_chain(paths["server_cert"], paths["server_key"])
        self.fixture = _ExplicitFtpsFixture(server_context)
        self.host, self.port = await self.fixture.start()
        self.policy = ExplicitFtpsTlsPolicy(
            trust_store_path=Path(paths["ca_cert"]),
            expected_server_identity="127.0.0.1",
            cipher_allowlist=(_CIPHER,),
            minimum_version="TLSv1.2",
            maximum_version="TLSv1.2",
            pinned_certificate_sha256=hashlib.sha256(self.certificate_der).hexdigest(),
            handshake_timeout=3,
        )

    async def asyncTearDown(self) -> None:
        await self.fixture.close()
        self.temp.cleanup()

    async def test_explicit_control_private_data_identity_pin_and_boundary(self) -> None:
        config = FtpClientConfig(host=self.host, port=self.port, reply_timeout=3, data_timeout=3)
        credentials = FtpCredentials("operator", SecretValue("protected-password"))
        async with await ExplicitFtpsClient.connect(config, credentials, self.policy) as client:
            listing = await client.list()
            self.assertIn(b"seed.bin", listing.data)
            active = await client.download_bytes("seed.bin", data_mode=FtpDataMode.ACTIVE)
            self.assertEqual(active.data, b"explicit ftps seed")
            published = await client.upload_bytes(b"private payload", "published.bin")
            self.assertEqual(published.remote_redownload_sha256, published.local_sha256)
            self.assertEqual(client.control_tls_evidence.protection, "private")
            self.assertGreaterEqual(len(client.data_tls_evidence), 4)
            self.assertTrue(
                all(
                    item.peer_certificate_sha256 == self.policy.normalized_pin
                    for item in client.tls_evidence
                )
            )
            self.assertEqual(client.support_boundary.implicit_ftps_990, "unsupported(v1)")
            self.assertEqual(client.support_boundary.clear_data_protection, "unsupported")

        self.assertEqual(self.fixture.commands[:5], ["AUTH", "USER", "PASS", "PBSZ", "PROT"])
        self.assertTrue(self.fixture.data_tls_versions)
        self.assertTrue(all(version == "TLSv1.2" for version in self.fixture.data_tls_versions))

        wrong_pin = ExplicitFtpsTlsPolicy(
            trust_store_path=self.policy.trust_store_path,
            expected_server_identity="127.0.0.1",
            cipher_allowlist=(_CIPHER,),
            minimum_version="TLSv1.2",
            maximum_version="TLSv1.2",
            pinned_certificate_sha256="00" * 32,
            handshake_timeout=3,
        )
        with self.assertRaisesRegex(FtpClientError, "ftps_tls_pin"):
            await ExplicitFtpsClient.connect(config, credentials, wrong_pin)


def _write_certificates(directory: Path) -> tuple[dict[str, str], bytes]:
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NetVerify FTPS Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    paths = {
        "ca_cert": str(directory / "ca.pem"),
        "server_cert": str(directory / "server.pem"),
        "server_key": str(directory / "server-key.pem"),
    }
    Path(paths["ca_cert"]).write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    Path(paths["server_cert"]).write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    Path(paths["server_key"]).write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return paths, server_cert.public_bytes(serialization.Encoding.DER)


if __name__ == "__main__":
    unittest.main()
