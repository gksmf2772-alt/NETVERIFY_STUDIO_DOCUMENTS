from __future__ import annotations

import asyncio
import secrets
import time
import unittest
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.device_cli import (
    TELNET_RESULT_KEY,
    TelnetEndpoint,
    TelnetPasswordCredential,
    TelnetPolicyError,
    TelnetProfile,
    TelnetSession,
    sign_telnet_legacy_policy,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"
_USERNAME = "telnet-user"


@dataclass(slots=True)
class _State:
    password: bytes
    connections: int = 0
    usernames: list[bytes] = field(default_factory=list)
    passwords: list[bytes] = field(default_factory=list)
    commands: list[bytes] = field(default_factory=list)
    client_wire: bytearray = field(default_factory=bytearray)


class _ClientWireParser:
    def __init__(self) -> None:
        self._state = "data"
        self._pending_cr = False
        self._application = bytearray()

    def feed(self, chunk: bytes) -> list[bytes]:
        lines: list[bytes] = []
        for value in chunk:
            if self._state == "data":
                if value == 255:
                    self._state = "iac"
                else:
                    self._append(value, lines)
            elif self._state == "iac":
                if value == 255:
                    self._append(255, lines)
                    self._state = "data"
                elif value in (251, 252, 253, 254):
                    self._state = "neg-option"
                elif value == 250:
                    self._state = "subneg"
                else:
                    self._state = "data"
            elif self._state == "neg-option":
                self._state = "data"
            elif self._state == "subneg":
                if value == 255:
                    self._state = "subneg-iac"
            elif value == 240:
                self._state = "data"
            elif value != 255:
                self._state = "subneg"
        return lines

    def _append(self, value: int, lines: list[bytes]) -> None:
        if self._pending_cr:
            self._pending_cr = False
            if value == 10:
                lines.append(bytes(self._application))
                self._application.clear()
                return
            if value == 0:
                self._application.append(13)
                return
            self._application.append(13)
        if value == 13:
            self._pending_cr = True
        elif value == 10:
            lines.append(bytes(self._application))
            self._application.clear()
        else:
            self._application.append(value)


class _Resolver:
    def __init__(self, password: str) -> None:
        self._password = password
        self.resolutions = 0
        self.secrets: list[SecretValue] = []

    async def resolve(self, credential_ref: str) -> TelnetPasswordCredential:
        if credential_ref != "credential-ref:telnet-test":
            raise KeyError(credential_ref)
        self.resolutions += 1
        secret = SecretValue(self._password)
        self.secrets.append(secret)
        return TelnetPasswordCredential(_USERNAME, secret)


class CliTelnetTests(unittest.IsolatedAsyncioTestCase):
    async def test_policy_split_iac_nvt_secret_redaction_and_reconnect(self) -> None:
        password = secrets.token_urlsafe(24)
        state = _State(password.encode())
        server = await asyncio.start_server(
            lambda reader, writer: self._serve(state, reader, writer), _HOST, 0
        )
        self.addAsyncCleanup(self._close_server, server)
        port = server.sockets[0].getsockname()[1]
        endpoint = TelnetEndpoint(
            endpoint_id="endpoint:telnet-test",
            remote_host=_HOST,
            remote_port=port,
            credential_ref="credential-ref:telnet-test",
        )
        profile = TelnetProfile(
            profile_id="telnet-cp949",
            legacy_policy_id="telnet-policy-test",
            secret_policy_id="secret-policy:test",
            lab_target_cidrs=("127.0.0.0/8",),
            explicit_opt_in=True,
            prompt_pattern="router> ?$",
            encoding="cp949",
            terminal_type="VT100",
            read_timeout_seconds=1,
            prompt_timeout_seconds=3,
            max_reconnects=1,
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        policy = sign_telnet_legacy_policy(
            policy_id="telnet-policy-test",
            allowed_cidrs=("127.0.0.0/8",),
            allowed_endpoint_ids=(endpoint.endpoint_id,),
            allowed_ports=(port,),
            secret_policy_id="secret-policy:test",
            lease_id="lease:telnet-test",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 300_000_000_000,
            max_connections=2,
            private_key=signer,
        )
        resolver = _Resolver(password)

        with self.assertRaises(TelnetPolicyError) as missing_policy:
            await TelnetSession.connect(
                endpoint,
                profile,
                resolver,
                legacy_policy=None,
                policy_public_key=None,
            )
        self.assertEqual(missing_policy.exception.code, "TELNET_LEGACY_POLICY_REQUIRED")
        self.assertEqual(state.connections, 0)
        self.assertEqual(resolver.resolutions, 0)

        session = await TelnetSession.connect(
            endpoint,
            profile,
            resolver,
            legacy_policy=policy,
            policy_public_key=signer.public_key(),
        )
        first = await session.execute("show value")
        reconnect_banner = await session.reconnect()
        second = await session.execute("show value")
        transcript = session.transcript
        evidence = session.evidence
        await session.close()

        self.assertEqual(session.banner, "비동기 배너")
        self.assertEqual(reconnect_banner, "비동기 배너")
        self.assertIn(b"value=\xff\r\n", first.raw_application_output)
        self.assertIn(b"value=\xff\r\n", second.raw_application_output)
        self.assertIn("value=", first.normalized_output)
        self.assertEqual(state.connections, 2)
        self.assertEqual(state.usernames, [_USERNAME.encode(), _USERNAME.encode()])
        self.assertEqual(state.passwords, [password.encode(), password.encode()])
        self.assertEqual(state.commands, [b"show value", b"show value"])
        self.assertIn(b"\xff\xfd\x01", bytes(state.client_wire))
        self.assertIn(b"\xff\xfb\x18", bytes(state.client_wire))
        self.assertIn(b"\xff\xfa\x18\x00VT100\xff\xf0", bytes(state.client_wire))
        self.assertEqual(evidence.result_key, TELNET_RESULT_KEY)
        self.assertEqual(evidence.connect_generation, 2)
        self.assertEqual(evidence.reconnect_count, 1)
        self.assertTrue(evidence.remote_echo)
        self.assertFalse(evidence.local_echo)
        self.assertEqual(transcript.command_history, ("show value", "show value"))
        self.assertEqual(transcript.omitted_secret_input_count, 2)
        self.assertEqual(transcript.secret_input_event_count, 0)
        self.assertGreaterEqual(transcript.redacted_server_echo_count, 2)
        self.assertEqual({event.connect_generation for event in transcript.events}, {1, 2})
        serialized = b"".join(
            event.raw_wire + event.application_data for event in transcript.events
        )
        self.assertNotIn(password.encode(), serialized)
        self.assertNotIn(password, transcript.normalized_output)
        self.assertNotIn(password, "\n".join(transcript.command_history))
        self.assertEqual(resolver.resolutions, 2)
        self.assertTrue(
            all(
                secret.reveal_bytes() == b"\x00" * len(password.encode())
                for secret in resolver.secrets
            )
        )

    async def _serve(
        self,
        state: _State,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        state.connections += 1
        parser = _ClientWireParser()
        try:
            for part in (b"\xff", b"\xfb", b"\x01", b"\xff\xfd", b"\x18"):
                writer.write(part)
                await writer.drain()
                await asyncio.sleep(0.005)
            for part in (b"\xff\xfa\x18\x01\xff", b"\xf0"):
                writer.write(part)
                await writer.drain()
                await asyncio.sleep(0.005)
            banner = "비동기 배너\r\nUsername: ".encode("cp949")
            split = banner.index(b"\r") + 1
            writer.write(banner[:split])
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(banner[split:])
            await writer.drain()

            username = await self._read_line(state, parser, reader)
            state.usernames.append(username)
            writer.write(b"Password: ")
            await writer.drain()
            supplied_password = await self._read_line(state, parser, reader)
            state.passwords.append(supplied_password)
            writer.write(supplied_password + b"\r\nready\r\0router> ")
            await writer.drain()

            command = await self._read_line(state, parser, reader)
            state.commands.append(command)
            writer.write(command + b"\r\nvalue=\xff")
            await writer.drain()
            await asyncio.sleep(0.005)
            writer.write(b"\xff\r")
            await writer.drain()
            await asyncio.sleep(0.005)
            writer.write(b"\0\r\nrouter> ")
            await writer.drain()
            await reader.read()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    @staticmethod
    async def _read_line(
        state: _State,
        parser: _ClientWireParser,
        reader: asyncio.StreamReader,
    ) -> bytes:
        while True:
            chunk = await reader.read(64)
            if not chunk:
                raise ConnectionError("client closed before line")
            state.client_wire.extend(chunk)
            lines = parser.feed(chunk)
            if lines:
                return lines[0]

    @staticmethod
    async def _close_server(server: asyncio.Server) -> None:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
