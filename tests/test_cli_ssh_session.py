from __future__ import annotations

import hmac
import secrets
import unittest
from dataclasses import dataclass, field

import asyncssh

from netverify.device_cli import (
    CliChannelMode,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshSession,
    CliTranscriptDirection,
    DeviceCliProfile,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"
_USERNAME = "cli-user"


@dataclass(slots=True)
class _State:
    password: str
    privilege_secret: bytes
    pty_requests: list[tuple[str, int, int]] = field(default_factory=list)
    shell_requests: int = 0
    exec_commands: list[str] = field(default_factory=list)


class _CliServerSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, state: _State) -> None:
        self._state = state
        self._channel: asyncssh.SSHServerChannel[bytes] | None = None
        self._shell = False
        self._exec_command: str | None = None
        self._input = bytearray()
        self._awaiting_page = False
        self._awaiting_privilege_secret = False

    def connection_made(self, channel: asyncssh.SSHServerChannel[bytes]) -> None:
        self._channel = channel

    def pty_requested(
        self,
        term_type: str,
        term_size: tuple[int, int, int, int],
        term_modes: dict[int, int],
    ) -> bool:
        del term_modes
        self._state.pty_requests.append((term_type, term_size[0], term_size[1]))
        return True

    def shell_requested(self) -> bool:
        self._shell = True
        self._state.shell_requests += 1
        return True

    def exec_requested(self, command: str) -> bool:
        self._exec_command = command
        self._state.exec_commands.append(command)
        return True

    def session_started(self) -> None:
        assert self._channel is not None
        if self._shell:
            self._channel.write("\x1b[33m테스트 장비\x1b[0m\r\nrouter> ".encode("cp949"))
            return
        if self._exec_command == "show version":
            self._channel.write("버전 1.0\r\n".encode("cp949"))
            self._channel.exit(0)
            self._channel.close()

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        assert self._channel is not None
        if datatype is not None:
            self._channel.close()
            return
        if self._awaiting_page:
            if b" " in data:
                self._awaiting_page = False
                self._channel.write("\r\n두번째\r\nrouter> ".encode("cp949"))
            return
        self._input.extend(data)
        while b"\n" in self._input:
            raw_line, _, remaining = self._input.partition(b"\n")
            self._input = bytearray(remaining)
            line = raw_line.rstrip(b"\r")
            if self._awaiting_privilege_secret:
                self._awaiting_privilege_secret = False
                if hmac.compare_digest(line, self._state.privilege_secret):
                    self._channel.write(b"\r\nrouter# ")
                else:
                    self._channel.write(b"\r\nDenied\r\nrouter> ")
                continue
            command = line.decode("cp949")
            if command == "show status":
                self._channel.write(
                    "show status\r\n\x1b[32m첫번째\x1b[0m\r\n--More--".encode("cp949")
                )
                self._awaiting_page = True
            elif command == "enable":
                self._channel.write(b"enable\r\nPassword:")
                self._awaiting_privilege_secret = True
            elif command == "show privileged":
                self._channel.write(b"show privileged\r\nprivileged-ok\r\nrouter# ")
            else:
                self._channel.write(line + b"\r\nunknown\r\nrouter> ")


class _CliServer(asyncssh.SSHServer):
    def __init__(self, state: _State) -> None:
        self._state = state

    def begin_auth(self, username: str) -> bool:
        return username == _USERNAME

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == _USERNAME and hmac.compare_digest(password, self._state.password)

    def session_requested(self) -> _CliServerSession:
        return _CliServerSession(self._state)


class _Resolver:
    def __init__(self, credential: CliPasswordCredential) -> None:
        self._credential = credential

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        if credential_ref != "credential-ref:test":
            raise KeyError(credential_ref)
        return self._credential


class CliSshSessionTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_loopback_shell_exec_profile_and_secret_free_transcript(self) -> None:
        password = secrets.token_urlsafe(24)
        privilege = secrets.token_urlsafe(24)
        state = _State(password=password, privilege_secret=privilege.encode())
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        acceptor = await asyncssh.create_server(
            lambda: _CliServer(state),
            _HOST,
            0,
            config=None,
            server_host_keys=[host_key],
            kex_algs=("curve25519-sha256",),
            encryption_algs=("aes256-gcm@openssh.com",),
            mac_algs=("hmac-sha2-256",),
            compression_algs=("none",),
            encoding=None,
            login_timeout=5,
        )
        self.addAsyncCleanup(self._close_acceptor, acceptor)
        port = acceptor.get_port()
        known_hosts = (
            f"[{_HOST}]:{port}".encode()
            + b" "
            + host_key.export_public_key("openssh").strip()
            + b"\n"
        )
        profile = DeviceCliProfile(
            profile_id="fixture-cp949",
            prompt_pattern="router> ?$",
            privileged_prompt_pattern="router# ?$",
            privilege_command="enable",
            privilege_password_prompt="Password:",
            paging_markers=("--More--",),
            encoding="cp949",
            pty_type="vt100",
            pty_width=132,
            pty_height=43,
        )
        endpoint = CliSshEndpoint(
            endpoint_id="endpoint:test-cli",
            remote_host=_HOST,
            remote_port=port,
            credential_ref="credential-ref:test",
            trust=CliHostTrustPolicy(
                policy_id="test-known-hosts",
                mode=CliHostTrustMode.KNOWN_HOSTS,
                known_hosts=known_hosts,
            ),
        )
        auth_secret = SecretValue(password)
        session = await CliSshSession.connect(
            endpoint,
            profile,
            _Resolver(CliPasswordCredential(_USERNAME, auth_secret)),
        )
        self.addAsyncCleanup(session.close)

        banner = await session.open_shell()
        paged = await session.execute_shell("show status")
        privilege_secret = SecretValue(privilege)
        await session.enter_privileged_mode(privilege_secret)
        privileged = await session.execute_shell("show privileged")
        executed = await session.execute_exec("show version")
        transcript = session.transcript

        self.assertEqual(banner, "테스트 장비")
        self.assertEqual(paged.normalized_output, "첫번째\n두번째")
        self.assertEqual(paged.page_count, 1)
        self.assertEqual(privileged.normalized_output, "privileged-ok")
        self.assertEqual(executed.channel_mode, CliChannelMode.EXEC)
        self.assertEqual(executed.normalized_output, "버전 1.0")
        self.assertEqual(executed.exit_status, 0)
        self.assertEqual(state.pty_requests, [("vt100", 132, 43)])
        self.assertEqual(state.shell_requests, 1)
        self.assertEqual(state.exec_commands, ["show version"])
        self.assertEqual(session.evidence.auth_method, "password")
        self.assertEqual(transcript.secret_input_event_count, 0)
        self.assertEqual(transcript.omitted_secret_input_count, 1)
        self.assertIn(b"\x1b[32m", transcript.raw_ansi_stream)
        self.assertNotIn("\x1b", transcript.normalized_output)
        self.assertTrue(
            any(
                event.direction is CliTranscriptDirection.CLIENT_TO_SERVER
                and event.channel_mode is CliChannelMode.SHELL
                for event in transcript.events
            )
        )
        serialized_events = b"".join(event.data for event in transcript.events)
        self.assertNotIn(password.encode(), serialized_events)
        self.assertNotIn(privilege.encode(), serialized_events)
        self.assertEqual(auth_secret.reveal_bytes(), b"\x00" * len(password.encode()))
        self.assertEqual(privilege_secret.reveal_bytes(), b"\x00" * len(privilege.encode()))

    @staticmethod
    async def _close_acceptor(acceptor: asyncssh.SSHAcceptor) -> None:
        acceptor.close()
        await acceptor.wait_closed()


if __name__ == "__main__":
    unittest.main()
