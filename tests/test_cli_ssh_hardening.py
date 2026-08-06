from __future__ import annotations

import asyncio
import hmac
import secrets
import unittest
from dataclasses import dataclass

import asyncssh

from netverify.device_cli import (
    DEFAULT_CLI_SSH_ALGORITHM_POLICY,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliPromptGuardError,
    CliSshAlgorithmPolicy,
    CliSshEndpoint,
    CliSshError,
    CliSshHardeningError,
    CliSshSession,
    DeviceCliProfile,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"
_USERNAME = "hardening-user"


@dataclass(slots=True)
class _State:
    password: str
    mode: str
    begin_auth_count: int = 0
    password_attempts: int = 0


class _FailureSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, state: _State) -> None:
        self._state = state
        self._channel: asyncssh.SSHServerChannel[bytes] | None = None
        self._writer_task: asyncio.Task[None] | None = None

    def connection_made(self, channel: asyncssh.SSHServerChannel[bytes]) -> None:
        self._channel = channel

    def pty_requested(
        self,
        term_type: str,
        term_size: tuple[int, int, int, int],
        term_modes: dict[int, int],
    ) -> bool:
        del term_type, term_size, term_modes
        return True

    def shell_requested(self) -> bool:
        return True

    def session_started(self) -> None:
        assert self._channel is not None
        if self._state.mode == "channel-close":
            self._channel.close()
        elif self._state.mode == "prompt-not-found":
            self._writer_task = asyncio.create_task(self._write_without_prompt())

    async def _write_without_prompt(self) -> None:
        assert self._channel is not None
        try:
            for _ in range(100):
                self._channel.write(b"still-running\r\n")
                await asyncio.sleep(0.01)
        except (asyncio.CancelledError, BrokenPipeError):
            return

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        if self._writer_task is not None:
            self._writer_task.cancel()


class _Server(asyncssh.SSHServer):
    def __init__(self, state: _State) -> None:
        self._state = state

    def begin_auth(self, username: str) -> bool:
        self._state.begin_auth_count += 1
        return username == _USERNAME

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._state.password_attempts += 1
        return username == _USERNAME and hmac.compare_digest(password, self._state.password)

    def session_requested(self) -> _FailureSession:
        return _FailureSession(self._state)


class _Resolver:
    def __init__(self, password: str) -> None:
        self._password = password

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        if credential_ref != "credential-ref:hardening-test":
            raise KeyError(credential_ref)
        return CliPasswordCredential(_USERNAME, SecretValue(self._password))


class CliSshHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def test_weak_kex_and_three_interaction_failures_are_distinct(self) -> None:
        password = secrets.token_urlsafe(24)
        weak_state = _State(password, "read-timeout")
        weak_key = asyncssh.generate_private_key("ssh-ed25519")
        weak_server = await self._start_server(
            weak_state,
            weak_key,
            kex_algorithms=("diffie-hellman-group14-sha1",),
        )
        self.addAsyncCleanup(self._close_server, weak_server)
        with self.assertRaises(CliSshError) as weak:
            await CliSshSession.connect(
                self._endpoint(weak_server.get_port(), weak_key),
                self._profile(),
                _Resolver(password),
            )
        self.assertEqual(weak.exception.code, "CLI_SSH_ALGORITHM_NEGOTIATION_FAILED")
        self.assertEqual(weak_state.begin_auth_count, 0)
        self.assertEqual(weak_state.password_attempts, 0)

        error_codes: list[str] = []
        for mode in ("read-timeout", "prompt-not-found", "channel-close"):
            state = _State(password, mode)
            key = asyncssh.generate_private_key("ssh-ed25519")
            server = await self._start_server(state, key, kex_algorithms=("curve25519-sha256",))
            self.addAsyncCleanup(self._close_server, server)
            profile = self._profile()
            session = await CliSshSession.connect(
                self._endpoint(server.get_port(), key), profile, _Resolver(password)
            )
            self.assertEqual(
                session.evidence.algorithm_policy_sha256,
                DEFAULT_CLI_SSH_ALGORITHM_POLICY.sha256,
            )
            self.assertEqual(session.evidence.algorithm_policy_version, 1)
            self.assertEqual(
                session.evidence.prompt_guard_policy_sha256,
                profile.prompt_guard.sha256,
            )
            try:
                with self.assertRaises(CliSshError) as failure:
                    await session.open_shell()
                error_codes.append(failure.exception.code)
            finally:
                await session.close()
        self.assertEqual(
            error_codes,
            [
                "CLI_SSH_READ_TIMEOUT",
                "CLI_SSH_PROMPT_NOT_FOUND",
                "CLI_SSH_CHANNEL_CLOSED",
            ],
        )

        with self.assertRaises(CliSshHardeningError) as weak_policy:
            CliSshAlgorithmPolicy(
                policy_id="weak-is-forbidden",
                version=1,
                kex_algorithms=("diffie-hellman-group14-sha1",),
                host_key_algorithms=("ssh-ed25519",),
                encryption_algorithms=("aes256-gcm@openssh.com",),
                mac_algorithms=("hmac-sha2-256",),
            )
        self.assertEqual(weak_policy.exception.code, "CLI_SSH_WEAK_ALGORITHM_REJECTED")

        with self.assertRaises(CliPromptGuardError) as long_pattern:
            DeviceCliProfile(profile_id="too-long", prompt_pattern="x" * 129)
        self.assertEqual(long_pattern.exception.code, "CLI_PROMPT_REGEX_INVALID")
        guarded = DeviceCliProfile(profile_id="input-bound", prompt_pattern="x+$")
        with self.assertRaises(CliPromptGuardError) as long_input:
            guarded.matches_prompt("x" * 513)
        self.assertEqual(long_input.exception.code, "CLI_PROMPT_REGEX_INPUT_LIMIT")

    @staticmethod
    def _profile() -> DeviceCliProfile:
        return DeviceCliProfile(
            profile_id="hardening-test",
            prompt_pattern="router> ?$",
            shell_open_timeout_seconds=0.16,
            command_timeout_seconds=0.16,
            read_timeout_seconds=0.05,
        )

    @staticmethod
    def _endpoint(port: int, host_key: asyncssh.SSHKey) -> CliSshEndpoint:
        return CliSshEndpoint(
            endpoint_id="endpoint:hardening-test",
            remote_host=_HOST,
            remote_port=port,
            credential_ref="credential-ref:hardening-test",
            trust=CliHostTrustPolicy(
                policy_id="pin-hardening-test",
                mode=CliHostTrustMode.PINNED_SHA256,
                pinned_sha256=host_key.get_fingerprint("sha256"),
            ),
        )

    @staticmethod
    async def _start_server(
        state: _State,
        host_key: asyncssh.SSHKey,
        *,
        kex_algorithms: tuple[str, ...],
    ) -> asyncssh.SSHAcceptor:
        return await asyncssh.create_server(
            lambda: _Server(state),
            _HOST,
            0,
            config=None,
            server_host_keys=[host_key],
            kex_algs=kex_algorithms,
            encryption_algs=("aes256-gcm@openssh.com",),
            mac_algs=("hmac-sha2-256",),
            compression_algs=("none",),
            encoding=None,
            login_timeout=5,
        )

    @staticmethod
    async def _close_server(server: asyncssh.SSHAcceptor) -> None:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
