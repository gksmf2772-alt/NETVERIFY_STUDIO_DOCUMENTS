from __future__ import annotations

import hmac
import secrets
import unittest
from dataclasses import dataclass, field

import asyncssh

from netverify.device_cli import (
    CLI_SSH_JUMP_RESULT_KEY,
    CLI_SSH_SESSION_RESULT_KEY,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshError,
    CliSshJumpError,
    CliSshJumpPolicy,
    CliSshRouteKind,
    CliSshRouteRole,
    CliSshSession,
    DeviceCliProfile,
    approve_cli_ssh_jump,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"


@dataclass(slots=True)
class _State:
    username: str
    password: str
    forward_target: tuple[str, int] | None = None
    begin_auth_count: int = 0
    password_attempts: int = 0
    forwarding_requests: list[tuple[str, int]] = field(default_factory=list)
    exec_commands: list[str] = field(default_factory=list)


class _ExecSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, state: _State) -> None:
        self._state = state
        self._channel: asyncssh.SSHServerChannel[bytes] | None = None
        self._command: str | None = None

    def connection_made(self, channel: asyncssh.SSHServerChannel[bytes]) -> None:
        self._channel = channel

    def exec_requested(self, command: str) -> bool:
        self._command = command
        self._state.exec_commands.append(command)
        return True

    def session_started(self) -> None:
        assert self._channel is not None
        if self._command == "show route":
            self._channel.write(b"via-approved-jump\r\n")
            self._channel.exit(0)
            self._channel.close()


class _Server(asyncssh.SSHServer):
    def __init__(self, state: _State) -> None:
        self._state = state

    def begin_auth(self, username: str) -> bool:
        self._state.begin_auth_count += 1
        return username == self._state.username

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._state.password_attempts += 1
        return username == self._state.username and hmac.compare_digest(
            password, self._state.password
        )

    def connection_requested(
        self,
        dest_host: str,
        dest_port: int,
        orig_host: str,
        orig_port: int,
    ) -> bool:
        del orig_host, orig_port
        self._state.forwarding_requests.append((dest_host, dest_port))
        return self._state.forward_target == (dest_host, dest_port)

    def session_requested(self) -> _ExecSession:
        return _ExecSession(self._state)


class _Resolver:
    def __init__(self, username: str, password: str) -> None:
        self._username = username
        self._password = password

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        if credential_ref != f"credential-ref:{self._username}":
            raise KeyError(credential_ref)
        return CliPasswordCredential(self._username, SecretValue(self._password))


def _endpoint(
    endpoint_id: str,
    username: str,
    port: int,
    host_key: asyncssh.SSHKey,
) -> CliSshEndpoint:
    return CliSshEndpoint(
        endpoint_id=endpoint_id,
        remote_host=_HOST,
        remote_port=port,
        credential_ref=f"credential-ref:{username}",
        trust=CliHostTrustPolicy(
            policy_id=f"pin:{endpoint_id}",
            mode=CliHostTrustMode.PINNED_SHA256,
            pinned_sha256=host_key.get_fingerprint("sha256"),
        ),
    )


class CliSshJumpTests(unittest.IsolatedAsyncioTestCase):
    async def test_exact_one_hop_separate_identity_and_no_direct_fallback(self) -> None:
        jump_password = secrets.token_urlsafe(24)
        target_password = secrets.token_urlsafe(24)
        target_key = asyncssh.generate_private_key("ssh-ed25519")
        target_state = _State("target-user", target_password)
        target_server = await self._start_server(target_state, target_key)
        self.addAsyncCleanup(self._close_server, target_server)
        target_port = target_server.get_port()

        jump_key = asyncssh.generate_private_key("ssh-ed25519")
        jump_state = _State(
            "jump-user",
            jump_password,
            forward_target=(_HOST, target_port),
        )
        jump_server = await self._start_server(jump_state, jump_key)
        jump_port = jump_server.get_port()
        jump_endpoint = _endpoint("endpoint:jump", "jump-user", jump_port, jump_key)
        target_endpoint = _endpoint("endpoint:target", "target-user", target_port, target_key)
        approval = approve_cli_ssh_jump(
            jump_endpoint_id=jump_endpoint.endpoint_id,
            jump_host=jump_endpoint.remote_host,
            jump_port=jump_endpoint.remote_port,
            target_endpoint_id=target_endpoint.endpoint_id,
            target_host=target_endpoint.remote_host,
            target_port=target_endpoint.remote_port,
            approved_by="operator:jump-test",
            validity_seconds=300,
        )
        policy = CliSshJumpPolicy(policy_id="one-hop-test", version=1, approval=approval)
        session = await CliSshSession.connect_via_jump(
            target_endpoint,
            DeviceCliProfile(profile_id="jump-test", prompt_pattern="router> ?$"),
            _Resolver("target-user", target_password),
            jump_endpoint=jump_endpoint,
            jump_credential_resolver=_Resolver("jump-user", jump_password),
            jump_policy=policy,
        )
        result = await session.execute_exec("show route")
        transcript = session.transcript
        evidence = session.evidence
        await session.close()

        self.assertEqual(result.normalized_output, "via-approved-jump")
        self.assertEqual(jump_state.forwarding_requests, [(_HOST, target_port)])
        self.assertEqual(target_state.exec_commands, ["show route"])
        self.assertEqual(evidence.result_key, CLI_SSH_SESSION_RESULT_KEY)
        self.assertEqual(evidence.route_kind, CliSshRouteKind.ONE_HOP)
        self.assertIsNotNone(evidence.jump_evidence)
        assert evidence.jump_evidence is not None
        self.assertEqual(evidence.jump_evidence.result_key, CLI_SSH_JUMP_RESULT_KEY)
        self.assertNotEqual(evidence.result_key, evidence.jump_evidence.result_key)
        self.assertEqual(evidence.jump_evidence.jump.role, CliSshRouteRole.JUMP)
        self.assertEqual(evidence.jump_evidence.target.role, CliSshRouteRole.TARGET)
        self.assertEqual(
            evidence.jump_evidence.jump.host_key_fingerprint,
            jump_key.get_fingerprint("sha256"),
        )
        self.assertEqual(
            evidence.jump_evidence.target.host_key_fingerprint,
            target_key.get_fingerprint("sha256"),
        )
        self.assertNotEqual(
            evidence.jump_evidence.jump.host_key_fingerprint,
            evidence.jump_evidence.target.host_key_fingerprint,
        )
        self.assertEqual(transcript.route_kind, CliSshRouteKind.ONE_HOP)
        self.assertEqual(transcript.jump_endpoint_id, jump_endpoint.endpoint_id)
        self.assertEqual(transcript.jump_event_count, 0)
        self.assertTrue(
            all(
                event.endpoint_id == target_endpoint.endpoint_id
                and event.route_role is CliSshRouteRole.TARGET
                for event in transcript.events
            )
        )

        wrong_target_key = asyncssh.generate_private_key("ssh-ed25519")
        wrong_target = _endpoint(
            target_endpoint.endpoint_id,
            "target-user",
            target_port,
            wrong_target_key,
        )
        target_auth_before = target_state.begin_auth_count
        with self.assertRaises(CliSshError) as wrong_identity:
            await CliSshSession.connect_via_jump(
                wrong_target,
                DeviceCliProfile(profile_id="jump-test", prompt_pattern="router> ?$"),
                _Resolver("target-user", target_password),
                jump_endpoint=jump_endpoint,
                jump_credential_resolver=_Resolver("jump-user", jump_password),
                jump_policy=policy,
            )
        self.assertEqual(wrong_identity.exception.code, "CLI_SSH_HOST_KEY_REJECTED")
        self.assertEqual(target_state.begin_auth_count, target_auth_before)

        jump_server.close()
        await jump_server.wait_closed()
        target_auth_before = target_state.begin_auth_count
        with self.assertRaises(CliSshError):
            await CliSshSession.connect_via_jump(
                target_endpoint,
                DeviceCliProfile(profile_id="jump-test", prompt_pattern="router> ?$"),
                _Resolver("target-user", target_password),
                jump_endpoint=jump_endpoint,
                jump_credential_resolver=_Resolver("jump-user", jump_password),
                jump_policy=policy,
            )
        self.assertEqual(target_state.begin_auth_count, target_auth_before)

        with self.assertRaises(CliSshJumpError) as chained:
            CliSshJumpPolicy(
                policy_id="two-hop-forbidden",
                version=1,
                approval=approval,
                hop_count=2,
            )
        self.assertEqual(chained.exception.code, "CLI_SSH_JUMP_CHAIN_REJECTED")
        with self.assertRaises(CliSshJumpError) as fallback:
            CliSshJumpPolicy(
                policy_id="fallback-forbidden",
                version=1,
                approval=approval,
                allow_direct_fallback=True,
            )
        self.assertEqual(fallback.exception.code, "CLI_SSH_JUMP_DIRECT_FALLBACK_REJECTED")

    @staticmethod
    async def _start_server(state: _State, host_key: asyncssh.SSHKey) -> asyncssh.SSHAcceptor:
        return await asyncssh.create_server(
            lambda: _Server(state),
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

    @staticmethod
    async def _close_server(server: asyncssh.SSHAcceptor) -> None:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
