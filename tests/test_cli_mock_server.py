from __future__ import annotations

import os
import secrets
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.device_cli import (
    CLI_MOCK_RESULT_KEY,
    CLI_MOCK_V1_UI_EXPOSED,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliMockCommandRule,
    CliMockCredential,
    CliMockProcessController,
    CliMockProtocol,
    CliMockScenario,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshError,
    CliSshSession,
    DeviceCliProfile,
    TelnetClientError,
    TelnetEndpoint,
    TelnetPasswordCredential,
    TelnetProfile,
    TelnetSession,
    sign_telnet_legacy_policy,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"


class _SshResolver:
    def __init__(self, username: str, password: str) -> None:
        self._username = username
        self._password = password

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        if credential_ref != "credential-ref:mock-ssh":
            raise KeyError(credential_ref)
        return CliPasswordCredential(self._username, SecretValue(self._password))


class _TelnetResolver:
    def __init__(self, username: str, password: str) -> None:
        self._username = username
        self._password = password

    async def resolve(self, credential_ref: str) -> TelnetPasswordCredential:
        if credential_ref != "credential-ref:mock-telnet":
            raise KeyError(credential_ref)
        return TelnetPasswordCredential(self._username, SecretValue(self._password))


def _scenario(scenario_id: str, protocol: CliMockProtocol) -> CliMockScenario:
    return CliMockScenario(
        scenario_id=scenario_id,
        protocol=protocol,
        bind_host=_HOST,
        bind_port=0,
        encoding="utf-8",
        banner="fixture-banner\r\n",
        prompt="mock> ",
        username_prompt="Username: ",
        password_prompt="Password: ",
        command_rules=(
            CliMockCommandRule(
                command="show ok",
                response="ok-response",
                delay_ms=25,
                exit_status=7,
            ),
            CliMockCommandRule(
                command="disconnect",
                response="closing",
                close_after_response=True,
            ),
        ),
    )


class CliMockServerTests(unittest.IsolatedAsyncioTestCase):
    async def test_process_isolated_scripted_ssh_and_telnet(self) -> None:
        self.assertFalse(CLI_MOCK_V1_UI_EXPOSED)
        username = "mock-user"
        password = secrets.token_urlsafe(24)

        ssh_credential = CliMockCredential(username, SecretValue(password))
        ssh_controller = await CliMockProcessController.start(
            _scenario("mock-ssh", CliMockProtocol.SSH), ssh_credential
        )
        self.addAsyncCleanup(ssh_controller.close)
        self.assertNotEqual(ssh_controller.ready.pid, os.getpid())
        self.assertEqual(ssh_controller.ready.result_key, CLI_MOCK_RESULT_KEY)
        self.assertFalse(ssh_controller.ready.v1_ui_exposed)
        self.assertIsNotNone(ssh_controller.ready.host_key_fingerprint)
        ssh_endpoint = CliSshEndpoint(
            endpoint_id="endpoint:mock-ssh",
            remote_host=ssh_controller.ready.bind_host,
            remote_port=ssh_controller.ready.bind_port,
            credential_ref="credential-ref:mock-ssh",
            trust=CliHostTrustPolicy(
                policy_id="pin:mock-ssh",
                mode=CliHostTrustMode.PINNED_SHA256,
                pinned_sha256=ssh_controller.ready.host_key_fingerprint or "",
            ),
        )
        ssh_session = await CliSshSession.connect(
            ssh_endpoint,
            DeviceCliProfile(profile_id="mock-ssh", prompt_pattern="mock> ?$"),
            _SshResolver(username, password),
        )
        self.assertEqual(await ssh_session.open_shell(), "fixture-banner")
        started = time.monotonic()
        shell_result = await ssh_session.execute_shell("show ok")
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, 0.02)
        self.assertEqual(shell_result.normalized_output, "ok-response")
        exec_result = await ssh_session.execute_exec("show ok")
        self.assertEqual(exec_result.normalized_output, "ok-response")
        self.assertEqual(exec_result.exit_status, 7)
        with self.assertRaises(CliSshError) as ssh_close:
            await ssh_session.execute_shell("disconnect")
        self.assertEqual(ssh_close.exception.code, "CLI_SSH_CHANNEL_CLOSED")
        await ssh_session.close()
        ssh_snapshot = await ssh_controller.stop()
        self.assertEqual(ssh_snapshot.pid, ssh_controller.ready.pid)
        self.assertEqual(ssh_snapshot.authentication_successes, 1)
        self.assertEqual(
            ssh_snapshot.commands,
            ("show ok", "show ok", "disconnect"),
        )
        self.assertGreaterEqual(ssh_snapshot.closed_connections, 1)

        telnet_credential = CliMockCredential(username, SecretValue(password))
        telnet_controller = await CliMockProcessController.start(
            _scenario("mock-telnet", CliMockProtocol.TELNET), telnet_credential
        )
        self.addAsyncCleanup(telnet_controller.close)
        self.assertNotEqual(telnet_controller.ready.pid, os.getpid())
        telnet_endpoint = TelnetEndpoint(
            endpoint_id="endpoint:mock-telnet",
            remote_host=telnet_controller.ready.bind_host,
            remote_port=telnet_controller.ready.bind_port,
            credential_ref="credential-ref:mock-telnet",
        )
        telnet_profile = TelnetProfile(
            profile_id="mock-telnet",
            legacy_policy_id="policy:mock-telnet",
            secret_policy_id="secret-policy:mock-telnet",
            lab_target_cidrs=("127.0.0.0/8",),
            explicit_opt_in=True,
            prompt_pattern="mock> ?$",
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        policy = sign_telnet_legacy_policy(
            policy_id=telnet_profile.legacy_policy_id,
            allowed_cidrs=("127.0.0.0/8",),
            allowed_endpoint_ids=(telnet_endpoint.endpoint_id,),
            allowed_ports=(telnet_endpoint.remote_port,),
            secret_policy_id=telnet_profile.secret_policy_id,
            lease_id="lease:mock-telnet",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 300_000_000_000,
            max_connections=1,
            private_key=signer,
        )
        telnet_session = await TelnetSession.connect(
            telnet_endpoint,
            telnet_profile,
            _TelnetResolver(username, password),
            legacy_policy=policy,
            policy_public_key=signer.public_key(),
        )
        self.assertEqual(telnet_session.banner, "fixture-banner")
        telnet_result = await telnet_session.execute("show ok")
        self.assertEqual(telnet_result.normalized_output, "ok-response")
        with self.assertRaises(TelnetClientError) as telnet_close:
            await telnet_session.execute("disconnect")
        self.assertEqual(telnet_close.exception.code, "TELNET_CHANNEL_CLOSED")
        await telnet_session.close()
        telnet_snapshot = await telnet_controller.stop()
        self.assertEqual(telnet_snapshot.authentication_successes, 1)
        self.assertEqual(telnet_snapshot.commands, ("show ok", "disconnect"))
        self.assertGreaterEqual(telnet_snapshot.closed_connections, 1)

        self.assertEqual(ssh_credential.password.reveal_bytes(), b"\x00" * len(password.encode()))
        self.assertEqual(
            telnet_credential.password.reveal_bytes(), b"\x00" * len(password.encode())
        )


if __name__ == "__main__":
    unittest.main()
