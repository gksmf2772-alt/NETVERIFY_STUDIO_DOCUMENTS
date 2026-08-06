from __future__ import annotations

import hmac
import secrets
import time
import unittest
from dataclasses import dataclass

import asyncssh

from netverify.device_cli import (
    CliHostTrustError,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshError,
    CliSshSession,
    DeviceCliProfile,
    approve_tofu_observation,
    observe_cli_host_key,
    resolve_cli_host_trust,
)
from netverify.security import SecretValue

_HOST = "127.0.0.1"
_USERNAME = "trust-user"


@dataclass(slots=True)
class _State:
    password: str
    begin_auth_count: int = 0
    password_attempts: int = 0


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


class _Resolver:
    def __init__(self, password: str) -> None:
        self._password = password
        self.resolution_count = 0
        self.secrets: list[SecretValue] = []

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        if credential_ref != "credential-ref:trust-test":
            raise KeyError(credential_ref)
        self.resolution_count += 1
        secret = SecretValue(self._password)
        self.secrets.append(secret)
        return CliPasswordCredential(_USERNAME, secret)


def _profile() -> DeviceCliProfile:
    return DeviceCliProfile(profile_id="trust-test", prompt_pattern="router> ?$")


def _endpoint(port: int, trust: CliHostTrustPolicy) -> CliSshEndpoint:
    return CliSshEndpoint(
        endpoint_id="endpoint:trust-test",
        remote_host=_HOST,
        remote_port=port,
        credential_ref="credential-ref:trust-test",
        trust=trust,
    )


class CliSshTrustTests(unittest.IsolatedAsyncioTestCase):
    async def test_tofu_pin_rotation_and_host_ca_are_pre_auth_fail_closed(self) -> None:
        password = secrets.token_urlsafe(24)
        first_key = asyncssh.generate_private_key("ssh-ed25519")
        first_state = _State(password)
        first_server = await self._start_server(first_state, first_key)
        port = first_server.get_port()

        observation = await observe_cli_host_key(_HOST, port, connect_timeout_seconds=5)
        self.assertEqual(first_state.begin_auth_count, 0)
        approval = approve_tofu_observation(
            observation,
            endpoint_id="endpoint:trust-test",
            approved_by="operator:test",
            validity_seconds=300,
        )
        tofu_policy = CliHostTrustPolicy(
            policy_id="approved-tofu-test",
            mode=CliHostTrustMode.APPROVED_TOFU,
            tofu_approval=approval,
        )
        tofu_resolver = _Resolver(password)
        tofu_session = await CliSshSession.connect(
            _endpoint(port, tofu_policy), _profile(), tofu_resolver
        )
        await tofu_session.close()
        self.assertEqual(tofu_session.evidence.trust_mode, CliHostTrustMode.APPROVED_TOFU)
        self.assertEqual(first_state.password_attempts, 1)

        pin_policy = CliHostTrustPolicy(
            policy_id="pin-test",
            mode=CliHostTrustMode.PINNED_SHA256,
            pinned_sha256=first_key.get_fingerprint("sha256"),
        )
        pin_session = await CliSshSession.connect(
            _endpoint(port, pin_policy), _profile(), _Resolver(password)
        )
        await pin_session.close()
        first_server.close()
        await first_server.wait_closed()

        replacement_key = asyncssh.generate_private_key("ssh-ed25519")
        replacement_state = _State(password)
        replacement_server = await self._start_server(replacement_state, replacement_key, port=port)
        self.addAsyncCleanup(self._close_server, replacement_server)
        replacement_resolver = _Resolver(password)
        with self.assertRaises(CliSshError) as rotated:
            await CliSshSession.connect(
                _endpoint(port, pin_policy), _profile(), replacement_resolver
            )
        self.assertEqual(rotated.exception.code, "CLI_SSH_HOST_KEY_REJECTED")
        self.assertEqual(replacement_state.begin_auth_count, 0)
        self.assertEqual(replacement_state.password_attempts, 0)
        self.assertTrue(
            all(
                secret.reveal_bytes() == b"\x00" * len(password.encode())
                for secret in replacement_resolver.secrets
            )
        )

        ca_key = asyncssh.generate_private_key("ssh-ed25519")
        certified_key = asyncssh.generate_private_key("ssh-ed25519")
        certificate = ca_key.generate_host_certificate(
            certified_key,
            "cli-trust-fixture",
            principals=(_HOST,),
            valid_after=time.time() - 60,
            valid_before=time.time() + 300,
        )
        ca_state = _State(password)
        ca_server = await self._start_server(ca_state, certified_key, certificate=certificate)
        self.addAsyncCleanup(self._close_server, ca_server)
        ca_policy = CliHostTrustPolicy(
            policy_id="host-ca-test",
            mode=CliHostTrustMode.HOST_CA,
            ca_public_keys=(ca_key.export_public_key("openssh"),),
            expected_principals=(_HOST,),
        )
        ca_session = await CliSshSession.connect(
            _endpoint(ca_server.get_port(), ca_policy),
            _profile(),
            _Resolver(password),
        )
        await ca_session.close()
        self.assertEqual(ca_session.evidence.trust_mode, CliHostTrustMode.HOST_CA)
        self.assertEqual(ca_state.password_attempts, 1)

        wrong_ca = asyncssh.generate_private_key("ssh-ed25519")
        untrusted_policy = CliHostTrustPolicy(
            policy_id="wrong-host-ca-test",
            mode=CliHostTrustMode.HOST_CA,
            ca_public_keys=(wrong_ca.export_public_key("openssh"),),
            expected_principals=(_HOST,),
        )
        before_auth = ca_state.begin_auth_count
        with self.assertRaises(CliSshError) as untrusted:
            await CliSshSession.connect(
                _endpoint(ca_server.get_port(), untrusted_policy),
                _profile(),
                _Resolver(password),
            )
        self.assertEqual(untrusted.exception.code, "CLI_SSH_HOST_KEY_REJECTED")
        self.assertEqual(ca_state.begin_auth_count, before_auth)

        with self.assertRaises(CliHostTrustError) as expired:
            resolve_cli_host_trust(
                tofu_policy,
                endpoint_id="endpoint:trust-test",
                remote_host=_HOST,
                remote_port=port,
                now_ns=approval.expires_at_ns,
            )
        self.assertEqual(expired.exception.code, "CLI_SSH_TOFU_APPROVAL_EXPIRED")

    async def _start_server(
        self,
        state: _State,
        host_key: asyncssh.SSHKey,
        *,
        port: int = 0,
        certificate: asyncssh.SSHCertificate | None = None,
    ) -> asyncssh.SSHAcceptor:
        options: dict[str, object] = {
            "config": None,
            "server_host_keys": [host_key],
            "kex_algs": ("curve25519-sha256",),
            "encryption_algs": ("aes256-gcm@openssh.com",),
            "mac_algs": ("hmac-sha2-256",),
            "compression_algs": ("none",),
            "encoding": None,
            "login_timeout": 5,
        }
        if certificate is not None:
            options["server_host_certs"] = [certificate]
        return await asyncssh.create_server(lambda: _Server(state), _HOST, port, **options)

    @staticmethod
    async def _close_server(server: asyncssh.SSHAcceptor) -> None:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
