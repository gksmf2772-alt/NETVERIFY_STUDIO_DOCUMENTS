from __future__ import annotations

import json
import socket
import time
import unittest
from dataclasses import asdict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.tacacs import (
    TacacsAccountingRequest,
    TacacsAuthenticationRequest,
    TacacsAuthorizationRequest,
    TacacsAuthorizationRule,
    TacacsClientBinding,
    TacacsFaultProfile,
    TacacsGenerator,
    TacacsGeneratorConfig,
    TacacsGeneratorError,
    TacacsGeneratorPlan,
    TacacsPolicySet,
    TacacsServer,
    TacacsServerConfig,
    TacacsUser,
    sign_tacacs_generator_policy,
    sign_tacacs_safety_policy,
)


class TacacsGeneratorTest(unittest.IsolatedAsyncioTestCase):
    async def test_supported_actions_rate_seed_ledger_and_unsupported_type(self) -> None:
        port = _free_port()
        shared = SecretValue("generator-shared-canary")
        user = TacacsUser.from_secrets(
            "alice",
            SecretValue("generator-password-canary"),
            groups=("operators",),
            data_response=SecretValue("generator-otp-canary"),
        )
        policy_set = TacacsPolicySet(
            clients=(
                TacacsClientBinding(
                    "generator-client",
                    ("127.0.0.0/8",),
                    "vault://tacacs/generator",
                    shared,
                ),
            ),
            users=(user,),
            authorization_rules=(
                TacacsAuthorizationRule(
                    rule_id="allow-show",
                    effect="allow",
                    users=("alice",),
                    services=("shell",),
                    commands=("show",),
                    ordered_arguments=("cmd-arg=version",),
                ),
                TacacsAuthorizationRule("deny", "deny"),
            ),
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        faults = TacacsFaultProfile()
        server_policy = sign_tacacs_safety_policy(
            policy_id="tacacs-server-generator-test",
            listener_host="127.0.0.1",
            listener_port=port,
            client_cidrs=("127.0.0.0/8",),
            secret_policy_id="server-secret-policy",
            aaa_policy_sha256=policy_set.profile_sha256,
            fixture_profile_sha256=faults.profile_sha256,
            firewall_scope_id="loopback-test",
            max_rate_per_second=1_000,
            max_connections=8,
            max_sessions_per_connection=16,
            max_body_bytes=4096,
            lease_id="server-lease",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        server = TacacsServer(
            TacacsServerConfig("127.0.0.1", port, "server-secret-policy"),
            policy_set,
            server_policy,
            signer.public_key(),
            fault_profile=faults,
        )
        await server.start()
        try:
            generator_signer = Ed25519PrivateKey.generate()
            generator_policy = sign_tacacs_generator_policy(
                policy_id="generator-policy",
                destination_host="127.0.0.1",
                destination_port=port,
                destination_cidrs=("127.0.0.0/8",),
                secret_policy_id="generator-secret-policy",
                max_sessions=5,
                max_sessions_per_second=1_000,
                max_duration_seconds=5,
                lease_id="generator-lease",
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + 60_000_000_000,
                private_key=generator_signer,
            )
            generator = TacacsGenerator(
                TacacsGeneratorConfig(
                    destination_host="127.0.0.1",
                    destination_port=port,
                    local_host="127.0.0.1",
                    secret_policy_id="generator-secret-policy",
                    secret_reference="vault://tacacs/generator",
                    shared_secret=shared,
                ),
                generator_policy,
                generator_signer.public_key(),
            )
            plan = TacacsGeneratorPlan(
                seed=20260804,
                count=5,
                sessions_per_second=1_000,
                requests=(
                    TacacsAuthenticationRequest(
                        "ascii",
                        "ascii",
                        "alice",
                        SecretValue("generator-password-canary"),
                        "vault://users/alice/password",
                        SecretValue("generator-otp-canary"),
                        "vault://users/alice/otp",
                    ),
                    TacacsAuthenticationRequest(
                        "pap",
                        "pap",
                        "alice",
                        SecretValue("generator-password-canary"),
                        "vault://users/alice/password",
                    ),
                    TacacsAuthorizationRequest(
                        "authorize-show",
                        "alice",
                        ("service=shell", "cmd=show", "cmd-arg=version"),
                    ),
                    TacacsAccountingRequest(
                        "account-start",
                        "alice",
                        "start",
                        ("service=shell", "task_id=generator-42", "cmd=show"),
                    ),
                    TacacsAccountingRequest(
                        "account-stop",
                        "alice",
                        "stop",
                        ("service=shell", "task_id=generator-42", "cmd=show"),
                    ),
                ),
            )
            self.assertEqual(generator.prepare(plan), generator.prepare(plan))
            first = await generator.run(plan)
            second = await generator.run(plan)
            self.assertEqual(
                [session.status for session in first.sessions],
                ["pass", "pass", "pass_add", "success", "success"],
            )
            self.assertEqual(first.deterministic_key, second.deterministic_key)
            self.assertEqual(
                [session.prepared.session_id for session in first.sessions],
                [session.prepared.session_id for session in second.sessions],
            )
            self.assertTrue(
                all(
                    packet.attempt == 1
                    for session in first.sessions
                    for packet in session.packet_ledgers
                )
            )
            serialized = json.dumps(asdict(first), default=str)
            for canary in (
                "generator-shared-canary",
                "generator-password-canary",
                "generator-otp-canary",
            ):
                self.assertNotIn(canary, serialized)

            unsupported = TacacsGeneratorPlan(
                seed=1,
                count=1,
                sessions_per_second=1,
                requests=(
                    TacacsAuthenticationRequest(
                        "chap",
                        "chap",
                        "alice",
                        SecretValue("not-sent"),
                        "vault://users/alice/password",
                    ),
                ),
            )
            with self.assertRaisesRegex(TacacsGeneratorError, "tacacs_generator_unsupported_auth"):
                generator.prepare(unsupported)
        finally:
            await server.close()


def _free_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


if __name__ == "__main__":
    unittest.main()
