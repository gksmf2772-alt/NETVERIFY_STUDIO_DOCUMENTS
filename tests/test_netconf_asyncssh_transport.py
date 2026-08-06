from __future__ import annotations

import asyncio
import json
import unittest
from dataclasses import replace
from pathlib import Path

import asyncssh
import cryptography

from netverify.netconf import (
    DEFAULT_NETCONF_SSH_ALGORITHM_POLICY,
    NETCONF_EOM,
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NETCONF_XML_NAMESPACE,
    AsyncSshNetconfTransport,
    NetconfFramingCodec,
    NetconfHostKeyTrust,
    NetconfHostKeyTrustMode,
    NetconfPasswordCredential,
    NetconfPrivateKeyCredential,
    NetconfSession,
    NetconfSshAdapterError,
    NetconfSshAlgorithmPolicy,
    NetconfSshEndpoint,
)
from netverify.security import SecretValue

_CASE_DIR = Path(__file__).parent / "cases"
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_FINGERPRINT_A = "SHA256:" + ("A" * 43)
_FINGERPRINT_B = "SHA256:" + ("B" * 43)


def _wire(name: str) -> bytes:
    return (_FIXTURE_DIR / name).read_bytes()


def _hello_payload(name: str) -> bytes:
    wire = _wire(name)
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _rpc(message_id: str) -> bytes:
    return (f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}"><get/></rpc>').encode()


def _reply(message_id: str) -> bytes:
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">'
        "<data><interfaces/></data></rpc-reply>"
    ).encode()


async def _wait_until(predicate: object, *, turns: int = 200) -> None:
    for _ in range(turns):
        if predicate():  # type: ignore[operator]
            return
        await asyncio.sleep(0)
    raise AssertionError("condition did not become true")


class FakeServerKey:
    def __init__(
        self,
        fingerprint: str = _FINGERPRINT_A,
        algorithm: str = "ssh-ed25519",
    ) -> None:
        self.fingerprint = fingerprint
        self.algorithm = algorithm

    def get_fingerprint(self, hash_name: str = "sha256") -> str:
        if hash_name != "sha256":
            raise AssertionError("adapter requested an unexpected fingerprint hash")
        return self.fingerprint

    def get_algorithm(self) -> str:
        return self.algorithm


class FakeReader:
    def __init__(self) -> None:
        self.values: asyncio.Queue[bytes | Exception] = asyncio.Queue()
        self.read_sizes: list[int] = []

    def push(self, value: bytes | Exception) -> None:
        self.values.put_nowait(value)

    async def read(self, max_bytes: int = -1) -> bytes:
        self.read_sizes.append(max_bytes)
        value = await self.values.get()
        if isinstance(value, Exception):
            raise value
        return value


class FakeWriter:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.drain_calls = 0
        self.close_calls = 0
        self.wait_closed_calls = 0
        self.write_error: Exception | None = None

    def write(self, data: bytes) -> None:
        if self.write_error is not None:
            raise self.write_error
        self.writes.append(bytes(data))

    async def drain(self) -> None:
        self.drain_calls += 1

    def close(self) -> None:
        self.close_calls += 1

    async def wait_closed(self) -> None:
        self.wait_closed_calls += 1


class FakeConnection:
    def __init__(
        self,
        *,
        fingerprint: str = _FINGERPRINT_A,
        username: str = "fixture-user",
    ) -> None:
        self.server_key: FakeServerKey | None = FakeServerKey(fingerprint)
        self.extra_info: dict[str, object] = {
            "username": username,
            "send_cipher": "aes256-gcm@openssh.com",
            "recv_cipher": "aes256-gcm@openssh.com",
            "send_mac": "",
            "recv_mac": "",
        }
        self.writer = FakeWriter()
        self.stdout = FakeReader()
        self.stderr = FakeReader()
        self.open_calls: list[dict[str, object]] = []
        self.open_error: Exception | None = None
        self.close_calls = 0
        self.wait_closed_calls = 0

    async def open_session(self, **kwargs: object) -> tuple[FakeWriter, FakeReader, FakeReader]:
        self.open_calls.append(dict(kwargs))
        if self.open_error is not None:
            raise self.open_error
        return self.writer, self.stdout, self.stderr

    def get_server_host_key(self) -> FakeServerKey | None:
        return self.server_key

    def get_extra_info(self, name: str, default: object = None) -> object:
        return self.extra_info.get(name, default)

    def close(self) -> None:
        self.close_calls += 1

    async def wait_closed(self) -> None:
        self.wait_closed_calls += 1


class StaticCredentialResolver:
    def __init__(self, credential: object = None, error: Exception | None = None) -> None:
        self.credential = credential
        self.error = error
        self.calls: list[str] = []

    async def resolve(self, credential_ref: str) -> object:
        self.calls.append(credential_ref)
        if self.error is not None:
            raise self.error
        return self.credential


class RecordingConnector:
    def __init__(
        self,
        connection: FakeConnection,
        *,
        error: Exception | None = None,
        exercise_pin: bool = True,
    ) -> None:
        self.connection = connection
        self.error = error
        self.exercise_pin = exercise_pin
        self.calls: list[tuple[str, int, dict[str, object]]] = []
        self.started = asyncio.Event()
        self.wait_forever = False

    async def __call__(self, host: str, port: int, **kwargs: object) -> FakeConnection:
        self.calls.append((host, port, dict(kwargs)))
        self.started.set()
        if self.wait_forever:
            await asyncio.Event().wait()
        if self.error is not None:
            raise self.error
        if self.exercise_pin and "client_factory" in kwargs:
            client = kwargs["client_factory"]()  # type: ignore[operator]
            key = self.connection.get_server_host_key()
            if key is None or not client.validate_host_public_key(host, host, port, key):
                raise asyncssh.HostKeyNotVerifiable("fixture host key rejected")
        return self.connection


def _pinned_endpoint(
    *,
    fingerprint: str = _FINGERPRINT_A,
    policy: NetconfSshAlgorithmPolicy = DEFAULT_NETCONF_SSH_ALGORITHM_POLICY,
) -> NetconfSshEndpoint:
    return NetconfSshEndpoint(
        endpoint_id="endpoint-netconf-001",
        remote_host="192.0.2.10",
        credential_ref="credential-ref:test-only",
        trust=NetconfHostKeyTrust(
            mode=NetconfHostKeyTrustMode.PINNED_SHA256,
            pinned_sha256=fingerprint,
        ),
        algorithm_policy=policy,
    )


class NetconfAsyncSshTransportTests(unittest.IsolatedAsyncioTestCase):
    def test_default_policy_is_exact_supported_and_hash_stable(self) -> None:
        policy = DEFAULT_NETCONF_SSH_ALGORITHM_POLICY

        options = asyncssh.SSHClientConnectionOptions(
            config=None,
            kex_algs=policy.kex_algorithms,
            server_host_key_algs=policy.host_key_algorithms,
            encryption_algs=policy.encryption_algorithms,
            mac_algs=policy.mac_algorithms,
            compression_algs=("none",),
        )

        self.assertEqual(policy.policy_id, "NETCONF-SSH-V1-2026-07")
        self.assertEqual(len(policy.sha256), 64)
        self.assertEqual(options.compression_algs, [b"none"])
        self.assertNotIn("ssh-rsa", policy.host_key_algorithms)
        self.assertTrue(all("*" not in value for value in policy.kex_algorithms))

    def test_committed_profile_matches_runtime_contract(self) -> None:
        profile = json.loads((_CASE_DIR / "netconf-asyncssh-profile.json").read_text("utf-8"))
        policy = DEFAULT_NETCONF_SSH_ALGORITHM_POLICY

        self.assertEqual(profile["library"]["version"], asyncssh.__version__)
        self.assertEqual(
            profile["library"]["cryptography_version"],
            cryptography.__version__,
        )
        self.assertEqual(profile["algorithm_policy"]["policy_id"], policy.policy_id)
        self.assertEqual(profile["algorithm_policy"]["sha256"], policy.sha256)
        self.assertEqual(profile["endpoint_contract"]["remote_port"], NETCONF_SSH_PORT)
        self.assertEqual(
            profile["endpoint_contract"]["subsystem"],
            NETCONF_SSH_SUBSYSTEM,
        )
        self.assertIsNone(profile["endpoint_contract"]["encoding"])
        self.assertFalse(profile["network_side_effects"])

    def test_policy_rejects_weak_wildcard_duplicate_and_empty_lists(self) -> None:
        policy = DEFAULT_NETCONF_SSH_ALGORITHM_POLICY
        mutations = (
            {"kex_algorithms": ()},
            {"kex_algorithms": ("diffie-hellman-group1-sha1",)},
            {"host_key_algorithms": ("ssh-rsa",)},
            {"encryption_algorithms": ("aes256-cbc",)},
            {"mac_algorithms": ("hmac-sha1",)},
            {"kex_algorithms": ("curve25519-*",)},
            {"mac_algorithms": ("hmac-sha2-256", "hmac-sha2-256")},
        )

        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                replace(policy, **mutation)

    def test_trust_and_endpoint_reject_implicit_or_unsafe_configuration(self) -> None:
        with self.assertRaises(ValueError):
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256="SHA256:not-canonical",
            )
        with self.assertRaises(ValueError):
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.KNOWN_HOSTS,
                known_hosts=b"",
            )
        with self.assertRaises(ValueError):
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256=_FINGERPRINT_A,
                known_hosts=b"unexpected",
            )
        with self.assertRaises(ValueError):
            replace(_pinned_endpoint(), remote_port=22)
        with self.assertRaises(ValueError):
            replace(_pinned_endpoint(), connect_timeout_seconds=float("inf"))

    async def test_password_pin_applies_strict_options_and_clears_secret(self) -> None:
        secret = SecretValue("canary-password")
        resolver = StaticCredentialResolver(NetconfPasswordCredential("fixture-user", secret))
        connection = FakeConnection()
        connector = RecordingConnector(connection)

        transport = await AsyncSshNetconfTransport.connect(
            _pinned_endpoint(),
            resolver,  # type: ignore[arg-type]
            connector=connector,
        )

        self.assertEqual(secret.reveal_bytes(), b"\x00" * len("canary-password"))
        self.assertEqual(resolver.calls, ["credential-ref:test-only"])
        host, port, options = connector.calls[0]
        self.assertEqual((host, port), ("192.0.2.10", NETCONF_SSH_PORT))
        self.assertIsNone(options["config"])
        self.assertTrue(options["known_hosts"])
        self.assertNotIsInstance(options["known_hosts"], bytes)
        self.assertIsNone(options["agent_path"])
        self.assertFalse(options["gss_auth"])
        self.assertFalse(options["kbdint_auth"])
        self.assertEqual(options["preferred_auth"], ("password",))
        self.assertEqual(options["client_keys"], [])
        self.assertEqual(
            options["kex_algs"],
            DEFAULT_NETCONF_SSH_ALGORITHM_POLICY.kex_algorithms,
        )
        self.assertTrue(transport.context.host_key_verified)
        self.assertTrue(transport.context.authenticated)
        self.assertEqual(transport.context.host_key_fingerprint, _FINGERPRINT_A)
        self.assertEqual(transport.negotiation.library_version, "2.24.0")
        self.assertEqual(
            transport.negotiation.algorithm_policy_sha256,
            DEFAULT_NETCONF_SSH_ALGORITHM_POLICY.sha256,
        )
        await transport.close()

    async def test_private_key_uses_explicit_known_hosts_and_clears_material(self) -> None:
        private_key = SecretValue(b"fixture-private-key")
        passphrase = SecretValue("fixture-passphrase")
        resolver = StaticCredentialResolver(
            NetconfPrivateKeyCredential(
                "fixture-user",
                private_key,
                passphrase,
            )
        )
        connection = FakeConnection()
        connector = RecordingConnector(connection)
        known_hosts = b"192.0.2.10 ssh-ed25519 AAAAFIXTURE"
        endpoint = replace(
            _pinned_endpoint(),
            trust=NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.KNOWN_HOSTS,
                known_hosts=known_hosts,
            ),
        )

        transport = await AsyncSshNetconfTransport.connect(
            endpoint,
            resolver,  # type: ignore[arg-type]
            connector=connector,
        )

        options = connector.calls[0][2]
        self.assertEqual(options["known_hosts"], known_hosts)
        self.assertNotIn("client_factory", options)
        self.assertEqual(options["preferred_auth"], ("publickey",))
        self.assertEqual(options["client_keys"], [b"fixture-private-key"])
        self.assertEqual(options["passphrase"], b"fixture-passphrase")
        self.assertEqual(private_key.reveal_bytes(), b"\x00" * len("fixture-private-key"))
        self.assertEqual(passphrase.reveal_bytes(), b"\x00" * len("fixture-passphrase"))
        self.assertEqual(
            transport.negotiation.trust_mode,
            NetconfHostKeyTrustMode.KNOWN_HOSTS,
        )
        await transport.close()

    async def test_known_hosts_path_is_passed_as_an_explicit_path(self) -> None:
        endpoint = replace(
            _pinned_endpoint(),
            trust=NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.KNOWN_HOSTS,
                known_hosts=Path("fixtures") / "known_hosts",
            ),
        )
        connector = RecordingConnector(FakeConnection())

        transport = await AsyncSshNetconfTransport.connect(
            endpoint,
            StaticCredentialResolver(
                NetconfPasswordCredential("fixture-user", SecretValue("canary"))
            ),  # type: ignore[arg-type]
            connector=connector,
        )

        self.assertEqual(
            connector.calls[0][2]["known_hosts"],
            str(Path("fixtures") / "known_hosts"),
        )
        await transport.close()

    async def test_connect_errors_are_stable_and_do_not_retain_secret_context(self) -> None:
        cases = (
            (
                asyncssh.HostKeyNotVerifiable("canary-password"),
                "NETCONF_SSH_HOST_KEY_REJECTED",
            ),
            (
                asyncssh.PermissionDenied("canary-password"),
                "NETCONF_SSH_AUTH_FAILED",
            ),
            (
                asyncssh.KeyExchangeFailed("canary-password"),
                "NETCONF_SSH_ALGORITHM_NEGOTIATION_FAILED",
            ),
        )

        for source_error, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                secret = SecretValue("canary-password")
                resolver = StaticCredentialResolver(
                    NetconfPasswordCredential("fixture-user", secret)
                )
                connector = RecordingConnector(
                    FakeConnection(),
                    error=source_error,
                )

                with self.assertRaises(NetconfSshAdapterError) as caught:
                    await AsyncSshNetconfTransport.connect(
                        _pinned_endpoint(),
                        resolver,  # type: ignore[arg-type]
                        connector=connector,
                    )

                self.assertEqual(caught.exception.code, expected_code)
                self.assertNotIn("canary-password", str(caught.exception))
                self.assertNotIn("canary-password", repr(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertEqual(secret.reveal_bytes(), b"\x00" * len("canary-password"))

    async def test_resolver_failure_prevents_connection_attempt(self) -> None:
        connector = RecordingConnector(FakeConnection())
        resolver = StaticCredentialResolver(error=RuntimeError("canary-password"))

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                resolver,  # type: ignore[arg-type]
                connector=connector,
            )

        self.assertEqual(caught.exception.code, "NETCONF_SSH_CREDENTIAL_RESOLUTION_FAILED")
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(connector.calls, [])

    async def test_invalid_password_encoding_is_cleared_before_connection(self) -> None:
        secret = SecretValue(b"\xff")
        resolver = StaticCredentialResolver(NetconfPasswordCredential("fixture-user", secret))
        connector = RecordingConnector(FakeConnection())

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                resolver,  # type: ignore[arg-type]
                connector=connector,
            )

        self.assertEqual(caught.exception.code, "NETCONF_SSH_CREDENTIAL_ENCODING_INVALID")
        self.assertEqual(secret.reveal_bytes(), b"\x00")
        self.assertEqual(connector.calls, [])

    async def test_cancelled_connection_clears_owned_credential(self) -> None:
        secret = SecretValue("cancelled-canary")
        resolver = StaticCredentialResolver(NetconfPasswordCredential("fixture-user", secret))
        connector = RecordingConnector(FakeConnection())
        connector.wait_forever = True
        task = asyncio.create_task(
            AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                resolver,  # type: ignore[arg-type]
                connector=connector,
            )
        )
        await connector.started.wait()

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(secret.reveal_bytes(), b"\x00" * len("cancelled-canary"))

    async def test_post_connect_pin_mismatch_closes_connection(self) -> None:
        connection = FakeConnection(fingerprint=_FINGERPRINT_B)
        connector = RecordingConnector(connection, exercise_pin=False)
        resolver = StaticCredentialResolver(
            NetconfPasswordCredential("fixture-user", SecretValue("canary"))
        )

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(fingerprint=_FINGERPRINT_A),
                resolver,  # type: ignore[arg-type]
                connector=connector,
            )

        self.assertEqual(caught.exception.code, "NETCONF_SSH_HOST_KEY_REJECTED")
        self.assertEqual(connection.close_calls, 1)
        self.assertEqual(connection.wait_closed_calls, 1)

    async def test_missing_negotiation_evidence_closes_connection(self) -> None:
        connection = FakeConnection()
        connection.extra_info.pop("send_cipher")
        connector = RecordingConnector(connection)
        resolver = StaticCredentialResolver(
            NetconfPasswordCredential("fixture-user", SecretValue("canary"))
        )

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                resolver,  # type: ignore[arg-type]
                connector=connector,
            )

        self.assertEqual(
            caught.exception.code,
            "NETCONF_SSH_NEGOTIATION_EVIDENCE_MISSING",
        )
        self.assertEqual(connection.close_calls, 1)

    async def test_host_key_algorithm_outside_policy_closes_connection(self) -> None:
        connection = FakeConnection()
        connection.server_key = FakeServerKey(algorithm="ssh-rsa")

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                StaticCredentialResolver(
                    NetconfPasswordCredential("fixture-user", SecretValue("canary"))
                ),  # type: ignore[arg-type]
                connector=RecordingConnector(connection),
            )

        self.assertEqual(
            caught.exception.code,
            "NETCONF_SSH_HOST_KEY_POLICY_VIOLATION",
        )
        self.assertEqual(connection.close_calls, 1)

    async def test_backend_evidence_errors_are_sanitized_and_closed(self) -> None:
        class BrokenServerKey(FakeServerKey):
            def get_fingerprint(self, hash_name: str = "sha256") -> str:
                del hash_name
                raise RuntimeError("canary-password")

        connection = FakeConnection()
        connection.server_key = BrokenServerKey()

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                _pinned_endpoint(),
                StaticCredentialResolver(
                    NetconfPasswordCredential("fixture-user", SecretValue("canary-password"))
                ),  # type: ignore[arg-type]
                connector=RecordingConnector(connection, exercise_pin=False),
            )

        self.assertEqual(
            caught.exception.code,
            "NETCONF_SSH_NEGOTIATION_EVIDENCE_INVALID",
        )
        self.assertNotIn("canary-password", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(connection.close_calls, 1)

    async def test_subsystem_raw_io_extended_data_guard_and_idempotent_close(self) -> None:
        connection = FakeConnection()
        transport = await AsyncSshNetconfTransport.connect(
            _pinned_endpoint(),
            StaticCredentialResolver(
                NetconfPasswordCredential("fixture-user", SecretValue("canary"))
            ),  # type: ignore[arg-type]
            connector=RecordingConnector(connection),
        )

        await transport.open_subsystem(NETCONF_SSH_SUBSYSTEM)
        connection.stdout.push(b"<hello/>")
        self.assertEqual(await transport.read(1024), b"<hello/>")
        await transport.write(b"<rpc/>")

        self.assertEqual(
            connection.open_calls,
            [{"subsystem": NETCONF_SSH_SUBSYSTEM, "encoding": None}],
        )
        self.assertEqual(connection.writer.writes, [b"<rpc/>"])
        self.assertEqual(connection.writer.drain_calls, 1)

        connection.stderr.push(b"unexpected")
        with self.assertRaises(NetconfSshAdapterError) as caught:
            await transport.read(1024)
        self.assertEqual(caught.exception.code, "NETCONF_SSH_EXTENDED_DATA_RECEIVED")

        await transport.close()
        await transport.close()
        self.assertEqual(connection.writer.close_calls, 1)
        self.assertEqual(connection.close_calls, 1)

    async def test_subsystem_guard_and_open_failure_close_connection(self) -> None:
        connection = FakeConnection()
        connection.open_error = asyncssh.ChannelOpenError(1, "fixture failure")
        transport = await AsyncSshNetconfTransport.connect(
            _pinned_endpoint(),
            StaticCredentialResolver(
                NetconfPasswordCredential("fixture-user", SecretValue("canary"))
            ),  # type: ignore[arg-type]
            connector=RecordingConnector(connection),
        )

        with self.assertRaises(NetconfSshAdapterError) as wrong_subsystem:
            await transport.open_subsystem("shell")
        self.assertEqual(wrong_subsystem.exception.code, "NETCONF_SSH_SUBSYSTEM_INVALID")
        self.assertEqual(connection.open_calls, [])

        with self.assertRaises(NetconfSshAdapterError) as open_failure:
            await transport.open_subsystem(NETCONF_SSH_SUBSYSTEM)
        self.assertEqual(open_failure.exception.code, "NETCONF_SSH_SUBSYSTEM_OPEN_FAILED")
        self.assertEqual(connection.close_calls, 1)

    async def test_adapter_runs_the_existing_netconf_session_contract(self) -> None:
        connection = FakeConnection()
        server = NetconfFramingCodec()
        server_hello = server.encode_hello(_hello_payload("server-hello-base11.wire"))
        client_messages = server.feed(_wire("client-hello-base11.wire"))
        self.assertEqual(len(client_messages), 1)
        connection.stdout.push(server_hello)

        transport = await AsyncSshNetconfTransport.connect(
            _pinned_endpoint(),
            StaticCredentialResolver(
                NetconfPasswordCredential("fixture-user", SecretValue("canary"))
            ),  # type: ignore[arg-type]
            connector=RecordingConnector(connection),
        )
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
        )

        hello = await session.start()
        rpc_task = asyncio.create_task(session.rpc(_rpc("1401")))
        await _wait_until(lambda: len(connection.writer.writes) == 2)
        connection.stdout.push(server.encode_message(_reply("1401")))
        reply = await rpc_task

        self.assertEqual(hello.session_id, "101")
        self.assertEqual(reply.message.message_id, "1401")
        self.assertEqual(reply.result_names, ("data",))
        self.assertEqual(connection.writer.writes[0], _wire("client-hello-base11.wire"))
        await session.close()
        self.assertEqual(connection.close_calls, 1)


if __name__ == "__main__":
    unittest.main()
