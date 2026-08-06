from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import unittest
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh

from netverify.netconf import (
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
    NetconfSessionConfig,
    NetconfSshAdapterError,
    NetconfSshCredential,
    NetconfSshEndpoint,
)
from netverify.security import SecretValue

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-asyncssh-loopback-profile.json"
_ROOT = Path(__file__).resolve().parents[1]
_HOST = "127.0.0.1"
_USERNAME = "loopback-user"
_CREDENTIAL_REF = "credential-ref:loopback-only"
_WRONG_FINGERPRINT = "SHA256:" + ("A" * 43)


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
        '<data><loopback xmlns="urn:netverify:loopback">ok</loopback></data>'
        "</rpc-reply>"
    ).encode()


@dataclass(slots=True)
class _LoopbackState:
    password: str
    authorized_key_fingerprint: str | None = None
    allow_netconf_subsystem: bool = True
    begin_auth_usernames: list[str] = field(default_factory=list)
    password_attempts: int = 0
    public_key_attempts: int = 0
    accepted_auth_methods: list[str] = field(default_factory=list)
    subsystem_requests: list[str] = field(default_factory=list)
    received_messages: list[tuple[str, str | None]] = field(default_factory=list)
    session_starts: int = 0
    protocol_errors: list[str] = field(default_factory=list)


class _LoopbackNetconfSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, state: _LoopbackState) -> None:
        self._state = state
        self._channel: asyncssh.SSHServerChannel[bytes] | None = None
        self._codec = NetconfFramingCodec()

    def connection_made(self, channel: asyncssh.SSHServerChannel[bytes]) -> None:
        self._channel = channel

    def subsystem_requested(self, subsystem: str) -> bool:
        self._state.subsystem_requests.append(subsystem)
        return self._state.allow_netconf_subsystem and subsystem == NETCONF_SSH_SUBSYSTEM

    def session_started(self) -> None:
        if self._channel is None:
            raise AssertionError("loopback SSH channel was not established")
        self._state.session_starts += 1
        self._channel.write(self._codec.encode_hello(_hello_payload("server-hello-base11.wire")))

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        if self._channel is None:
            raise AssertionError("loopback SSH channel was not established")
        if datatype is not None:
            self._state.protocol_errors.append("unexpected-extended-data")
            self._channel.close()
            return
        if not isinstance(data, bytes):
            self._state.protocol_errors.append("non-binary-data")
            self._channel.close()
            return

        try:
            messages = self._codec.feed(data)
        except Exception as error:
            self._state.protocol_errors.append(type(error).__name__)
            self._channel.close()
            return

        for message in messages:
            self._state.received_messages.append((message.root_name, message.message_id))
            if message.is_hello:
                continue
            if message.root_name == "rpc" and message.message_id is not None:
                self._channel.write(self._codec.encode_message(_reply(message.message_id)))
            else:
                self._state.protocol_errors.append(f"unexpected-{message.root_name}")
                self._channel.close()


class _LoopbackSshServer(asyncssh.SSHServer):
    def __init__(self, state: _LoopbackState) -> None:
        self._state = state

    def begin_auth(self, username: str) -> bool:
        self._state.begin_auth_usernames.append(username)
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._state.password_attempts += 1
        accepted = username == _USERNAME and hmac.compare_digest(
            password,
            self._state.password,
        )
        if accepted:
            self._state.accepted_auth_methods.append("password")
        return accepted

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self._state.public_key_attempts += 1
        expected = self._state.authorized_key_fingerprint
        accepted = (
            username == _USERNAME
            and expected is not None
            and hmac.compare_digest(key.get_fingerprint("sha256"), expected)
        )
        if accepted and "publickey" not in self._state.accepted_auth_methods:
            self._state.accepted_auth_methods.append("publickey")
        return accepted

    def session_requested(self) -> _LoopbackNetconfSession:
        return _LoopbackNetconfSession(self._state)


class _LoopbackHarness:
    def __init__(
        self,
        state: _LoopbackState,
        host_key: asyncssh.SSHKey,
        acceptor: asyncssh.SSHAcceptor,
    ) -> None:
        self.state = state
        self.host_key = host_key
        self._acceptor = acceptor
        self.logical_connect_requests: list[tuple[str, int]] = []
        self.connector_error_types: list[str] = []

    @classmethod
    async def start(
        cls,
        *,
        password: str,
        authorized_key_fingerprint: str | None = None,
        allow_netconf_subsystem: bool = True,
    ) -> _LoopbackHarness:
        state = _LoopbackState(
            password=password,
            authorized_key_fingerprint=authorized_key_fingerprint,
            allow_netconf_subsystem=allow_netconf_subsystem,
        )
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        acceptor = await asyncssh.create_server(
            lambda: _LoopbackSshServer(state),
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
        return cls(state, host_key, acceptor)

    @property
    def port(self) -> int:
        return self._acceptor.get_port()

    @property
    def host_key_fingerprint(self) -> str:
        return self.host_key.get_fingerprint("sha256")

    @property
    def known_hosts(self) -> bytes:
        host_pattern = f"[{_HOST}]:{self.port}".encode("ascii")
        return host_pattern + b" " + self.host_key.export_public_key("openssh").strip() + b"\n"

    async def connect(
        self,
        host: str,
        port: int,
        **options: object,
    ) -> asyncssh.SSHClientConnection:
        self.logical_connect_requests.append((host, port))
        if host != _HOST or port != NETCONF_SSH_PORT:
            raise AssertionError("adapter did not request the fixed NETCONF SSH endpoint")
        try:
            return await asyncssh.connect(host, self.port, **options)
        except Exception as error:
            self.connector_error_types.append(type(error).__name__)
            raise

    async def close(self) -> None:
        self._acceptor.close()
        await self._acceptor.wait_closed()


class _StaticCredentialResolver:
    def __init__(self, credential: NetconfSshCredential) -> None:
        self._credential = credential
        self.calls: list[str] = []

    async def resolve(self, credential_ref: str) -> NetconfSshCredential:
        self.calls.append(credential_ref)
        return self._credential


def _endpoint(
    harness: _LoopbackHarness,
    trust: NetconfHostKeyTrust,
) -> NetconfSshEndpoint:
    return NetconfSshEndpoint(
        endpoint_id="endpoint-loopback-netconf",
        remote_host=_HOST,
        credential_ref=_CREDENTIAL_REF,
        trust=trust,
        connect_timeout_seconds=5,
        login_timeout_seconds=5,
    )


def _session(transport: AsyncSshNetconfTransport) -> NetconfSession:
    return NetconfSession(
        transport,
        _hello_payload("client-hello-base11.wire"),
        config=NetconfSessionConfig(
            hello_timeout_seconds=5,
            default_rpc_timeout_seconds=5,
            close_timeout_seconds=5,
        ),
    )


class NetconfAsyncSshLoopbackTests(unittest.IsolatedAsyncioTestCase):
    def test_profile_binds_sources_profiles_fixtures_and_network_scope(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text("utf-8"))

        for binding in profile["source_bindings"]:
            actual = hashlib.sha256((_ROOT / binding["path"]).read_bytes()).hexdigest()
            self.assertEqual(binding["sha256"], actual)
        for binding_name in ("adapter_profile", "fixture_manifest"):
            binding = profile[binding_name]
            actual = hashlib.sha256((_ROOT / binding["path"]).read_bytes()).hexdigest()
            self.assertEqual(binding["sha256"], actual)

        self.assertEqual(profile["library"]["name"], "AsyncSSH")
        self.assertEqual(profile["library"]["version"], asyncssh.__version__)
        self.assertEqual(profile["endpoint"]["logical_remote_port"], NETCONF_SSH_PORT)
        self.assertEqual(profile["endpoint"]["subsystem"], NETCONF_SSH_SUBSYSTEM)
        self.assertTrue(profile["network_side_effects"])
        self.assertEqual(profile["network_scope"], "localhost-only")
        self.assertFalse(profile["device_side_effects"])

    async def _start_harness(
        self,
        *,
        password: str,
        authorized_key_fingerprint: str | None = None,
        allow_netconf_subsystem: bool = True,
    ) -> _LoopbackHarness:
        harness = await _LoopbackHarness.start(
            password=password,
            authorized_key_fingerprint=authorized_key_fingerprint,
            allow_netconf_subsystem=allow_netconf_subsystem,
        )
        self.addAsyncCleanup(harness.close)
        return harness

    async def test_pinned_password_runs_real_ssh_hello_and_rpc(self) -> None:
        password = secrets.token_urlsafe(24)
        harness = await self._start_harness(password=password)
        secret = SecretValue(password)
        resolver = _StaticCredentialResolver(NetconfPasswordCredential(_USERNAME, secret))
        endpoint = _endpoint(
            harness,
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256=harness.host_key_fingerprint,
            ),
        )

        transport = await AsyncSshNetconfTransport.connect(
            endpoint,
            resolver,
            connector=harness.connect,
        )
        self.addAsyncCleanup(transport.close)
        session = _session(transport)
        hello = await session.start()
        reply = await session.rpc(_rpc("loopback-password-1"))

        self.assertEqual(hello.session_id, "101")
        self.assertEqual(reply.message.message_id, "loopback-password-1")
        self.assertEqual(reply.result_names, ("data",))
        self.assertEqual(harness.logical_connect_requests, [(_HOST, NETCONF_SSH_PORT)])
        self.assertEqual(harness.state.begin_auth_usernames, [_USERNAME])
        self.assertEqual(harness.state.password_attempts, 1)
        self.assertEqual(harness.state.public_key_attempts, 0)
        self.assertEqual(harness.state.accepted_auth_methods, ["password"])
        self.assertEqual(harness.state.subsystem_requests, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(
            harness.state.received_messages,
            [("hello", None), ("rpc", "loopback-password-1")],
        )
        self.assertEqual(harness.state.protocol_errors, [])
        self.assertEqual(transport.negotiation.server_host_key_type, "ssh-ed25519")
        self.assertEqual(
            transport.negotiation.send_cipher,
            "aes256-gcm@openssh.com",
        )
        self.assertEqual(
            transport.negotiation.recv_cipher,
            "aes256-gcm@openssh.com",
        )
        self.assertEqual(secret.reveal_bytes(), b"\x00" * len(password.encode()))
        await session.close()

    async def test_known_hosts_private_key_runs_real_ssh_hello_and_rpc(self) -> None:
        password = secrets.token_urlsafe(24)
        passphrase = secrets.token_urlsafe(24)
        client_key = asyncssh.generate_private_key("ssh-ed25519")
        harness = await self._start_harness(
            password=password,
            authorized_key_fingerprint=client_key.get_fingerprint("sha256"),
        )
        private_key_bytes = client_key.export_private_key(
            "pkcs8-pem",
            passphrase=passphrase,
            cipher_name="aes256-cbc",
        )
        private_key = SecretValue(private_key_bytes)
        private_key_passphrase = SecretValue(passphrase)
        resolver = _StaticCredentialResolver(
            NetconfPrivateKeyCredential(
                _USERNAME,
                private_key,
                private_key_passphrase,
            )
        )
        endpoint = _endpoint(
            harness,
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.KNOWN_HOSTS,
                known_hosts=harness.known_hosts,
            ),
        )

        try:
            transport = await AsyncSshNetconfTransport.connect(
                endpoint,
                resolver,
                connector=harness.connect,
            )
        except NetconfSshAdapterError as error:
            self.fail(
                "private-key loopback connection failed with "
                f"{harness.connector_error_types}: {error.code}"
            )
        self.addAsyncCleanup(transport.close)
        session = _session(transport)
        await session.start()
        reply = await session.rpc(_rpc("loopback-publickey-1"))

        self.assertEqual(reply.message.message_id, "loopback-publickey-1")
        self.assertEqual(harness.state.password_attempts, 0)
        self.assertGreaterEqual(harness.state.public_key_attempts, 1)
        self.assertEqual(harness.state.accepted_auth_methods, ["publickey"])
        self.assertEqual(harness.state.subsystem_requests, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(harness.state.protocol_errors, [])
        self.assertEqual(
            transport.negotiation.trust_mode,
            NetconfHostKeyTrustMode.KNOWN_HOSTS,
        )
        self.assertEqual(
            private_key.reveal_bytes(),
            b"\x00" * len(private_key_bytes),
        )
        self.assertEqual(
            private_key_passphrase.reveal_bytes(),
            b"\x00" * len(passphrase.encode()),
        )
        await session.close()

    async def test_wrong_pin_fails_before_password_authentication(self) -> None:
        password = secrets.token_urlsafe(24)
        harness = await self._start_harness(password=password)
        self.assertNotEqual(harness.host_key_fingerprint, _WRONG_FINGERPRINT)
        secret = SecretValue(password)
        endpoint = _endpoint(
            harness,
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256=_WRONG_FINGERPRINT,
            ),
        )

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                endpoint,
                _StaticCredentialResolver(NetconfPasswordCredential(_USERNAME, secret)),
                connector=harness.connect,
            )

        self.assertEqual(caught.exception.code, "NETCONF_SSH_HOST_KEY_REJECTED")
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(harness.state.begin_auth_usernames, [])
        self.assertEqual(harness.state.password_attempts, 0)
        self.assertEqual(harness.state.subsystem_requests, [])
        self.assertEqual(secret.reveal_bytes(), b"\x00" * len(password.encode()))

    async def test_wrong_password_is_redacted_and_fails_closed(self) -> None:
        password = secrets.token_urlsafe(24)
        wrong_password = secrets.token_urlsafe(24)
        harness = await self._start_harness(password=password)
        secret = SecretValue(wrong_password)
        endpoint = _endpoint(
            harness,
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256=harness.host_key_fingerprint,
            ),
        )

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await AsyncSshNetconfTransport.connect(
                endpoint,
                _StaticCredentialResolver(NetconfPasswordCredential(_USERNAME, secret)),
                connector=harness.connect,
            )

        self.assertEqual(caught.exception.code, "NETCONF_SSH_AUTH_FAILED")
        self.assertNotIn(wrong_password, str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(harness.state.begin_auth_usernames, [_USERNAME])
        self.assertEqual(harness.state.password_attempts, 1)
        self.assertEqual(harness.state.subsystem_requests, [])
        self.assertEqual(
            secret.reveal_bytes(),
            b"\x00" * len(wrong_password.encode()),
        )

    async def test_rejected_netconf_subsystem_closes_real_connection(self) -> None:
        password = secrets.token_urlsafe(24)
        harness = await self._start_harness(
            password=password,
            allow_netconf_subsystem=False,
        )
        secret = SecretValue(password)
        endpoint = _endpoint(
            harness,
            NetconfHostKeyTrust(
                mode=NetconfHostKeyTrustMode.PINNED_SHA256,
                pinned_sha256=harness.host_key_fingerprint,
            ),
        )
        transport = await AsyncSshNetconfTransport.connect(
            endpoint,
            _StaticCredentialResolver(NetconfPasswordCredential(_USERNAME, secret)),
            connector=harness.connect,
        )
        self.addAsyncCleanup(transport.close)

        with self.assertRaises(NetconfSshAdapterError) as caught:
            await transport.open_subsystem(NETCONF_SSH_SUBSYSTEM)

        self.assertEqual(caught.exception.code, "NETCONF_SSH_SUBSYSTEM_OPEN_FAILED")
        self.assertEqual(harness.state.subsystem_requests, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(harness.state.session_starts, 0)
        self.assertEqual(harness.state.received_messages, [])
        self.assertEqual(secret.reveal_bytes(), b"\x00" * len(password.encode()))
        await transport.close()


if __name__ == "__main__":
    unittest.main()
