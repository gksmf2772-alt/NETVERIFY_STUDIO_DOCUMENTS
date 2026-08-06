from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import struct
import time
import unittest
from dataclasses import asdict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.tacacs import (
    SINGLE_CONNECT_FLAG,
    TacacsAuthorizationRule,
    TacacsClientBinding,
    TacacsFaultProfile,
    TacacsPolicySet,
    TacacsServer,
    TacacsServerConfig,
    TacacsUser,
    sign_tacacs_safety_policy,
)

_SECRET = b"shared-secret-canary"


class TacacsServerTest(unittest.IsolatedAsyncioTestCase):
    async def test_ascii_pap_authz_accounting_single_connect_and_redaction(self) -> None:
        port = _free_port()
        shared_secret = SecretValue(_SECRET)
        user = TacacsUser.from_secrets(
            "alice",
            SecretValue("password-canary"),
            groups=("operators",),
            data_response=SecretValue("otp-canary"),
        )
        policy_set = TacacsPolicySet(
            clients=(
                TacacsClientBinding(
                    client_id="lab-nas",
                    source_cidrs=("127.0.0.0/8",),
                    secret_reference="vault://tacacs/lab-nas",
                    shared_secret=shared_secret,
                ),
            ),
            users=(user,),
            authorization_rules=(
                TacacsAuthorizationRule(
                    rule_id="allow-show-version",
                    effect="allow",
                    groups=("operators",),
                    services=("shell",),
                    privileges=(15,),
                    commands=("show",),
                    ordered_arguments=("cmd-arg=version",),
                ),
                TacacsAuthorizationRule(rule_id="default-deny", effect="deny"),
            ),
        )
        fault_profile = TacacsFaultProfile()
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        safety = sign_tacacs_safety_policy(
            policy_id="tacacs-local-test",
            listener_host="127.0.0.1",
            listener_port=port,
            client_cidrs=("127.0.0.0/8",),
            secret_policy_id="secret-policy-v1",
            aaa_policy_sha256=policy_set.profile_sha256,
            fixture_profile_sha256=fault_profile.profile_sha256,
            firewall_scope_id="loopback-only-test-scope",
            max_rate_per_second=100,
            max_connections=8,
            max_sessions_per_connection=8,
            max_body_bytes=4096,
            lease_id="tacacs-lease-local",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        server = TacacsServer(
            TacacsServerConfig(
                host="127.0.0.1",
                port=port,
                secret_policy_id="secret-policy-v1",
                idle_timeout_seconds=1,
            ),
            policy_set,
            safety,
            signer.public_key(),
            fault_profile=fault_profile,
        )
        await server.start()
        try:
            reader, writer = await asyncio.open_connection(*server.endpoint)

            reply = await _exchange(reader, writer, 1, 1, 0x1001, _auth_start(b"", b""), minor=0)
            self.assertEqual(reply[0], 0x04)

            pap = await _exchange(
                reader,
                writer,
                1,
                1,
                0x1002,
                _auth_start(b"alice", b"password-canary", auth_type=2),
                minor=1,
            )
            self.assertEqual(pap[0], 0x01)

            reply = await _exchange(reader, writer, 1, 3, 0x1001, _auth_continue(b"alice"), minor=0)
            self.assertEqual(reply[0], 0x05)
            reply = await _exchange(
                reader, writer, 1, 5, 0x1001, _auth_continue(b"password-canary"), minor=0
            )
            self.assertEqual(reply[0], 0x03)
            reply = await _exchange(
                reader, writer, 1, 7, 0x1001, _auth_continue(b"", b"otp-canary"), minor=0
            )
            self.assertEqual(reply[0], 0x01)

            denied_body = _authorization(("service=shell", "cmd=configure"))
            denied = await _exchange(reader, writer, 2, 1, 0x2001, denied_body)
            self.assertEqual(denied[0], 0x10)

            allowed_body = _authorization(("service=shell", "cmd=show", "cmd-arg=version"))
            allowed = await _exchange(reader, writer, 2, 1, 0x2002, allowed_body)
            self.assertEqual(allowed[0], 0x01)
            duplicate = await _exchange(reader, writer, 2, 1, 0x2002, allowed_body)
            self.assertEqual(duplicate, allowed)

            accounting_args = ("service=shell", "task_id=42", "cmd=show")
            for session_id, flag in (
                (0x3001, 0x02),
                (0x3002, 0x08),
                (0x3003, 0x04),
                (0x3004, 0x04),
            ):
                accounting = await _exchange(
                    reader,
                    writer,
                    3,
                    1,
                    session_id,
                    _accounting(flag, accounting_args),
                )
                self.assertEqual(accounting[4], 0x01)

            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0.02)

            self.assertEqual(server.stats.authentication_decisions, 2)
            self.assertEqual(server.stats.authorization_decisions, 2)
            self.assertEqual(server.stats.accounting_records, 3)
            self.assertGreaterEqual(server.stats.duplicates, 1)
            authz = [
                entry
                for entry in server.ledger
                if entry.action == "authorization" and not entry.duplicate
            ]
            self.assertEqual([entry.decision for entry in authz], ["deny", "allow"])
            self.assertEqual(authz[0].matched_rule_id, "default-deny")
            self.assertEqual(authz[1].matched_rule_id, "allow-show-version")
            self.assertTrue(any(entry.accounting_event == "watchdog" for entry in server.ledger))
            self.assertTrue(
                any(entry.duplicate and entry.accounting_event == "stop" for entry in server.ledger)
            )
            self.assertTrue(all(len(entry.result_key) == 64 for entry in server.ledger))
            serialized = json.dumps([asdict(entry) for entry in server.ledger], default=str)
            for canary in ("shared-secret-canary", "password-canary", "otp-canary"):
                self.assertNotIn(canary, serialized)
            self.assertIn("not-modern-encryption", server.protocol_security)

            mid_reader, mid_writer = await asyncio.open_connection(*server.endpoint)
            mid = await _exchange(
                mid_reader, mid_writer, 1, 1, 0x4001, _auth_start(b"", b""), minor=0
            )
            self.assertEqual(mid[0], 0x04)
            mid_writer.close()
            await mid_writer.wait_closed()
            await asyncio.sleep(0.02)
            self.assertGreaterEqual(server.stats.reconnects, 1)
            self.assertTrue(
                any(entry.disposition.value == "mid_session_disconnect" for entry in server.ledger)
            )
        finally:
            await server.close()


async def _exchange(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    packet_type: int,
    sequence: int,
    session_id: int,
    body: bytes,
    *,
    minor: int = 0,
) -> bytes:
    version = 0xC0 | minor
    header = struct.pack(
        "!BBBBII",
        version,
        packet_type,
        sequence,
        SINGLE_CONNECT_FLAG,
        session_id,
        len(body),
    )
    writer.write(header + _transform(session_id, version, sequence, body))
    await writer.drain()
    response_header = await reader.readexactly(12)
    response_version, response_type, response_sequence, flags, response_session, length = (
        struct.unpack("!BBBBII", response_header)
    )
    assert response_type == packet_type
    assert response_sequence == sequence + 1
    assert response_session == session_id
    assert flags & SINGLE_CONNECT_FLAG
    encrypted = await reader.readexactly(length)
    return _transform(response_session, response_version, response_sequence, encrypted)


def _transform(session_id: int, version: int, sequence: int, body: bytes) -> bytes:
    seed = struct.pack("!I", session_id) + _SECRET + bytes((version, sequence))
    pad = bytearray()
    previous = b""
    while len(pad) < len(body):
        previous = hashlib.md5(seed + previous, usedforsecurity=False).digest()
        pad.extend(previous)
    return bytes(value ^ pad[index] for index, value in enumerate(body))


def _auth_start(user: bytes, data: bytes, *, auth_type: int = 1) -> bytes:
    port = b"tty1"
    remote = b"127.0.0.1"
    return (
        struct.pack(
            "!BBBBBBBB",
            1,
            15,
            auth_type,
            1,
            len(user),
            len(port),
            len(remote),
            len(data),
        )
        + user
        + port
        + remote
        + data
    )


def _auth_continue(user_message: bytes, data: bytes = b"") -> bytes:
    return struct.pack("!HHB", len(user_message), len(data), 0) + user_message + data


def _authorization(arguments: tuple[str, ...]) -> bytes:
    user = b"alice"
    port = b"tty1"
    remote = b"127.0.0.1"
    encoded = tuple(argument.encode("ascii") for argument in arguments)
    return (
        struct.pack("!BBBBBBBB", 6, 15, 1, 1, len(user), len(port), len(remote), len(encoded))
        + bytes(len(argument) for argument in encoded)
        + user
        + port
        + remote
        + b"".join(encoded)
    )


def _accounting(flag: int, arguments: tuple[str, ...]) -> bytes:
    user = b"alice"
    port = b"tty1"
    remote = b"127.0.0.1"
    encoded = tuple(argument.encode("ascii") for argument in arguments)
    return (
        struct.pack(
            "!BBBBBBBBB", flag, 6, 15, 1, 1, len(user), len(port), len(remote), len(encoded)
        )
        + bytes(len(argument) for argument in encoded)
        + user
        + port
        + remote
        + b"".join(encoded)
    )


def _free_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


if __name__ == "__main__":
    unittest.main()
