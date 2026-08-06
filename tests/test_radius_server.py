from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import socket
import struct
import time
import unittest
from dataclasses import asdict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.radius import (
    RadiusAccessRule,
    RadiusAuthenticatorStatus,
    RadiusAvpPredicate,
    RadiusClientBinding,
    RadiusCode,
    RadiusDictionaryEntry,
    RadiusDictionaryMetadata,
    RadiusFaultProfile,
    RadiusPolicySet,
    RadiusServer,
    RadiusServerConfig,
    RadiusServerError,
    RadiusUser,
    decode_packet,
    encode_vendor_attribute,
    sign_radius_safety_policy,
)
from netverify.security import SecretValue

_SECRET = b"radius-shared-secret-canary"
_PASSWORD = b"radius-user-password-canary"


class RadiusServerTest(unittest.IsolatedAsyncioTestCase):
    async def test_access_challenge_chap_eap_accounting_duplicate_and_silent_discard(self) -> None:
        port = _free_udp_port()
        shared_secret = SecretValue(_SECRET)
        dictionary = RadiusDictionaryMetadata(
            version="test-v1",
            source="embedded-test-dictionary",
            source_sha256=hashlib.sha256(b"embedded-test-dictionary").hexdigest(),
            provenance="independent localhost NAS fixture",
            entries=(
                RadiusDictionaryEntry("User-Name", 1, "text"),
                RadiusDictionaryEntry("Test-VSA", 26, "vsa", vendor_id=4242, vendor_type=7),
            ),
        )
        policy = RadiusPolicySet(
            clients=(
                RadiusClientBinding(
                    "lab-nas",
                    ("127.0.0.0/8",),
                    "vault://radius/lab-nas",
                    shared_secret,
                    role="primary",
                    failover_group="lab-radius",
                ),
            ),
            users=(
                RadiusUser.from_secret(
                    "alice",
                    SecretValue(_PASSWORD),
                    groups=("operators",),
                    enable_chap=True,
                ),
            ),
            access_rules=(
                RadiusAccessRule(
                    "challenge-operators",
                    "challenge",
                    groups=("operators",),
                    nas_identifiers=("nas-1",),
                    service_types=(2,),
                    avp_predicates=(
                        RadiusAvpPredicate(26, struct.pack("!I", 4242) + b"\x07\x04ok", 4242, 7),
                    ),
                ),
                RadiusAccessRule("accept-chap", "accept", users=("alice",), service_types=(1,)),
                RadiusAccessRule(
                    "accept-eap-opaque",
                    "accept",
                    client_ids=("lab-nas",),
                    avp_predicates=(RadiusAvpPredicate(79, b"\x02\x01\x00\x04"),),
                ),
                RadiusAccessRule("default-reject", "reject"),
            ),
            dictionary=dictionary,
        )
        fault = RadiusFaultProfile()
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        safety = sign_radius_safety_policy(
            policy_id="radius-local-test",
            listener_host="127.0.0.1",
            listener_port=port,
            client_cidrs=("127.0.0.0/8",),
            secret_policy_id="secret-policy-v1",
            aaa_policy_sha256=policy.profile_sha256,
            dictionary_sha256=dictionary.profile_sha256,
            fault_profile_sha256=fault.profile_sha256,
            firewall_scope_id="loopback-only",
            max_rate_per_second=100,
            max_packets=100,
            max_packet_bytes=4095,
            max_cache_entries=32,
            max_state_entries=32,
            max_ledger_entries=100,
            lease_id="radius-local-lease",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        with self.assertRaisesRegex(RadiusServerError, "radius_strict_unsupported"):
            RadiusServer(
                RadiusServerConfig("127.0.0.1", port, "secret-policy-v1", strict_profile=True),
                policy,
                safety,
                signer.public_key(),
                fault_profile=fault,
            )
        server = RadiusServer(
            RadiusServerConfig("127.0.0.1", port, "secret-policy-v1"),
            policy,
            safety,
            signer.public_key(),
            fault_profile=fault,
        )
        await server.start()
        nas = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        nas.setblocking(False)
        nas.bind(("127.0.0.1", 0))
        try:
            request_authenticator = os.urandom(16)
            challenge_request = _access_request(
                10,
                request_authenticator,
                (
                    _attribute(1, b"alice"),
                    _attribute(80, bytes(16)),
                    _attribute(2, _pap_encrypt(_PASSWORD, request_authenticator)),
                    _attribute(32, b"nas-1"),
                    _attribute(6, struct.pack("!I", 2)),
                    encode_vendor_attribute(4242, 7, b"ok"),
                ),
            )
            challenge = await _exchange(nas, server.endpoint, challenge_request)
            self.assertEqual(challenge[0], RadiusCode.ACCESS_CHALLENGE)
            _verify_response(challenge, request_authenticator)
            self.assertEqual(challenge[20], 80)
            state = next(
                item.value for item in decode_packet(challenge).attributes if item.type == 24
            )

            duplicate = await _exchange(nas, server.endpoint, challenge_request)
            self.assertEqual(duplicate, challenge)

            resumed_authenticator = os.urandom(16)
            resumed = _access_request(
                11,
                resumed_authenticator,
                (
                    _attribute(24, state),
                    _attribute(1, b"alice"),
                    _attribute(2, _pap_encrypt(_PASSWORD, resumed_authenticator)),
                    _attribute(32, b"nas-1"),
                    _attribute(6, struct.pack("!I", 2)),
                    encode_vendor_attribute(4242, 7, b"ok"),
                    _attribute(80, bytes(16)),
                ),
            )
            accepted = await _exchange(nas, server.endpoint, resumed)
            self.assertEqual(accepted[0], RadiusCode.ACCESS_ACCEPT)
            _verify_response(accepted, resumed_authenticator)

            chap_authenticator = os.urandom(16)
            chap_id = 9
            chap_response = hashlib.md5(
                bytes((chap_id,)) + _PASSWORD + chap_authenticator, usedforsecurity=False
            ).digest()
            chap = _access_request(
                12,
                chap_authenticator,
                (
                    _attribute(1, b"alice"),
                    _attribute(3, bytes((chap_id,)) + chap_response),
                    _attribute(6, struct.pack("!I", 1)),
                    _attribute(80, bytes(16)),
                ),
            )
            chap_accepted = await _exchange(nas, server.endpoint, chap)
            self.assertEqual(chap_accepted[0], RadiusCode.ACCESS_ACCEPT)
            _verify_response(chap_accepted, chap_authenticator)

            eap_authenticator = os.urandom(16)
            eap = _access_request(
                13,
                eap_authenticator,
                (_attribute(79, b"\x02\x01\x00\x04"), _attribute(80, bytes(16))),
            )
            eap_accepted = await _exchange(nas, server.endpoint, eap)
            self.assertEqual(eap_accepted[0], RadiusCode.ACCESS_ACCEPT)
            _verify_response(eap_accepted, eap_authenticator)

            decisions_before_discard = server.stats.policy_decisions
            missing = _raw_packet(1, 14, os.urandom(16), (_attribute(1, b"alice"),))
            await _expect_silent_discard(nas, server.endpoint, missing)
            invalid = bytearray(
                _access_request(
                    15, os.urandom(16), (_attribute(1, b"alice"), _attribute(80, bytes(16)))
                )
            )
            invalid[-1] ^= 0x01
            await _expect_silent_discard(nas, server.endpoint, bytes(invalid))
            self.assertEqual(server.stats.policy_decisions, decisions_before_discard)

            accounting_packets: list[bytes] = []
            for identifier, status in ((20, 1), (21, 3), (22, 2)):
                accounting_packets.append(
                    _accounting_request(
                        identifier,
                        (
                            _attribute(80, bytes(16)),
                            _attribute(1, b"alice"),
                            _attribute(40, struct.pack("!I", status)),
                            _attribute(44, b"session-42"),
                        ),
                    )
                )
            for request in (accounting_packets[0], accounting_packets[0], *accounting_packets[1:]):
                response = await _exchange(nas, server.endpoint, request)
                self.assertEqual(response[0], RadiusCode.ACCOUNTING_RESPONSE)
                _verify_response(response, request[4:20])

            self.assertEqual(server.stats.policy_decisions, 4)
            self.assertEqual(server.stats.accounting_records, 3)
            self.assertGreaterEqual(server.stats.duplicates, 2)
            self.assertEqual(server.stats.silent_discards, 2)
            self.assertEqual(server.strict_profile_status, "unsupported_without_o02_approval")
            self.assertTrue(any(entry.state_status == "issued" for entry in server.ledger))
            self.assertTrue(any(entry.state_status == "valid" for entry in server.ledger))
            self.assertTrue(any(entry.accounting_event == "interim" for entry in server.ledger))
            self.assertTrue(
                all(
                    entry.message_authenticator_status is RadiusAuthenticatorStatus.VALID
                    for entry in server.ledger
                    if entry.code == "accounting_request"
                )
            )
            self.assertTrue(all(len(entry.result_key) == 64 for entry in server.ledger))
            serialized = json.dumps([asdict(item) for item in server.ledger], default=str)
            self.assertNotIn(_SECRET.decode(), serialized)
            self.assertNotIn(_PASSWORD.decode(), serialized)

            unknown = decode_packet(
                _raw_packet(
                    1,
                    40,
                    os.urandom(16),
                    (_attribute(222, b"opaque"), encode_vendor_attribute(4242, 7, b"ok")),
                )
            )
            self.assertEqual(tuple(item.type for item in unknown.attributes), (222, 26))
            self.assertEqual(unknown.attributes[0].raw, _attribute(222, b"opaque"))
            self.assertEqual(
                (unknown.attributes[1].vendor_id, unknown.attributes[1].vendor_type), (4242, 7)
            )
        finally:
            nas.close()
            await server.close()


async def _exchange(sock: socket.socket, endpoint: tuple[str, int], request: bytes) -> bytes:
    loop = asyncio.get_running_loop()
    await loop.sock_sendto(sock, request, endpoint)
    response, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), 1)
    return response


async def _expect_silent_discard(
    sock: socket.socket, endpoint: tuple[str, int], request: bytes
) -> None:
    loop = asyncio.get_running_loop()
    await loop.sock_sendto(sock, request, endpoint)
    with unittest.TestCase().assertRaises(asyncio.TimeoutError):
        await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), 0.05)


def _attribute(attribute_type: int, value: bytes) -> bytes:
    return bytes((attribute_type, len(value) + 2)) + value


def _raw_packet(
    code: int, identifier: int, authenticator: bytes, attributes: tuple[bytes, ...]
) -> bytes:
    length = 20 + sum(len(item) for item in attributes)
    return struct.pack("!BBH", code, identifier, length) + authenticator + b"".join(attributes)


def _access_request(identifier: int, authenticator: bytes, attributes: tuple[bytes, ...]) -> bytes:
    packet = bytearray(_raw_packet(1, identifier, authenticator, attributes))
    cursor = 20
    ma_offset = -1
    while cursor < len(packet):
        if packet[cursor] == 80:
            if ma_offset >= 0:
                raise AssertionError("duplicate Message-Authenticator in fixture")
            ma_offset = cursor
        cursor += packet[cursor + 1]
    if ma_offset < 0:
        return bytes(packet)
    packet[ma_offset + 2 : ma_offset + 18] = bytes(16)
    packet[ma_offset + 2 : ma_offset + 18] = hmac.new(_SECRET, packet, hashlib.md5).digest()
    return bytes(packet)


def _pap_encrypt(password: bytes, authenticator: bytes) -> bytes:
    padded = password + bytes((-len(password)) % 16)
    output = bytearray()
    previous = authenticator
    for offset in range(0, len(padded), 16):
        digest = hashlib.md5(_SECRET + previous, usedforsecurity=False).digest()
        block = bytes(
            left ^ right for left, right in zip(padded[offset : offset + 16], digest, strict=True)
        )
        output.extend(block)
        previous = block
    return bytes(output)


def _accounting_request(identifier: int, attributes: tuple[bytes, ...]) -> bytes:
    packet = bytearray(_raw_packet(4, identifier, bytes(16), attributes))
    cursor = 20
    ma_offset = -1
    while cursor < len(packet):
        if packet[cursor] == 80:
            ma_offset = cursor
        cursor += packet[cursor + 1]
    if ma_offset < 0:
        raise AssertionError("Accounting fixture requires Message-Authenticator")
    packet[ma_offset + 2 : ma_offset + 18] = bytes(16)
    packet[ma_offset + 2 : ma_offset + 18] = hmac.new(_SECRET, packet, hashlib.md5).digest()
    packet[4:20] = hashlib.md5(bytes(packet) + _SECRET, usedforsecurity=False).digest()
    return bytes(packet)


def _verify_response(response: bytes, request_authenticator: bytes) -> None:
    parsed = decode_packet(response)
    expected = hashlib.md5(
        response[:4] + request_authenticator + response[20:] + _SECRET, usedforsecurity=False
    ).digest()
    if not hmac.compare_digest(expected, parsed.authenticator):
        raise AssertionError("invalid Response Authenticator")
    if not parsed.attributes or parsed.attributes[0].type != 80:
        raise AssertionError("Message-Authenticator is not first")
    mutable = bytearray(response)
    mutable[4:20] = request_authenticator
    mutable[22:38] = bytes(16)
    expected_ma = hmac.new(_SECRET, mutable, hashlib.md5).digest()
    if not hmac.compare_digest(expected_ma, parsed.attributes[0].value):
        raise AssertionError("invalid Message-Authenticator")


def _free_udp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


if __name__ == "__main__":
    unittest.main()
