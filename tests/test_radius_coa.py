from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import socket
import struct
import time
import unittest
from dataclasses import asdict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.radius import (
    RadiusAuthenticatorStatus,
    RadiusCoaAction,
    RadiusCoaAttribute,
    RadiusCoaConfig,
    RadiusCoaDisposition,
    RadiusCoaError,
    RadiusCoaOriginator,
    RadiusCoaPlan,
    RadiusCoaRequest,
    RadiusCoaRequestIntent,
    RadiusDictionaryEntry,
    RadiusDictionaryMetadata,
    sign_radius_coa_safety_policy,
)
from netverify.security import SecretValue

_SECRET = b"radius-coa-shared-secret-canary"


class RadiusCoaOriginatorTest(unittest.IsolatedAsyncioTestCase):
    async def test_signed_coa_disconnect_ack_nak_duplicate_replay_and_timeout(self) -> None:
        port = _free_udp_port()
        peer = _IndependentDynamicAuthorizationPeer(_SECRET)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: peer,
            local_addr=("127.0.0.1", port),
            family=socket.AF_INET,
        )
        dictionary = RadiusDictionaryMetadata(
            version="coa-test-v1",
            source="embedded-coa-test-dictionary",
            source_sha256=hashlib.sha256(b"embedded-coa-test-dictionary").hexdigest(),
            provenance="independent localhost RFC 5176 peer fixture",
            entries=(
                RadiusDictionaryEntry("User-Name", 1, "text"),
                RadiusDictionaryEntry("NAS-Identifier", 32, "text"),
                RadiusDictionaryEntry("Acct-Session-Id", 44, "text"),
            ),
        )
        aaa_policy_sha256 = hashlib.sha256(b"coa-test-aaa-policy").hexdigest()
        plan = RadiusCoaPlan(
            seed=20260804,
            requests_per_second=200,
            requests=(
                RadiusCoaRequest(
                    "coa-ack",
                    RadiusCoaAction.COA,
                    (
                        RadiusCoaAttribute("NAS-Identifier", "lab-nas"),
                        RadiusCoaAttribute("Acct-Session-Id", "session-1"),
                    ),
                    duplicate_count=1,
                ),
                RadiusCoaRequest(
                    "disconnect-nak",
                    RadiusCoaAction.DISCONNECT,
                    (RadiusCoaAttribute("User-Name", "bob"),),
                    replay_count=1,
                ),
                RadiusCoaRequest(
                    "timeout",
                    RadiusCoaAction.COA,
                    (RadiusCoaAttribute("User-Name", "silent"),),
                ),
            ),
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        safety = sign_radius_coa_safety_policy(
            policy_id="coa-local-test",
            destination_host="127.0.0.1",
            destination_port=port,
            destination_cidrs=("127.0.0.0/8",),
            local_host="127.0.0.1",
            secret_policy_id="radius-secret-policy-v1",
            dictionary_sha256=dictionary.profile_sha256,
            plan_sha256=plan.plan_sha256,
            aaa_policy_sha256=aaa_policy_sha256,
            fail_mode_intent="fail_closed",
            allowed_actions=("coa", "disconnect"),
            max_packets=5,
            max_requests_per_second=500,
            max_duration_seconds=2,
            max_response_bytes=4095,
            max_retries=0,
            lease_id="coa-local-lease",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        originator = RadiusCoaOriginator(
            RadiusCoaConfig(
                destination_host="127.0.0.1",
                destination_port=port,
                local_host="127.0.0.1",
                secret_policy_id="radius-secret-policy-v1",
                secret_reference="vault://radius/dynamic-authorization",
                shared_secret=SecretValue(_SECRET),
                dictionary=dictionary,
                aaa_policy_sha256=aaa_policy_sha256,
                response_timeout_seconds=0.1,
            ),
            safety,
            signer.public_key(),
        )
        try:
            self.assertEqual(originator.prepare(plan), originator.prepare(plan))
            result = await originator.run(plan)

            self.assertEqual(
                tuple(item.status for item in result.workflows),
                ("ack", "nak", "timeout_uncertain"),
            )
            self.assertEqual(result.workflows[1].error_cause, 503)
            self.assertEqual(peer.logical_applications, 2)
            self.assertEqual(len(peer.invalid_requests), 0)
            ledgers = [
                ledger for workflow in result.workflows for ledger in workflow.packet_ledgers
            ]
            self.assertIn(
                RadiusCoaRequestIntent.DUPLICATE, {item.request_intent for item in ledgers}
            )
            self.assertIn(RadiusCoaRequestIntent.REPLAY, {item.request_intent for item in ledgers})
            self.assertIn(RadiusCoaDisposition.TIMEOUT, {item.disposition for item in ledgers})
            self.assertIn(
                RadiusCoaDisposition.REPLAY_RESPONSE_SILENTLY_DISCARDED,
                {item.disposition for item in ledgers},
            )
            invalid = next(
                item
                for item in result.workflows[0].packet_ledgers
                if item.disposition is RadiusCoaDisposition.RESPONSE_SILENTLY_DISCARDED
            )
            valid = next(
                item
                for item in result.workflows[0].packet_ledgers
                if item.disposition is RadiusCoaDisposition.RESPONSE_ACCEPTED
            )
            self.assertEqual(invalid.validation_reason, "response_authenticator")
            self.assertEqual(invalid.attempt, valid.attempt)
            self.assertEqual(invalid.identifier, valid.identifier)
            self.assertEqual(
                invalid.absolute_attempt_deadline_ns,
                valid.absolute_attempt_deadline_ns,
            )
            self.assertTrue(
                all(
                    item.response_authenticator_status is RadiusAuthenticatorStatus.VALID
                    and item.message_authenticator_status is RadiusAuthenticatorStatus.VALID
                    for item in ledgers
                    if item.disposition is RadiusCoaDisposition.RESPONSE_ACCEPTED
                )
            )
            serialized = json.dumps({"plan": plan.manifest, "result": asdict(result)}, default=str)
            self.assertNotIn(_SECRET.decode(), serialized)
            self.assertEqual(len(result.deterministic_key), 64)

            changed_plan = RadiusCoaPlan(
                seed=plan.seed + 1,
                requests_per_second=plan.requests_per_second,
                requests=plan.requests,
            )
            before = len(peer.requests)
            with self.assertRaisesRegex(RadiusCoaError, "radius_coa_plan"):
                await originator.run(changed_plan)
            self.assertEqual(len(peer.requests), before)
        finally:
            transport.close()
            await asyncio.sleep(0)


class _IndependentDynamicAuthorizationPeer(asyncio.DatagramProtocol):
    """Test-only RFC 5176 oracle; intentionally not built from product codec."""

    def __init__(self, secret: bytes) -> None:
        self.secret = secret
        self.transport: asyncio.DatagramTransport | None = None
        self.requests: list[bytes] = []
        self.invalid_requests: list[bytes] = []
        self.cache: dict[str, bytes] = {}
        self.logical_applications = 0
        self.first_response: bytes | None = None
        self.unique_requests = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        request = bytes(data)
        self.requests.append(request)
        if not self._valid_request(request):
            self.invalid_requests.append(request)
            return
        code, identifier, length = struct.unpack("!BBH", request[:4])
        attributes = _parse_attributes(request[:length])
        if any(
            attribute_type == 1 and value == b"silent" for attribute_type, value, _ in attributes
        ):
            return
        request_hash = hashlib.sha256(request).hexdigest()
        cached = self.cache.get(request_hash)
        if cached is not None:
            assert self.transport is not None
            self.transport.sendto(cached, addr)
            return
        self.unique_requests += 1
        self.logical_applications += 1
        if code == 43:
            response = self._response(44, identifier, request[4:20], ())
        else:
            response = self._response(
                42,
                identifier,
                request[4:20],
                (bytes((101, 6)) + struct.pack("!I", 503),),
            )
        self.cache[request_hash] = response
        assert self.transport is not None
        if self.unique_requests == 1:
            invalid = bytearray(response)
            invalid[4] ^= 0x01
            self.transport.sendto(bytes(invalid), addr)
        elif self.first_response is not None:
            self.transport.sendto(self.first_response, addr)
        self.transport.sendto(response, addr)
        if self.first_response is None:
            self.first_response = response

    def _valid_request(self, request: bytes) -> bool:
        if len(request) < 20:
            return False
        code, _, length = struct.unpack("!BBH", request[:4])
        if code not in {40, 43} or length != len(request):
            return False
        try:
            attributes = _parse_attributes(request)
        except ValueError:
            return False
        message_authenticators = [item for item in attributes if item[0] == 80]
        if len(message_authenticators) != 1 or len(message_authenticators[0][1]) != 16:
            return False
        mutable = bytearray(request)
        mutable[4:20] = bytes(16)
        offset = message_authenticators[0][2]
        mutable[offset + 2 : offset + 18] = bytes(16)
        expected_ma = hmac.new(self.secret, mutable, hashlib.md5).digest()
        if not hmac.compare_digest(expected_ma, message_authenticators[0][1]):
            return False
        expected_ra = hashlib.md5(
            request[:4] + bytes(16) + request[20:] + self.secret,
            usedforsecurity=False,
        ).digest()
        return hmac.compare_digest(expected_ra, request[4:20])

    def _response(
        self,
        code: int,
        identifier: int,
        request_authenticator: bytes,
        attributes: tuple[bytes, ...],
    ) -> bytes:
        items = list(attributes)
        items.append(bytes((80, 18)) + bytes(16))
        length = 20 + sum(len(item) for item in items)
        temporary = (
            struct.pack("!BBH", code, identifier, length) + request_authenticator + b"".join(items)
        )
        ma = hmac.new(self.secret, temporary, hashlib.md5).digest()
        items[-1] = bytes((80, 18)) + ma
        attributes_raw = b"".join(items)
        header = struct.pack("!BBH", code, identifier, 20 + len(attributes_raw))
        ra = hashlib.md5(
            header + request_authenticator + attributes_raw + self.secret,
            usedforsecurity=False,
        ).digest()
        return header + ra + attributes_raw


def _parse_attributes(packet: bytes) -> list[tuple[int, bytes, int]]:
    if len(packet) < 20:
        raise ValueError("short packet")
    _, _, length = struct.unpack("!BBH", packet[:4])
    if length != len(packet):
        raise ValueError("invalid length")
    result: list[tuple[int, bytes, int]] = []
    cursor = 20
    while cursor < length:
        if cursor + 2 > length:
            raise ValueError("truncated attribute")
        attribute_type, attribute_length = packet[cursor : cursor + 2]
        if attribute_type == 0 or attribute_length < 2 or cursor + attribute_length > length:
            raise ValueError("invalid attribute")
        result.append((attribute_type, packet[cursor + 2 : cursor + attribute_length], cursor))
        cursor += attribute_length
    return result


def _free_udp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


if __name__ == "__main__":
    unittest.main()
