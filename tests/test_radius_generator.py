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

from netverify.radius import (
    RadiusAccessRequest,
    RadiusAccessRule,
    RadiusAccountingRequest,
    RadiusAuthenticatorStatus,
    RadiusAvpPredicate,
    RadiusClientBinding,
    RadiusCode,
    RadiusDictionaryEntry,
    RadiusDictionaryMetadata,
    RadiusFaultProfile,
    RadiusGenerator,
    RadiusGeneratorAttribute,
    RadiusGeneratorConfig,
    RadiusGeneratorDisposition,
    RadiusGeneratorError,
    RadiusGeneratorPlan,
    RadiusPolicySet,
    RadiusServer,
    RadiusServerConfig,
    RadiusUser,
    calculate_response_authenticator,
    decode_packet,
    encode_attribute,
    encode_response,
    sign_radius_generator_safety_policy,
    sign_radius_safety_policy,
    validate_radius_response,
)
from netverify.security import SecretValue

_SECRET = b"radius-generator-shared-secret-canary"
_PASSWORD = b"radius-generator-password-canary"


class RadiusGeneratorTest(unittest.IsolatedAsyncioTestCase):
    async def test_deterministic_access_challenge_duplicate_accounting_and_strict_validation(
        self,
    ) -> None:
        server_port = _free_udp_port()
        proxy_port = _free_udp_port()
        shared_secret = SecretValue(_SECRET)
        dictionary = RadiusDictionaryMetadata(
            version="generator-test-v1",
            source="embedded-generator-test-dictionary",
            source_sha256=hashlib.sha256(b"embedded-generator-test-dictionary").hexdigest(),
            provenance="localhost generator integration fixture",
            entries=(RadiusDictionaryEntry("Test-VSA", 26, "vsa", vendor_id=4242, vendor_type=7),),
        )
        server_policy = RadiusPolicySet(
            clients=(
                RadiusClientBinding(
                    "generator-nas",
                    ("127.0.0.0/8",),
                    "vault://radius/generator-nas",
                    shared_secret,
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
                    "challenge-pap",
                    "challenge",
                    users=("alice",),
                    service_types=(2,),
                    avp_predicates=(
                        RadiusAvpPredicate(
                            26,
                            struct.pack("!I", 4242) + b"\x07\x04ok",
                            vendor_id=4242,
                            vendor_type=7,
                        ),
                    ),
                ),
                RadiusAccessRule("accept-chap", "accept", users=("alice",), service_types=(1,)),
                RadiusAccessRule(
                    "accept-eap",
                    "accept",
                    avp_predicates=(RadiusAvpPredicate(79, b"\x02\x01\x00\x04"),),
                ),
                RadiusAccessRule("default-reject", "reject"),
            ),
            dictionary=dictionary,
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        fault = RadiusFaultProfile()
        server_safety = sign_radius_safety_policy(
            policy_id="radius-generator-product-server",
            listener_host="127.0.0.1",
            listener_port=server_port,
            client_cidrs=("127.0.0.0/8",),
            secret_policy_id="radius-secret-policy-v1",
            aaa_policy_sha256=server_policy.profile_sha256,
            dictionary_sha256=dictionary.profile_sha256,
            fault_profile_sha256=fault.profile_sha256,
            firewall_scope_id="loopback-only",
            max_rate_per_second=500,
            max_packets=100,
            max_packet_bytes=4095,
            max_cache_entries=64,
            max_state_entries=64,
            max_ledger_entries=200,
            lease_id="radius-server-lease",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        server = RadiusServer(
            RadiusServerConfig("127.0.0.1", server_port, "radius-secret-policy-v1"),
            server_policy,
            server_safety,
            signer.public_key(),
            fault_profile=fault,
        )
        await server.start()
        loop = asyncio.get_running_loop()
        proxy = _InvalidFirstRelay(server.endpoint)
        proxy_transport, _ = await loop.create_datagram_endpoint(
            lambda: proxy,
            local_addr=("127.0.0.1", proxy_port),
            family=socket.AF_INET,
        )
        generator_safety = sign_radius_generator_safety_policy(
            policy_id="radius-generator-local",
            destination_host="127.0.0.1",
            destination_port=proxy_port,
            destination_cidrs=("127.0.0.0/8",),
            secret_policy_id="radius-secret-policy-v1",
            dictionary_sha256=dictionary.profile_sha256,
            max_workflows=10,
            max_packets=32,
            max_requests_per_second=200,
            max_duration_seconds=5,
            max_response_bytes=4095,
            max_retries=0,
            lease_id="radius-generator-lease",
            issued_at_ns=now_ns - 1_000_000_000,
            expires_at_ns=now_ns + 60_000_000_000,
            private_key=signer,
        )
        config = RadiusGeneratorConfig(
            destination_host="127.0.0.1",
            destination_port=proxy_port,
            local_host="127.0.0.1",
            secret_policy_id="radius-secret-policy-v1",
            secret_reference="vault://radius/generator-nas",
            shared_secret=shared_secret,
            dictionary=dictionary,
            response_timeout_seconds=0.5,
            max_challenge_rounds=2,
        )
        with self.assertRaisesRegex(RadiusGeneratorError, "radius_generator_strict_unsupported"):
            RadiusGenerator(
                replace_config_strict(config),
                generator_safety,
                signer.public_key(),
            )
        generator = RadiusGenerator(config, generator_safety, signer.public_key())
        plan = RadiusGeneratorPlan(
            seed=20260804,
            count=6,
            requests_per_second=100,
            requests=(
                RadiusAccessRequest(
                    "pap-challenge",
                    "alice",
                    "pap",
                    SecretValue(_PASSWORD),
                    "vault://radius/users/alice",
                    service_type=2,
                    nas_identifier="nas-generator",
                    custom_attributes=(RadiusGeneratorAttribute("Test-VSA", b"ok"),),
                    duplicate_count=1,
                ),
                RadiusAccessRequest(
                    "chap-access",
                    "alice",
                    "chap",
                    SecretValue(_PASSWORD),
                    "vault://radius/users/alice",
                    service_type=1,
                ),
                RadiusAccessRequest(
                    "eap-opaque",
                    "",
                    "eap",
                    None,
                    None,
                    eap_message=b"\x02\x01\x00\x04",
                ),
                RadiusAccountingRequest(
                    "acct-start", "alice", "start", "session-42", duplicate_count=1
                ),
                RadiusAccountingRequest("acct-interim", "alice", "interim", "session-42"),
                RadiusAccountingRequest("acct-stop", "alice", "stop", "session-42"),
            ),
        )
        try:
            self.assertEqual(generator.prepare(plan), generator.prepare(plan))
            result = await generator.run(plan)

            self.assertEqual(
                tuple(item.status for item in result.workflows),
                (
                    "accepted",
                    "accepted",
                    "accepted",
                    "acknowledged",
                    "acknowledged",
                    "acknowledged",
                ),
            )
            self.assertEqual(result.workflows[0].rounds, 2)
            self.assertEqual(server.stats.policy_decisions, 4)
            self.assertEqual(server.stats.accounting_records, 3)
            self.assertGreaterEqual(server.stats.duplicates, 3)
            discarded = [
                item
                for workflow in result.workflows
                for item in workflow.packet_ledgers
                if item.disposition is RadiusGeneratorDisposition.RESPONSE_SILENTLY_DISCARDED
            ]
            accepted = [
                item
                for workflow in result.workflows
                for item in workflow.packet_ledgers
                if item.disposition is RadiusGeneratorDisposition.RESPONSE_ACCEPTED
            ]
            self.assertEqual(len(discarded), len(accepted))
            self.assertTrue(
                all(
                    item.response_authenticator_status is RadiusAuthenticatorStatus.INVALID
                    and item.attempt == 1
                    for item in discarded
                )
            )
            for invalid, valid in zip(discarded, accepted, strict=True):
                self.assertEqual(invalid.attempt, valid.attempt)
                self.assertEqual(
                    invalid.absolute_attempt_deadline_ns,
                    valid.absolute_attempt_deadline_ns,
                )
                self.assertEqual(invalid.logical_pending_key, valid.logical_pending_key)
            self.assertTrue(
                all(
                    item.response_authenticator_status is RadiusAuthenticatorStatus.VALID
                    and item.message_authenticator_status is RadiusAuthenticatorStatus.VALID
                    for item in accepted
                )
            )
            self.assertTrue(
                any(
                    "26:4242:7" in label
                    for entry in server.ledger
                    for label in entry.attribute_summary
                )
            )
            self.assertTrue(all(len(item.deterministic_key) == 64 for item in result.workflows))
            self.assertEqual(len(result.deterministic_key), 64)

            request_packet = decode_packet(proxy.requests[0])
            reordered = encode_response(
                RadiusCode.ACCESS_ACCEPT,
                request_packet.identifier,
                request_packet.authenticator,
                (encode_attribute(18, b"ok"),),
                shared_secret,
                include_message_authenticator=True,
                message_authenticator_first=False,
            )
            reordered_validation = validate_radius_response(
                reordered, request_packet, shared_secret
            )
            self.assertTrue(reordered_validation.accepted)
            self.assertEqual(
                tuple(item.type for item in decode_packet(reordered).attributes),
                (18, 80),
            )
            invalid_ma = bytearray(reordered)
            ma_offset = 20 + len(decode_packet(reordered).attributes[0].raw)
            invalid_ma[ma_offset + 2] ^= 0x01
            invalid_ma[4:20] = calculate_response_authenticator(
                bytes(invalid_ma), request_packet.authenticator, shared_secret
            )
            invalid_ma_validation = validate_radius_response(
                bytes(invalid_ma), request_packet, shared_secret
            )
            self.assertEqual(
                invalid_ma_validation.response_authenticator_status,
                RadiusAuthenticatorStatus.VALID,
            )
            self.assertEqual(
                invalid_ma_validation.message_authenticator_status,
                RadiusAuthenticatorStatus.INVALID,
            )
            missing = encode_response(
                RadiusCode.ACCESS_ACCEPT,
                request_packet.identifier,
                request_packet.authenticator,
                (),
                shared_secret,
                include_message_authenticator=False,
            )
            missing_validation = validate_radius_response(missing, request_packet, shared_secret)
            self.assertEqual(
                missing_validation.response_authenticator_status,
                RadiusAuthenticatorStatus.VALID,
            )
            self.assertEqual(
                missing_validation.message_authenticator_status,
                RadiusAuthenticatorStatus.NOT_PRESENT,
            )

            before_legacy = len(proxy.requests)
            legacy_plan = RadiusGeneratorPlan(
                seed=1,
                count=1,
                requests_per_second=1,
                requests=(
                    RadiusAccessRequest(
                        "missing-ma",
                        "alice",
                        "pap",
                        SecretValue(_PASSWORD),
                        "vault://radius/users/alice",
                        include_message_authenticator=False,
                    ),
                ),
            )
            with self.assertRaisesRegex(RadiusGeneratorError, "radius_generator_legacy_policy"):
                await generator.run(legacy_plan)
            self.assertEqual(len(proxy.requests), before_legacy)

            serialized = json.dumps(
                {
                    "result": asdict(result),
                    "plan": plan.manifest,
                },
                default=str,
            )
            self.assertNotIn(_SECRET.decode(), serialized)
            self.assertNotIn(_PASSWORD.decode(), serialized)
        finally:
            await proxy.close()
            proxy_transport.close()
            await server.close()


class _InvalidFirstRelay(asyncio.DatagramProtocol):
    def __init__(self, server_endpoint: tuple[str, int]) -> None:
        self.server_endpoint = server_endpoint
        self.transport: asyncio.DatagramTransport | None = None
        self.tasks: set[asyncio.Task[None]] = set()
        self.requests: list[bytes] = []

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.requests.append(bytes(data))
        task = asyncio.create_task(self._relay(bytes(data), (str(addr[0]), int(addr[1]))))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _relay(self, request: bytes, client: tuple[str, int]) -> None:
        loop = asyncio.get_running_loop()
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.setblocking(False)
        backend.bind(("127.0.0.1", 0))
        try:
            await loop.sock_sendto(backend, request, self.server_endpoint)
            response, _ = await asyncio.wait_for(loop.sock_recvfrom(backend, 4096), 1)
        finally:
            backend.close()
        if self.transport is not None:
            invalid = bytearray(response)
            invalid[4] ^= 0x01
            self.transport.sendto(bytes(invalid), client)
            await asyncio.sleep(0)
            self.transport.sendto(response, client)

    async def close(self) -> None:
        if self.tasks:
            await asyncio.gather(*tuple(self.tasks), return_exceptions=True)


def replace_config_strict(config: RadiusGeneratorConfig) -> RadiusGeneratorConfig:
    return RadiusGeneratorConfig(
        destination_host=config.destination_host,
        destination_port=config.destination_port,
        local_host=config.local_host,
        secret_policy_id=config.secret_policy_id,
        secret_reference=config.secret_reference,
        shared_secret=config.shared_secret,
        dictionary=config.dictionary,
        response_timeout_seconds=config.response_timeout_seconds,
        max_challenge_rounds=config.max_challenge_rounds,
        inbox_packets=config.inbox_packets,
        strict_response_profile=True,
    )


def _free_udp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


if __name__ == "__main__":
    unittest.main()
