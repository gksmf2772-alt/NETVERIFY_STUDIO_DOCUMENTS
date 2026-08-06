from __future__ import annotations

import json
import socket
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.snmp import (
    SnmpNotificationError,
    SnmpNotificationOriginator,
    SnmpNotificationPlan,
    SnmpNotificationPolicyError,
    SnmpNotificationReceiver,
    SnmpV3NotificationProfile,
    SqliteUsmSaltStore,
    UsmCredentials,
    UsmEngineState,
    decode_v1_trap,
    encode_v1_trap,
    integer_value,
    sign_notification_legacy_policy,
)
from netverify.snmp.codec import SnmpVarBind
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_RECEIVER_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-notification-receiver-profile.json"
_ORIGINATOR_PROFILE_PATH = (
    Path(__file__).parent / "cases" / "snmp-notification-originator-profile.json"
)


def _id(sequence: int) -> str:
    return new_uuid7(
        unix_ms=1_720_500_000_000 + sequence,
        random_bits=sequence,
    )


class SnmpNotificationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        root = Path(self._temporary_directory.name).resolve()
        self.repository = SqliteRepository(root / "notification.sqlite3")
        self.project_id = _id(1)
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="SNMP notification",
                owner="operator",
                timezone="UTC",
            )
        )
        self.signer = Ed25519PrivateKey.generate()
        self.public_key = self.signer.public_key()
        self.community = SecretValue("notify-community-canary")
        self.now_ns = time.time_ns()
        self.receiver_policy = self._policy("receiver")
        self.originator_policy = self._policy("originator")
        self._receivers: list[SnmpNotificationReceiver] = []
        self._salt_stores: list[SqliteUsmSaltStore] = []
        self._secrets: list[SecretValue] = [self.community]
        self.root = root

    async def asyncTearDown(self) -> None:
        for receiver in reversed(self._receivers):
            await receiver.close()
        for store in reversed(self._salt_stores):
            store.close()
        for secret in self._secrets:
            secret.clear()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _policy(
        self,
        direction: str,
        *,
        max_count: int = 20,
        max_rate_per_second: float = 100.0,
        expires_at_ns: int | None = None,
    ):
        return sign_notification_legacy_policy(
            policy_id=f"policy-{direction}-{max_count}",
            direction=direction,
            allowed_cidr="127.0.0.0/8",
            allowed_versions=("v1", "v2c"),
            secret_policy_id="secret-policy-1",
            max_count=max_count,
            max_rate_per_second=max_rate_per_second,
            lease_id=f"lease-{direction}",
            issued_at_ns=self.now_ns - 1_000_000_000,
            expires_at_ns=expires_at_ns or self.now_ns + 60_000_000_000,
            private_key=self.signer,
        )

    async def _legacy_receiver(
        self,
        *,
        drop_inform_responses: int = 0,
        fail_inform_responses: int = 0,
        policy=None,
    ) -> SnmpNotificationReceiver:
        receiver = await SnmpNotificationReceiver.start(
            project_id=self.project_id,
            store=self.repository,
            community=self.community,
            secret_policy_id="secret-policy-1",
            legacy_policy=policy or self.receiver_policy,
            legacy_public_key=self.public_key,
            drop_inform_responses=drop_inform_responses,
            fail_inform_responses=fail_inform_responses,
        )
        self._receivers.append(receiver)
        return receiver

    def _legacy_originator(self, *, policy=None) -> SnmpNotificationOriginator:
        return SnmpNotificationOriginator(
            project_id=self.project_id,
            store=self.repository,
            community=self.community,
            secret_policy_id="secret-policy-1",
            legacy_policy=policy or self.originator_policy,
            legacy_public_key=self.public_key,
        )

    def _plan(
        self,
        port: int,
        *,
        version: str,
        kind: str,
        retry_count: int = 0,
        timeout_seconds: float = 0.1,
        count: int = 1,
    ) -> SnmpNotificationPlan:
        return SnmpNotificationPlan(
            version=version,
            kind=kind,
            target_host="127.0.0.1",
            target_port=port,
            notification_oid=(1, 3, 6, 1, 4, 1, 55555, 0, 1),
            varbinds=(
                SnmpVarBind(
                    (1, 3, 6, 1, 4, 1, 55555, 1, 0),
                    integer_value(7),
                ),
            ),
            count=count,
            rate_per_second=50,
            seed=1234,
            retry_count=retry_count,
            timeout_seconds=timeout_seconds,
            uptime_ticks=500,
            enterprise_oid=(1, 3, 6, 1, 4, 1, 55555),
            agent_address="127.0.0.1",
            generic_trap=6,
            specific_trap=42,
        )

    def test_v1_trap_codec_preserves_distinct_fields(self) -> None:
        raw = encode_v1_trap(
            community=b"fixture",
            enterprise_oid=(1, 3, 6, 1, 4, 1, 55555),
            agent_address="192.0.2.10",
            generic_trap=6,
            specific_trap=42,
            timestamp_ticks=123456,
            varbinds=(
                SnmpVarBind(
                    (1, 3, 6, 1, 4, 1, 55555, 1, 0),
                    integer_value(9),
                ),
            ),
        )
        decoded = decode_v1_trap(raw)

        self.assertEqual(decoded.community, b"fixture")
        self.assertEqual(decoded.enterprise_oid, (1, 3, 6, 1, 4, 1, 55555))
        self.assertEqual(decoded.agent_address, "192.0.2.10")
        self.assertEqual(decoded.generic_trap, 6)
        self.assertEqual(decoded.specific_trap, 42)
        self.assertEqual(decoded.timestamp_ticks, 123456)
        self.assertEqual(decoded.varbinds[0].value.value, 9)
        self.assertEqual(decoded.raw, raw)

    async def test_v1_and_v2c_traps_have_no_ack_or_delivery_claim(self) -> None:
        receiver = await self._legacy_receiver()
        originator = self._legacy_originator()
        port = receiver.local_address[1]

        v1_results = await originator.send(self._plan(port, version="v1", kind="trap"))
        v1_receipt = await receiver.receive()
        v2_results = await originator.send(self._plan(port, version="v2c", kind="trap"))
        v2_receipt = await receiver.receive()

        for result in (*v1_results, *v2_results):
            self.assertIsNone(result.acknowledged)
            self.assertIsNone(result.rtt_ns)
            self.assertFalse(result.timed_out)
            payload = json.loads(result.observation.payload_json)
            self.assertFalse(payload["delivery_guaranteed"])
            self.assertNotIn("rtt_ns", payload)
            self.assertNotIn("notify-community-canary", result.observation.payload_json)
        self.assertEqual(v1_receipt.version, "v1")
        self.assertEqual(v2_receipt.version, "v2c")
        for receipt in (v1_receipt, v2_receipt):
            self.assertEqual(receipt.kind, "trap")
            self.assertFalse(receipt.acknowledgement_applicable)
            self.assertFalse(receipt.response_sent)
            self.assertIsNone(receipt.processing_delay_ns)
            receive_payload = json.loads(receipt.observation.payload_json)
            self.assertNotIn("rtt_ns", receive_payload)
            self.assertIn("raw_pdu_base64", receive_payload)
            self.assertNotIn("notify-community-canary", receipt.observation.payload_json)

    async def test_v2c_inform_retry_is_deduplicated_and_acknowledged(self) -> None:
        receiver = await self._legacy_receiver(drop_inform_responses=1)
        originator = self._legacy_originator()
        plan = self._plan(
            receiver.local_address[1],
            version="v2c",
            kind="inform",
            retry_count=1,
            timeout_seconds=0.05,
        )

        results = await originator.send(plan)
        first_receipt = await receiver.receive()
        duplicate_receipt = await receiver.receive()

        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.attempts, 2)
        self.assertTrue(result.acknowledged)
        self.assertFalse(result.timed_out)
        self.assertIsNotNone(result.rtt_ns)
        self.assertFalse(first_receipt.duplicate)
        self.assertFalse(first_receipt.response_sent)
        self.assertTrue(duplicate_receipt.duplicate)
        self.assertTrue(duplicate_receipt.response_sent)
        self.assertIsNotNone(duplicate_receipt.processing_delay_ns)
        self.assertEqual(receiver.stats.duplicates, 1)
        self.assertEqual(receiver.stats.responses_sent, 1)
        receiver_payload = json.loads(duplicate_receipt.observation.payload_json)
        sender_payload = json.loads(result.observation.payload_json)
        self.assertNotIn("rtt_ns", receiver_payload)
        self.assertIn("processing_delay_ns", receiver_payload)
        self.assertIn("rtt_ns", sender_payload)

    async def test_inform_response_send_failure_is_recorded_separately(self) -> None:
        receiver = await self._legacy_receiver(fail_inform_responses=1)
        originator = self._legacy_originator()

        results = await originator.send(
            self._plan(
                receiver.local_address[1],
                version="v2c",
                kind="inform",
                timeout_seconds=0.03,
            )
        )
        receipt = await receiver.receive()

        self.assertTrue(results[0].timed_out)
        self.assertEqual(
            receipt.error_code,
            "SNMP_NOTIFICATION_RESPONSE_SEND_FAILED",
        )
        self.assertFalse(receipt.response_sent)
        self.assertIsNone(receipt.processing_delay_ns)
        self.assertEqual(receiver.stats.response_failures, 1)
        payload = json.loads(receipt.observation.payload_json)
        self.assertEqual(
            payload["error"]["code"],
            "SNMP_NOTIFICATION_RESPONSE_SEND_FAILED",
        )
        self.assertNotIn("rtt_ns", payload)

    async def test_inform_timeout_records_each_attempt_without_false_ack(self) -> None:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]
        probe.close()
        originator = self._legacy_originator()

        results = await originator.send(
            self._plan(
                unused_port,
                version="v2c",
                kind="inform",
                retry_count=1,
                timeout_seconds=0.03,
            )
        )

        result = results[0]
        self.assertEqual(result.attempts, 2)
        self.assertFalse(result.acknowledged)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.rtt_ns)
        payload = json.loads(result.observation.payload_json)
        self.assertFalse(payload["delivery_guaranteed"])
        self.assertTrue(payload["timed_out"])

    async def test_legacy_count_policy_fails_before_first_datagram(self) -> None:
        receiver = await self._legacy_receiver()
        restrictive = self._policy("originator", max_count=1)
        originator = self._legacy_originator(policy=restrictive)

        with self.assertRaises(SnmpNotificationError) as caught:
            await originator.send(
                self._plan(
                    receiver.local_address[1],
                    version="v2c",
                    kind="trap",
                    count=2,
                )
            )

        self.assertEqual(caught.exception.code, "SNMP_NOTIFICATION_COUNT_NOT_ALLOWED")
        await __import__("asyncio").sleep(0)
        self.assertEqual(receiver.stats.datagrams_received, 0)

    async def test_missing_receiver_policy_fails_before_socket_bind(self) -> None:
        with self.assertRaises(SnmpNotificationPolicyError) as caught:
            await SnmpNotificationReceiver.start(
                project_id=self.project_id,
                store=self.repository,
                community=self.community,
                secret_policy_id="secret-policy-1",
                legacy_policy=None,
                legacy_public_key=self.public_key,
            )

        self.assertEqual(
            caught.exception.code,
            "SNMP_NOTIFICATION_LEGACY_POLICY_REQUIRED",
        )

    async def test_count_rate_and_seed_produce_repeatable_v2c_plan(self) -> None:
        receiver = await self._legacy_receiver()
        originator = self._legacy_originator()
        plan = self._plan(
            receiver.local_address[1],
            version="v2c",
            kind="trap",
            count=2,
        )

        first = await originator.send(plan)
        second = await originator.send(plan)
        receipts = [await receiver.receive() for _ in range(4)]

        self.assertEqual(
            [result.wire_sha256 for result in first],
            [result.wire_sha256 for result in second],
        )
        self.assertEqual(
            [result.request_id for result in first],
            [result.request_id for result in second],
        )
        self.assertNotEqual(first[0].wire_sha256, first[1].wire_sha256)
        self.assertEqual([receipt.duplicate for receipt in receipts], [False, False, True, True])
        self.assertEqual(json.loads(first[0].observation.payload_json)["seed"], 1234)

    async def test_v3_trap_inform_and_auth_failure_are_distinct(self) -> None:
        credentials = UsmCredentials(
            user_name=b"notify-user",
            auth_passphrase=SecretValue("auth-notify-password"),
            privacy_passphrase=SecretValue("privacy-notify-password"),
        )
        self._secrets.extend([credentials.auth_passphrase, credentials.privacy_passphrase])
        engine = UsmEngineState(b"\x80\x00\x00\x01\x33", 7, 100)
        receiver_salt = SqliteUsmSaltStore(
            self.root / "receiver-salt.sqlite3",
            initial_salt=1000,
        )
        originator_salt = SqliteUsmSaltStore(
            self.root / "originator-salt.sqlite3",
            initial_salt=2000,
        )
        self._salt_stores.extend([receiver_salt, originator_salt])
        receiver_profile = SnmpV3NotificationProfile(
            credentials=credentials,
            engine=engine,
            salt_store=receiver_salt,
        )
        originator_profile = SnmpV3NotificationProfile(
            credentials=credentials,
            engine=engine,
            salt_store=originator_salt,
        )
        receiver = await SnmpNotificationReceiver.start(
            project_id=self.project_id,
            store=self.repository,
            v3_profile=receiver_profile,
        )
        self._receivers.append(receiver)
        originator = SnmpNotificationOriginator(
            project_id=self.project_id,
            store=self.repository,
            v3_profile=originator_profile,
        )
        port = receiver.local_address[1]

        trap_result = await originator.send(self._plan(port, version="v3", kind="trap"))
        trap_receipt = await receiver.receive()
        inform_result = await originator.send(self._plan(port, version="v3", kind="inform"))
        inform_receipt = await receiver.receive()

        self.assertIsNone(trap_result[0].acknowledged)
        self.assertEqual(trap_receipt.kind, "trap")
        self.assertTrue(inform_result[0].acknowledged)
        self.assertIsNotNone(inform_result[0].rtt_ns)
        self.assertTrue(inform_receipt.response_sent)
        for receipt in (trap_receipt, inform_receipt):
            payload = json.loads(receipt.observation.payload_json)
            self.assertIn("raw_pdu_base64", payload)
            self.assertNotIn("auth-notify-password", receipt.observation.payload_json)
            self.assertNotIn("privacy-notify-password", receipt.observation.payload_json)

        wrong_credentials = UsmCredentials(
            user_name=b"notify-user",
            auth_passphrase=SecretValue("wrong-auth-password"),
            privacy_passphrase=SecretValue("wrong-privacy-password"),
        )
        self._secrets.extend(
            [
                wrong_credentials.auth_passphrase,
                wrong_credentials.privacy_passphrase,
            ]
        )
        wrong_salt = SqliteUsmSaltStore(
            self.root / "wrong-salt.sqlite3",
            initial_salt=3000,
        )
        self._salt_stores.append(wrong_salt)
        wrong_originator = SnmpNotificationOriginator(
            project_id=self.project_id,
            store=self.repository,
            v3_profile=SnmpV3NotificationProfile(
                credentials=wrong_credentials,
                engine=engine,
                salt_store=wrong_salt,
            ),
        )
        wrong_result = await wrong_originator.send(
            self._plan(
                port,
                version="v3",
                kind="inform",
                timeout_seconds=0.03,
            )
        )
        auth_receipt = await receiver.receive()

        self.assertTrue(wrong_result[0].timed_out)
        self.assertEqual(auth_receipt.error_code, "SNMP_NOTIFICATION_AUTH_FAILED")
        self.assertEqual(receiver.stats.auth_failures, 1)
        self.assertFalse(auth_receipt.response_sent)
        self.assertIn("raw_pdu_base64", json.loads(auth_receipt.observation.payload_json))
        self.assertNotIn("wrong-auth-password", auth_receipt.observation.payload_json)

        stale_salt = SqliteUsmSaltStore(
            self.root / "stale-salt.sqlite3",
            initial_salt=4000,
        )
        self._salt_stores.append(stale_salt)
        stale_originator = SnmpNotificationOriginator(
            project_id=self.project_id,
            store=self.repository,
            v3_profile=SnmpV3NotificationProfile(
                credentials=credentials,
                engine=UsmEngineState(
                    engine.engine_id, engine.engine_boots - 1, engine.engine_time
                ),
                salt_store=stale_salt,
            ),
        )
        stale_result = await stale_originator.send(
            self._plan(
                port,
                version="v3",
                kind="inform",
                timeout_seconds=0.03,
            )
        )
        engine_receipt = await receiver.receive()

        self.assertTrue(stale_result[0].timed_out)
        self.assertEqual(
            engine_receipt.error_code,
            "SNMP_NOTIFICATION_ENGINE_STATE_INVALID",
        )
        self.assertEqual(receiver.stats.engine_failures, 1)

    def test_profile_binds_notification_sources_and_tests(self) -> None:
        root = Path(__file__).parents[1]
        for profile_path, capability_id, verifies in (
            (
                _RECEIVER_PROFILE_PATH,
                "CAP.SNMP.NOTIFY.RECEIVER",
                ["FR-SNM-011", "FR-SNM-012", "FR-SNM-013", "FR-SNM-014"],
            ),
            (
                _ORIGINATOR_PROFILE_PATH,
                "CAP.SNMP.NOTIFY.ORIGINATOR",
                ["FR-SNM-015", "FR-SNM-016"],
            ),
        ):
            with self.subTest(profile=profile_path.name):
                profile = json.loads(profile_path.read_text(encoding="utf-8"))
                bindings = {
                    binding["path"]: binding["sha256"] for binding in profile["source_bindings"]
                }
                self.assertEqual(profile["capability_id"], capability_id)
                self.assertEqual(profile["verifies"], verifies)
                for path in (
                    "src/netverify/snmp/codec.py",
                    "src/netverify/snmp/v3.py",
                    "src/netverify/snmp/notification_policy.py",
                    "src/netverify/snmp/notification.py",
                    "src/netverify/snmp/__init__.py",
                    "tests/test_snmp_notification.py",
                ):
                    self.assertEqual(
                        bindings[path],
                        __import__("hashlib").sha256((root / path).read_bytes()).hexdigest(),
                    )


if __name__ == "__main__":
    unittest.main()
