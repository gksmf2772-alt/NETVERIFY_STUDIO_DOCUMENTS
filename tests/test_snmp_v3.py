from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from netverify.security import SecretValue
from netverify.snmp import (
    USM_AUTH_HMAC_SHA256_192_OID,
    USM_PRIV_AES128_OID,
    SnmpCodecLimits,
    SnmpManagerError,
    SnmpPduType,
    SnmpV3Error,
    SnmpV3Manager,
    SnmpV3MockAgent,
    SnmpV3Target,
    SnmpVarBind,
    SqliteUsmSaltStore,
    UdpSnmpTransport,
    UsmCredentials,
    UsmEngineState,
    decode_v3_message,
    derive_localized_keys,
    encode_v3_message,
    localize_key_sha256,
    null_value,
    octet_string_value,
    parse_oid,
    password_to_key_sha256,
    unsigned_value,
)
from netverify.snmp.v3 import _parse_v3_envelope
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-v3-profile.json"
_ENGINE_ID = bytes.fromhex("80004fb8054e56532d45312d3031")
_NOW_NS = 1_783_632_600_000_000_000
_SYSTEM_ROOT = (1, 3, 6, 1, 2, 1, 1)


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_500_000_000 + sequence,
            random_bits=sequence,
        )


class _IntSequence:
    def __init__(self, start: int) -> None:
        self.value = start

    def __call__(self) -> int:
        result = self.value
        self.value += 1
        return result


class _Clock:
    def __init__(self) -> None:
        self.value = _NOW_NS

    def __call__(self) -> int:
        self.value += 1_000
        return self.value


def _credentials(
    *,
    auth: str = "auth-password-256",
    privacy: str = "privacy-password-128",
) -> UsmCredentials:
    return UsmCredentials(
        b"operator",
        SecretValue(auth),
        SecretValue(privacy),
    )


class SnmpV3PrimitiveTests(unittest.TestCase):
    def test_sha256_password_expansion_and_localization_match_independent_formula(self) -> None:
        passphrase = b"auth-password-256"
        expanded = (passphrase * ((1024 * 1024 // len(passphrase)) + 1))[: 1024 * 1024]
        expected_ku = hashlib.sha256(expanded).digest()
        expected_kul = hashlib.sha256(expected_ku + _ENGINE_ID + expected_ku).digest()

        actual_ku = password_to_key_sha256(passphrase)
        actual_kul = localize_key_sha256(actual_ku, _ENGINE_ID)

        self.assertEqual(actual_ku, expected_ku)
        self.assertEqual(actual_kul, expected_kul)
        self.assertEqual(len(actual_kul), 32)
        self.assertEqual(USM_AUTH_HMAC_SHA256_192_OID, (1, 3, 6, 1, 6, 3, 10, 1, 1, 5))
        self.assertEqual(USM_PRIV_AES128_OID, (1, 3, 6, 1, 6, 3, 10, 1, 2, 4))

    def test_authpriv_wire_uses_24_byte_digest_8_byte_salt_and_aes128_iv(self) -> None:
        credentials = _credentials()
        keys = derive_localized_keys(credentials, _ENGINE_ID)
        engine = UsmEngineState(_ENGINE_ID, 7, 99)
        salt = 0x0102030405060708
        varbind = SnmpVarBind(parse_oid("1.3.6.1.2.1.1.1.0"), null_value())

        raw = encode_v3_message(
            message_id=10,
            max_size=65507,
            reportable=True,
            engine=engine,
            user_name=credentials.user_name,
            keys=keys,
            salt=salt,
            context_engine_id=_ENGINE_ID,
            context_name=b"",
            pdu_type=SnmpPduType.GET_REQUEST,
            request_id=20,
            varbinds=(varbind,),
        )
        decoded = decode_v3_message(raw, keys=keys)
        envelope = _parse_v3_envelope(raw, limits=SnmpCodecLimits())
        ciphertext = envelope[11]
        iv = (7).to_bytes(4, "big") + (99).to_bytes(4, "big") + salt.to_bytes(8, "big")
        decryptor = Cipher(algorithms.AES(keys.privacy_key[:16]), CFB(iv)).decryptor()
        independently_decrypted = decryptor.update(ciphertext) + decryptor.finalize()

        self.assertTrue(decoded.authenticated)
        self.assertTrue(decoded.encrypted)
        self.assertEqual(len(decoded.authentication_parameters), 24)
        self.assertEqual(decoded.privacy_parameters, salt.to_bytes(8, "big"))
        self.assertEqual(decoded.pdu.request_id, 20)
        self.assertEqual(len(keys.auth_key), 32)
        self.assertEqual(len(keys.privacy_key), 32)
        self.assertEqual(len(keys.privacy_key[:16]), 16)
        self.assertTrue(independently_decrypted.startswith(b"\x30"))

    def test_authentication_tamper_fails_before_scoped_pdu_use(self) -> None:
        credentials = _credentials()
        keys = derive_localized_keys(credentials, _ENGINE_ID)
        raw = encode_v3_message(
            message_id=10,
            max_size=65507,
            reportable=True,
            engine=UsmEngineState(_ENGINE_ID, 7, 99),
            user_name=credentials.user_name,
            keys=keys,
            salt=9,
            context_engine_id=_ENGINE_ID,
            context_name=b"",
            pdu_type=SnmpPduType.GET_REQUEST,
            request_id=20,
        )
        tampered = bytearray(raw)
        tampered[-1] ^= 0x01

        with self.assertRaises(SnmpV3Error) as caught:
            decode_v3_message(bytes(tampered), keys=keys)

        self.assertEqual(caught.exception.code, "SNMP_USM_AUTH_FAILED")

    def test_sqlite_salt_reservation_survives_reopen(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory).resolve() / "salt.sqlite3"
            first_store = SqliteUsmSaltStore(path, initial_salt=100)
            self.assertEqual(first_store.reserve("a" * 64), 100)
            self.assertEqual(first_store.reserve("a" * 64), 101)
            first_store.close()

            reopened = SqliteUsmSaltStore(path, initial_salt=1)
            self.assertEqual(reopened.reserve("a" * 64), 102)
            self.assertEqual(reopened.reserve("b" * 64), 1)
            reopened.close()

    def test_remote_target_requires_explicit_read_opt_in(self) -> None:
        with self.assertRaises(ValueError):
            SnmpV3Target("192.0.2.10", 161, _credentials())

        target = SnmpV3Target(
            "192.0.2.10",
            161,
            _credentials(),
            allow_non_loopback=True,
        )

        self.assertEqual(target.host, "192.0.2.10")


class SnmpV3LoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        root = Path(self._temporary_directory.name).resolve()
        self.repository = SqliteRepository(root / "observations.sqlite3")
        self.manager_salts = SqliteUsmSaltStore(root / "manager-salts.sqlite3", initial_salt=10)
        self.agent_salts = SqliteUsmSaltStore(root / "agent-salts.sqlite3", initial_salt=1000)
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="snmp-v3-loopback",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        self.credentials = _credentials()
        self.entries = {
            "1.3.6.1.2.1.1.1.0": octet_string_value(b"SNMPv3 mock"),
            "1.3.6.1.2.1.1.2.0": octet_string_value(b"object"),
            "1.3.6.1.2.1.1.3.0": unsigned_value("TIME_TICKS", 700),
            "1.3.6.1.2.1.2.1.0": unsigned_value("GAUGE32", 2),
        }
        self.agent = await SnmpV3MockAgent.start(
            self.entries,
            credentials=self.credentials,
            engine=UsmEngineState(_ENGINE_ID, 3, 100),
            salt_store=self.agent_salts,
        )

    async def asyncTearDown(self) -> None:
        await self.agent.close()
        self.manager_salts.close()
        self.agent_salts.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _manager(self, credentials: UsmCredentials | None = None) -> SnmpV3Manager:
        host, port = self.agent.local_address
        return SnmpV3Manager(
            SnmpV3Target(
                host,
                port,
                credentials or self.credentials,
                timeout_seconds=0.5,
            ),
            UdpSnmpTransport(),
            self.manager_salts,
            project_id=self.project_id,
            store=self.repository,
            request_id_factory=_IntSequence(100),
            message_id_factory=_IntSequence(1000),
            observation_id_factory=self.ids,
            clock_ns=_Clock(),
        )

    async def test_auto_discovery_then_authpriv_get_stores_redacted_security_evidence(self) -> None:
        manager = self._manager()

        exchange = await manager.get(("1.3.6.1.2.1.1.1.0",))
        observations = self.repository.list_observations(self.project_id, protocol="snmp")
        payloads = [json.loads(item.payload_json) for item in observations]

        self.assertEqual(manager.engine, UsmEngineState(_ENGINE_ID, 3, 100))
        self.assertEqual(exchange.response.pdu.varbinds[0].value.display, "SNMPv3 mock")
        self.assertEqual([payload["operation"] for payload in payloads], ["DISCOVERY", "GET"])
        self.assertEqual(payloads[1]["security"]["level"], "authPriv")
        self.assertEqual(payloads[1]["security"]["authentication_parameters_length"], 24)
        self.assertEqual(payloads[1]["security"]["privacy_parameters_length"], 8)
        serialized = "\n".join(item.payload_json for item in observations)
        self.assertNotIn("auth-password-256", serialized)
        self.assertNotIn("privacy-password-128", serialized)
        self.assertNotIn("operator", serialized)

    async def test_authpriv_bulk_walk_stops_at_subtree_boundary(self) -> None:
        manager = self._manager()

        walked = await manager.walk(_SYSTEM_ROOT)

        self.assertEqual(
            tuple(varbind.oid_text for varbind in walked),
            (
                "1.3.6.1.2.1.1.1.0",
                "1.3.6.1.2.1.1.2.0",
                "1.3.6.1.2.1.1.3.0",
            ),
        )

    async def test_wrong_auth_key_returns_distinct_usm_report(self) -> None:
        manager = self._manager(_credentials(auth="wrong-auth-password"))

        with self.assertRaises(SnmpManagerError) as caught:
            await manager.get(("1.3.6.1.2.1.1.1.0",))

        self.assertEqual(caught.exception.code, "SNMP_USM_WRONG_DIGEST")
        self.assertEqual(manager.outstanding_request_ids, frozenset())
        self.assertEqual(manager.outstanding_message_ids, frozenset())
        self.assertEqual(self.agent.stats.auth_failures, 1)

    async def test_unknown_user_and_wrong_privacy_key_are_distinct_reports(self) -> None:
        unknown_user = UsmCredentials(
            b"other-user",
            SecretValue("auth-password-256"),
            SecretValue("privacy-password-128"),
        )
        with self.assertRaises(SnmpManagerError) as unknown_user_error:
            await self._manager(unknown_user).get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(unknown_user_error.exception.code, "SNMP_USM_UNKNOWN_USER")

        wrong_privacy = self._manager(_credentials(privacy="wrong-privacy-password"))
        with self.assertRaises(SnmpManagerError) as privacy_error:
            await wrong_privacy.get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(privacy_error.exception.code, "SNMP_USM_DECRYPTION_ERROR")

    async def test_time_window_report_is_distinct_and_requires_rediscovery(self) -> None:
        manager = self._manager()
        await manager.discover()
        self.agent.advance_time(151)

        with self.assertRaises(SnmpManagerError) as caught:
            await manager.get(("1.3.6.1.2.1.1.1.0",))

        self.assertEqual(caught.exception.code, "SNMP_USM_NOT_IN_TIME_WINDOW")
        self.assertEqual(self.agent.stats.time_window_reports, 1)
        self.assertIsNone(manager.engine)

    def test_profile_binds_v3_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/snmp/codec.py",
            "src/netverify/snmp/manager.py",
            "src/netverify/snmp/v3.py",
            "src/netverify/snmp/v3_manager.py",
            "src/netverify/snmp/v3_agent.py",
            "src/netverify/snmp/__init__.py",
            "tests/test_snmp_v3.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
