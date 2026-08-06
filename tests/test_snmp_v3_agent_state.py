from __future__ import annotations

import unittest
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.security import SecretValue
from netverify.snmp import (
    SnmpPduType,
    SnmpV3MockAgent,
    SnmpVacmPolicy,
    SnmpVarBind,
    SqliteSnmpV3EngineStore,
    SqliteUsmSaltStore,
    UdpSnmpTransport,
    UsmCredentials,
    UsmEngineState,
    decode_v3_message,
    derive_localized_keys,
    encode_v3_message,
    integer_value,
    null_value,
    octet_string_value,
    parse_oid,
)
from netverify.snmp.v3 import USM_STATS_NOT_IN_TIME_WINDOWS

_HOST = "127.0.0.1"
_ENGINE_ID = bytes.fromhex("80004fb8054e56532d56332d4147454e54")
_READ_ROOT = parse_oid("1.3.6.1.4.1.55555.40")
_ALLOWED_OID = parse_oid("1.3.6.1.4.1.55555.40.1.0")
_HIDDEN_OID = parse_oid("1.3.6.1.4.1.55555.41.1.0")


@dataclass(frozen=True, slots=True)
class _Endpoint:
    host: str
    port: int
    timeout_seconds: float = 0.5


class SnmpV3PersistentAgentTests(unittest.IsolatedAsyncioTestCase):
    async def test_persistent_engine_vacm_timeliness_and_replay(self) -> None:
        temporary = TemporaryDirectory()
        root = Path(temporary.name).resolve()
        credentials = UsmCredentials(
            b"operator",
            SecretValue("v3-agent-auth-password"),
            SecretValue("v3-agent-privacy-password"),
        )
        initial = UsmEngineState(_ENGINE_ID, 7, 25)
        vacm = SnmpVacmPolicy(
            policy_id="vacm:lab-read-write",
            user_name=credentials.user_name,
            context_name=b"lab",
            read_subtrees=(_READ_ROOT,),
            write_subtrees=(_READ_ROOT,),
        )
        entries = {
            _ALLOWED_OID: integer_value(7),
            _HIDDEN_OID: octet_string_value(b"hidden"),
        }
        engine_path = root / "engine.sqlite3"
        salt_path = root / "agent-salts.sqlite3"
        first_engine_store = SqliteSnmpV3EngineStore(engine_path)
        first_salt_store = SqliteUsmSaltStore(salt_path, initial_salt=100)
        first_clock = [100.0]
        first = await SnmpV3MockAgent.start(
            entries,
            credentials=credentials,
            engine=initial,
            salt_store=first_salt_store,
            writable_oids=(_ALLOWED_OID,),
            engine_store=first_engine_store,
            vacm_policy=vacm,
            clock_seconds=lambda: first_clock[0],
        )
        keys = derive_localized_keys(credentials, _ENGINE_ID)
        try:
            self.assertEqual(first.engine, initial)
            self.assertTrue(first.evidence.persistent_engine_state)
            self.assertEqual(first.evidence.engine_generation, 1)
            self.assertEqual(first.evidence.vacm_policy_sha256, vacm.policy_sha256)
            localized_key_id = first.evidence.localized_key_id

            allowed = self._request(
                engine=first.engine,
                keys=keys,
                salt=1,
                message_id=101,
                request_id=201,
                pdu_type=SnmpPduType.GET_REQUEST,
                varbinds=(SnmpVarBind(_ALLOWED_OID, null_value()),),
            )
            allowed_response = await self._exchange(first, allowed, keys)
            self.assertEqual(allowed_response.pdu.varbinds[0].value.display, "7")

            replay_response = await self._exchange(first, allowed, keys)
            self.assertEqual(replay_response.pdu.pdu_type, SnmpPduType.REPORT)
            self.assertEqual(
                replay_response.pdu.varbinds[0].oid,
                USM_STATS_NOT_IN_TIME_WINDOWS,
            )
            self.assertEqual(first.stats.replay_rejections, 1)

            hidden = self._request(
                engine=first.engine,
                keys=keys,
                salt=2,
                message_id=102,
                request_id=202,
                pdu_type=SnmpPduType.GET_REQUEST,
                varbinds=(SnmpVarBind(_HIDDEN_OID, null_value()),),
            )
            hidden_response = await self._exchange(first, hidden, keys)
            self.assertEqual(
                (hidden_response.pdu.error_status, hidden_response.pdu.error_index),
                (6, 1),
            )

            next_visible = self._request(
                engine=first.engine,
                keys=keys,
                salt=4,
                message_id=104,
                request_id=204,
                pdu_type=SnmpPduType.GET_NEXT_REQUEST,
                varbinds=(SnmpVarBind(parse_oid("1.3.6.1.4.1.55555"), null_value()),),
            )
            next_response = await self._exchange(first, next_visible, keys)
            self.assertEqual(next_response.pdu.varbinds[0].oid, _ALLOWED_OID)

            no_hidden_next = self._request(
                engine=first.engine,
                keys=keys,
                salt=5,
                message_id=105,
                request_id=205,
                pdu_type=SnmpPduType.GET_NEXT_REQUEST,
                varbinds=(SnmpVarBind(_ALLOWED_OID, null_value()),),
            )
            end_response = await self._exchange(first, no_hidden_next, keys)
            self.assertEqual(
                end_response.pdu.varbinds[0].value.exception,
                "END_OF_MIB_VIEW",
            )

            writable = self._request(
                engine=first.engine,
                keys=keys,
                salt=3,
                message_id=103,
                request_id=203,
                pdu_type=SnmpPduType.SET_REQUEST,
                varbinds=(SnmpVarBind(_ALLOWED_OID, integer_value(8)),),
            )
            writable_response = await self._exchange(first, writable, keys)
            self.assertEqual(writable_response.pdu.error_status, 0)

            denied_write = self._request(
                engine=first.engine,
                keys=keys,
                salt=6,
                message_id=106,
                request_id=206,
                pdu_type=SnmpPduType.SET_REQUEST,
                varbinds=(SnmpVarBind(_HIDDEN_OID, octet_string_value(b"changed")),),
            )
            denied_response = await self._exchange(first, denied_write, keys)
            self.assertEqual(
                (denied_response.pdu.error_status, denied_response.pdu.error_index),
                (6, 1),
            )
            first_clock[0] += 12
            self.assertEqual(first.engine.engine_time, 37)
        finally:
            await first.close()
            first_salt_store.close()
            first_engine_store.close()

        second_engine_store = SqliteSnmpV3EngineStore(engine_path)
        second_salt_store = SqliteUsmSaltStore(salt_path, initial_salt=1)
        second_clock = [200.0]
        second = await SnmpV3MockAgent.start(
            entries,
            credentials=credentials,
            engine=initial,
            salt_store=second_salt_store,
            writable_oids=(_ALLOWED_OID,),
            engine_store=second_engine_store,
            vacm_policy=vacm,
            clock_seconds=lambda: second_clock[0],
        )
        try:
            self.assertEqual(second.engine, UsmEngineState(_ENGINE_ID, 8, 0))
            self.assertEqual(second.evidence.engine_generation, 2)
            self.assertEqual(second.evidence.previous_engine_boots, 7)
            self.assertEqual(second.evidence.previous_engine_time, 37)
            self.assertEqual(second.evidence.localized_key_id, localized_key_id)

            stale_response = await self._exchange(second, writable, keys)
            self.assertEqual(stale_response.pdu.pdu_type, SnmpPduType.REPORT)
            self.assertEqual(
                stale_response.pdu.varbinds[0].oid,
                USM_STATS_NOT_IN_TIME_WINDOWS,
            )
            self.assertEqual(second.stats.time_window_reports, 1)
        finally:
            await second.close()
            second_salt_store.close()
            second_engine_store.close()
            credentials.auth_passphrase.clear()
            credentials.privacy_passphrase.clear()
            temporary.cleanup()

    @staticmethod
    def _request(
        *,
        engine: UsmEngineState,
        keys,
        salt: int,
        message_id: int,
        request_id: int,
        pdu_type: SnmpPduType,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> bytes:
        return encode_v3_message(
            message_id=message_id,
            max_size=65_507,
            reportable=True,
            engine=engine,
            user_name=b"operator",
            keys=keys,
            salt=salt,
            context_engine_id=_ENGINE_ID,
            context_name=b"lab",
            pdu_type=pdu_type,
            request_id=request_id,
            varbinds=varbinds,
        )

    @staticmethod
    async def _exchange(agent: SnmpV3MockAgent, raw: bytes, keys):
        host, port = agent.local_address
        response = await UdpSnmpTransport().request(raw, _Endpoint(host, port))
        return decode_v3_message(response, keys=keys)


if __name__ == "__main__":
    unittest.main()
