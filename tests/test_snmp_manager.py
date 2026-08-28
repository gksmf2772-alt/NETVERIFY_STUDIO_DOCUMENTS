from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.snmp import (
    SnmpCodecError,
    SnmpManager,
    SnmpManagerError,
    SnmpMockAgent,
    SnmpPduType,
    SnmpTarget,
    SnmpVarBind,
    SnmpVersion,
    UdpSnmpTransport,
    decode_message,
    encode_message,
    exception_value,
    integer_value,
    null_value,
    octet_string_value,
    oid_value,
    parse_oid,
    unsigned_value,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-manager-profile.json"
_NOW_NS = 1_783_629_000_000_000_000
_SYSTEM_ROOT = (1, 3, 6, 1, 2, 1, 1)


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_400_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._now = _NOW_NS

    def __call__(self) -> int:
        self._now += 1_000
        return self._now


class _ScriptedTransport:
    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    async def request(self, payload, target):
        request = decode_message(payload)
        self.requests.append((request, target))
        result = self.handler(request)
        if isinstance(result, BaseException):
            raise result
        return result


class _RecordingTransport:
    def __init__(self, inner) -> None:
        self.inner = inner
        self.pdu_types = []

    async def request(self, payload, target):
        self.pdu_types.append(decode_message(payload).pdu_type)
        return await self.inner.request(payload, target)


def _response(
    request,
    *,
    request_id=None,
    error_status=0,
    error_index=0,
    varbinds=None,
):
    return encode_message(
        version=request.version,
        community=request.community,
        pdu_type=SnmpPduType.RESPONSE,
        request_id=request.request_id if request_id is None else request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=request.varbinds if varbinds is None else varbinds,
    )


class SnmpCodecTests(unittest.TestCase):
    def test_round_trip_preserves_oid_types_raw_values_and_long_length(self) -> None:
        long_value = b"x" * 160
        varbinds = (
            SnmpVarBind(
                parse_oid("1.3.6.1.4.1.8072.3.2.10"),
                octet_string_value(long_value),
            ),
            SnmpVarBind(
                parse_oid("1.3.6.1.2.1.1.2.0"),
                oid_value("2.100.3.20000"),
            ),
            SnmpVarBind(
                parse_oid("1.3.6.1.2.1.1.3.0"),
                unsigned_value("COUNTER64", 2**63 + 9),
            ),
        )

        raw = encode_message(
            version=SnmpVersion.V2C,
            community=b"secret",
            pdu_type=SnmpPduType.RESPONSE,
            request_id=2147483647,
            varbinds=varbinds,
        )
        decoded = decode_message(raw)

        self.assertEqual(decoded.request_id, 2147483647)
        self.assertEqual(decoded.varbinds, varbinds)
        self.assertEqual(decoded.raw_sha256, hashlib.sha256(raw).hexdigest())
        self.assertGreater(len(raw), 127)

    def test_malformed_length_integer_oid_and_exception_are_distinct(self) -> None:
        with self.assertRaisesRegex(SnmpCodecError, "indefinite"):
            decode_message(b"\x30\x80")
        with self.assertRaises(SnmpCodecError) as integer_error:
            decode_message(b"\x30\x0d\x02\x02\x00\x01\x04\x01x\xa2\x04\x02\x00\x00\x00")
        self.assertEqual(integer_error.exception.code, "SNMP_INTEGER_NON_MINIMAL")
        with self.assertRaises(SnmpCodecError) as oid_error:
            parse_oid("1.40.1")
        self.assertEqual(oid_error.exception.code, "SNMP_OID_INVALID")
        self.assertEqual(exception_value("END_OF_MIB_VIEW").exception, "END_OF_MIB_VIEW")

    def test_v1_getbulk_is_rejected_during_decode(self) -> None:
        raw = encode_message(
            version=SnmpVersion.V1,
            community=b"public",
            pdu_type=SnmpPduType.GET_BULK_REQUEST,
            request_id=7,
            varbinds=(SnmpVarBind(_SYSTEM_ROOT, null_value()),),
        )

        with self.assertRaises(SnmpCodecError) as caught:
            decode_message(raw)

        self.assertEqual(caught.exception.code, "SNMP_V1_GETBULK_FORBIDDEN")

    def test_error_status_and_error_index_are_decoded_separately(self) -> None:
        raw = encode_message(
            version=SnmpVersion.V2C,
            community=b"public",
            pdu_type=SnmpPduType.RESPONSE,
            request_id=11,
            error_status=1,
            error_index=0,
        )

        decoded = decode_message(raw)

        self.assertEqual(decoded.error_status, 1)
        self.assertEqual(decoded.error_index, 0)


class SnmpManagerErrorTests(unittest.IsolatedAsyncioTestCase):
    async def test_v1_getbulk_fails_before_transport(self) -> None:
        transport = _ScriptedTransport(lambda request: _response(request))
        manager = SnmpManager(
            SnmpTarget("127.0.0.1", 161, SnmpVersion.V1, b"public"),
            transport,
        )

        with self.assertRaises(SnmpManagerError) as caught:
            await manager.get_bulk((_SYSTEM_ROOT,))

        self.assertEqual(caught.exception.code, "SNMP_V1_GETBULK_FORBIDDEN")
        self.assertEqual(transport.requests, [])

    async def test_request_id_mismatch_and_invalid_error_index_are_distinct(self) -> None:
        mismatch_transport = _ScriptedTransport(
            lambda request: _response(request, request_id=request.request_id + 1)
        )
        mismatch_manager = SnmpManager(
            SnmpTarget("127.0.0.1", 161, SnmpVersion.V2C, b"public"),
            mismatch_transport,
            request_id_factory=lambda: 50,
        )
        with self.assertRaises(SnmpManagerError) as mismatch:
            await mismatch_manager.get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(mismatch.exception.code, "SNMP_REQUEST_ID_MISMATCH")
        self.assertEqual(mismatch_manager.outstanding_request_ids, frozenset())

        invalid_index_transport = _ScriptedTransport(
            lambda request: _response(request, error_status=5, error_index=2)
        )
        invalid_index_manager = SnmpManager(
            SnmpTarget("127.0.0.1", 161, SnmpVersion.V2C, b"public"),
            invalid_index_transport,
        )
        with self.assertRaises(SnmpManagerError) as invalid_index:
            await invalid_index_manager.get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(invalid_index.exception.code, "SNMP_ERROR_INDEX_INVALID")

    async def test_timeout_has_stable_error_and_clears_outstanding_id(self) -> None:
        manager = SnmpManager(
            SnmpTarget("127.0.0.1", 161, SnmpVersion.V2C, b"public"),
            _ScriptedTransport(lambda request: TimeoutError()),
            request_id_factory=lambda: 77,
        )

        with self.assertRaises(SnmpManagerError) as caught:
            await manager.get(("1.3.6.1.2.1.1.1.0",))

        self.assertEqual(caught.exception.code, "SNMP_TIMEOUT")
        self.assertEqual(manager.outstanding_request_ids, frozenset())

    async def test_v2_missing_oid_returns_exception_value(self) -> None:
        missing = parse_oid("1.3.6.1.2.1.999.0")
        transport = _ScriptedTransport(
            lambda request: _response(
                request,
                varbinds=(SnmpVarBind(missing, exception_value("NO_SUCH_OBJECT")),),
            )
        )
        manager = SnmpManager(
            SnmpTarget("127.0.0.1", 161, SnmpVersion.V2C, b"public"),
            transport,
        )

        exchange = await manager.get((missing,))

        self.assertEqual(exchange.response.varbinds[0].value.exception, "NO_SUCH_OBJECT")

    async def test_target_rejects_external_host_and_repr_hides_community(self) -> None:
        with self.assertRaises(ValueError):
            SnmpTarget("0.0.0.0", 161, SnmpVersion.V2C, b"private-secret")
        remote = SnmpTarget(
            "192.0.2.10",
            161,
            SnmpVersion.V2C,
            b"private-secret",
            allow_non_loopback=True,
        )
        self.assertEqual(remote.host, "192.0.2.10")
        target = SnmpTarget("127.0.0.1", 161, SnmpVersion.V2C, b"private-secret")
        self.assertNotIn("private-secret", repr(target))


class SnmpLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "snmp.sqlite3"
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository = SqliteRepository(self.database_path)
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="snmp-loopback",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        self.community = b"private-secret"
        self.entries = {
            "1.3.6.1.2.1.1.1.0": octet_string_value(b"NetVerify mock"),
            "1.3.6.1.2.1.1.2.0": oid_value("1.3.6.1.4.1.8072.3.2.10"),
            "1.3.6.1.2.1.1.3.0": unsigned_value("TIME_TICKS", 12345),
            "1.3.6.1.2.1.2.1.0": integer_value(2),
        }
        self.agent = await SnmpMockAgent.start(
            self.entries,
            community=self.community,
        )

    async def asyncTearDown(self) -> None:
        await self.agent.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _manager(self, version=SnmpVersion.V2C, transport=None):
        host, port = self.agent.local_address
        return SnmpManager(
            SnmpTarget(host, port, version, self.community, timeout_seconds=0.5),
            transport or UdpSnmpTransport(),
            project_id=self.project_id,
            store=self.repository,
            request_id_factory=iter(range(100, 1000)).__next__,
            observation_id_factory=self.ids,
            clock_ns=_Clock(),
        )

    async def test_real_udp_get_stores_typed_values_without_community(self) -> None:
        manager = self._manager()

        exchange = await manager.get(
            (
                "1.3.6.1.2.1.1.1.0",
                "1.3.6.1.2.1.1.3.0",
            )
        )
        stored = self.repository.list_observations(self.project_id, protocol="snmp")
        payload = json.loads(stored[0].payload_json)

        self.assertEqual(exchange.response.varbinds[0].value.display, "NetVerify mock")
        self.assertEqual(exchange.response.varbinds[1].value.type_name, "TIME_TICKS")
        self.assertEqual(exchange.response.varbinds[1].value.value, 12345)
        self.assertEqual(payload["operation"], "GET")
        self.assertEqual(payload["request_id"], exchange.request_id)
        self.assertEqual(payload["varbinds"][1]["oid"], "1.3.6.1.2.1.1.3.0")
        self.assertNotIn(self.community.decode(), stored[0].payload_json)
        self.assertEqual(self.agent.stats.responses_sent, 1)

    async def test_v2c_bulk_walk_stops_at_subtree_boundary(self) -> None:
        manager = self._manager()

        walked = await manager.walk(_SYSTEM_ROOT, max_repetitions=10)

        self.assertEqual(
            tuple(varbind.oid_text for varbind in walked),
            (
                "1.3.6.1.2.1.1.1.0",
                "1.3.6.1.2.1.1.2.0",
                "1.3.6.1.2.1.1.3.0",
            ),
        )
        observations = self.repository.list_observations(self.project_id, protocol="snmp")
        self.assertEqual(json.loads(observations[0].payload_json)["operation"], "GETBULK")

    async def test_v1_walk_uses_getnext_and_never_getbulk(self) -> None:
        recording = _RecordingTransport(UdpSnmpTransport())
        manager = self._manager(SnmpVersion.V1, recording)

        walked = await manager.walk(_SYSTEM_ROOT)

        self.assertEqual(len(walked), 3)
        self.assertTrue(recording.pdu_types)
        self.assertEqual(set(recording.pdu_types), {SnmpPduType.GET_NEXT_REQUEST})

    async def test_timeout_is_persisted_as_error_without_response_wire(self) -> None:
        manager = SnmpManager(
            SnmpTarget("127.0.0.1", self.agent.local_address[1], SnmpVersion.V2C, self.community),
            _ScriptedTransport(lambda request: TimeoutError()),
            project_id=self.project_id,
            store=self.repository,
            request_id_factory=lambda: 501,
            observation_id_factory=self.ids,
            clock_ns=_Clock(),
        )

        with self.assertRaises(SnmpManagerError):
            await manager.get(("1.3.6.1.2.1.1.1.0",))
        payload = json.loads(
            self.repository.list_observations(self.project_id, protocol="snmp")[0].payload_json
        )

        self.assertEqual(payload["outcome"], "error")
        self.assertEqual(payload["error"]["code"], "SNMP_TIMEOUT")
        self.assertIsNone(payload["response_wire_sha256"])
        self.assertNotIn(self.community.decode(), json.dumps(payload))

    def test_profile_binds_snmp_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        for path in (
            "src/netverify/snmp/codec.py",
            "src/netverify/snmp/manager.py",
            "src/netverify/snmp/mock_agent.py",
            "src/netverify/snmp/__init__.py",
            "tests/test_snmp_manager.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
