from __future__ import annotations

import base64
import hashlib
import json
import socket
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    SyslogIngestService,
    SyslogParser,
    SyslogParserLimits,
    SyslogParserProfile,
    SyslogUdpCollector,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "syslog-udp-profile.json"
_NOW_NS = 1_783_542_600_000_000_000


class _IdSequence:
    def __init__(self, *, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_300_000_000 + sequence,
            random_bits=sequence,
        )


def _parser(*, message_limit: int = 8192) -> SyslogParser:
    return SyslogParser(
        SyslogParserProfile(
            timezone_name="Asia/Seoul-fixed",
            timezone_offset_minutes=540,
            limits=SyslogParserLimits(max_message_bytes=message_limit),
        )
    )


def _parse(raw: bytes, *, parser: SyslogParser | None = None, truncated: bool = False):
    return (parser or _parser()).parse(
        raw,
        event_id=new_uuid7(unix_ms=1_720_300_000_000, random_bits=1),
        received_at_ns=_NOW_NS,
        source_host="192.0.2.10",
        source_port=514,
        truncated=truncated,
    )


class SyslogParserTests(unittest.TestCase):
    def test_rfc5424_normalizes_header_structured_data_and_message(self) -> None:
        raw = (
            b"<34>1 2003-10-11T22:14:15.003Z mymachine su - ID47 "
            b'[exampleSDID@32473 iut="3" eventSource="Application"] message'
        )

        event = _parse(raw)

        self.assertEqual(event.format, "RFC5424")
        self.assertEqual((event.pri, event.facility, event.severity), (34, 4, 2))
        self.assertEqual(event.version, 1)
        self.assertEqual(event.source_timestamp, "2003-10-11T22:14:15.003000+00:00")
        self.assertFalse(event.timestamp_inferred)
        self.assertEqual(event.hostname, "mymachine")
        self.assertEqual(event.app_name, "su")
        self.assertIsNone(event.procid)
        self.assertEqual(event.msgid, "ID47")
        self.assertEqual(event.structured_data[0].element_id, "exampleSDID@32473")
        self.assertEqual(
            event.structured_data[0].parameters,
            (("iut", "3"), ("eventSource", "Application")),
        )
        self.assertEqual(event.message, "message")
        self.assertEqual(event.raw, raw)
        self.assertEqual(event.raw_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(event.issues, ())

    def test_rfc5424_nilvalue_fields_remain_none(self) -> None:
        event = _parse(b"<165>1 - - - - - -")

        self.assertEqual(event.format, "RFC5424")
        self.assertEqual((event.pri, event.facility, event.severity), (165, 20, 5))
        self.assertIsNone(event.source_timestamp)
        self.assertIsNone(event.hostname)
        self.assertIsNone(event.app_name)
        self.assertIsNone(event.procid)
        self.assertIsNone(event.msgid)
        self.assertEqual(event.structured_data, ())
        self.assertEqual(event.message, "")

    def test_rfc3164_infers_profile_timezone_and_parses_tag(self) -> None:
        event = _parse(b"<34>Oct 11 22:14:15 router su[123]: link up")

        self.assertEqual(event.format, "RFC3164")
        self.assertEqual(event.source_timestamp, "2026-10-11T22:14:15+09:00")
        self.assertEqual(event.source_timezone, "Asia/Seoul-fixed")
        self.assertTrue(event.timestamp_inferred)
        self.assertEqual(event.hostname, "router")
        self.assertEqual(event.app_name, "su")
        self.assertEqual(event.procid, "123")
        self.assertEqual(event.message, "link up")

    def test_timezone_less_rfc5424_uses_profile_and_records_issue(self) -> None:
        event = _parse(b"<34>1 2026-07-07T10:00:00 router app 7 event - body")

        self.assertEqual(event.source_timestamp, "2026-07-07T10:00:00+09:00")
        self.assertEqual(event.source_timezone, "Asia/Seoul-fixed")
        self.assertTrue(event.timestamp_inferred)
        self.assertIn("TIMEZONE_INFERRED", {issue.code for issue in event.issues})

    def test_invalid_utf8_bom_control_oversize_and_truncation_keep_offsets(self) -> None:
        header = b"<34>1 - host app 7 event - "
        raw = header + b"\xef\xbb\xbfbad\xff\x00"
        event = _parse(raw, parser=_parser(message_limit=24), truncated=True)
        issues = {(issue.code, issue.offset, issue.length) for issue in event.issues}

        self.assertEqual(event.raw, raw)
        self.assertTrue(event.message_bom)
        self.assertIn(("INVALID_UTF8", len(header) + 6, 1), issues)
        self.assertIn(("CONTROL_CHARACTER", len(header) + 7, 1), issues)
        self.assertIn(("TRUNCATED", len(raw), 0), issues)
        self.assertTrue(any(issue.code == "OVERSIZE" for issue in event.issues))
        self.assertIn("\ufffd", event.message)

    def test_vendor_malformed_input_preserves_raw_and_parses_next_message(self) -> None:
        malformed = _parse(b"vendor payload without PRI")
        normal = _parse(b"<13>Oct 11 22:14:15 host app: recovered")

        self.assertEqual(malformed.format, "MALFORMED")
        self.assertEqual(malformed.raw, b"vendor payload without PRI")
        self.assertIn("PRI_MISSING_OR_INVALID", {issue.code for issue in malformed.issues})
        self.assertEqual(normal.format, "RFC3164")
        self.assertEqual(normal.message, "recovered")

    def test_profile_binds_syslog_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        for path in (
            "src/netverify/syslog/parser.py",
            "src/netverify/syslog/ingest.py",
            "src/netverify/syslog/udp.py",
            "src/netverify/syslog/__init__.py",
            "tests/test_syslog_udp.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


class SyslogIngestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "syslog.sqlite3"
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository = SqliteRepository(self.database_path)
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def _service(self) -> SyslogIngestService:
        return SyslogIngestService(
            self.project_id,
            _parser(),
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: _NOW_NS,
        )

    def test_ingest_uses_same_event_id_and_preserves_raw_in_sqlite_payload(self) -> None:
        raw = b"<34>1 - host app 7 event - stored"

        result = self._service().ingest_datagram(
            raw,
            source_host="127.0.0.1",
            source_port=5514,
        )
        stored = self.repository.list_observations(self.project_id)
        payload = json.loads(stored[0].payload_json)

        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0].id, result.event.event_id)
        self.assertEqual(payload["event_id"], result.event.event_id)
        self.assertEqual(base64.b64decode(payload["raw_base64"]), raw)
        self.assertEqual(payload["raw_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(payload["message"], "stored")

    def test_malformed_then_normal_are_both_stored(self) -> None:
        service = self._service()

        first = service.ingest_datagram(
            b"\xffbroken",
            source_host="127.0.0.1",
            source_port=5514,
        )
        second = service.ingest_datagram(
            b"<13>Oct 11 22:14:15 host app: normal",
            source_host="127.0.0.1",
            source_port=5514,
        )

        self.assertEqual(first.event.format, "MALFORMED")
        self.assertEqual(second.event.format, "RFC3164")
        self.assertEqual(len(self.repository.list_observations(self.project_id)), 2)


class SyslogUdpCollectorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name).resolve() / "syslog.sqlite3"
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository = SqliteRepository(self.database_path)
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog-loopback",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        self.service = SyslogIngestService(
            self.project_id,
            _parser(),
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: _NOW_NS,
        )
        self.collector = await SyslogUdpCollector.start(self.service)

    async def asyncTearDown(self) -> None:
        await self.collector.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    async def test_real_loopback_udp_continues_after_malformed_datagram(self) -> None:
        address = self.collector.local_address
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sender.sendto(b"\xffmalformed", address)
            sender.sendto(b"<13>Oct 11 22:14:15 host app: normal", address)
        finally:
            sender.close()

        first = await self.collector.receive()
        second = await self.collector.receive()

        self.assertEqual(first.event.format, "MALFORMED")
        self.assertEqual(second.event.format, "RFC3164")
        self.assertEqual(self.collector.stats.datagrams_received, 2)
        self.assertEqual(self.collector.stats.observations_stored, 2)
        self.assertEqual(self.collector.stats.ingest_errors, 0)
        self.assertEqual(len(self.repository.list_observations(self.project_id)), 2)

    async def test_non_loopback_bind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            await SyslogUdpCollector.start(
                self.service,
                host="0.0.0.0",
            )


if __name__ == "__main__":
    unittest.main()
