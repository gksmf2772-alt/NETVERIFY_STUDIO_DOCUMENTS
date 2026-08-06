from __future__ import annotations

import base64
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "syslog-edge-profile.json"
_NOW_NS = 1_783_542_600_000_000_000


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_300_100_000 + sequence,
            random_bits=sequence,
        )


class SyslogReorderEdgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.repository = SqliteRepository(
            Path(self._temporary_directory.name) / "syslog-edge.sqlite3"
        )
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog-edge",
                owner="operator",
                timezone="UTC",
            )
        )
        self.service = SyslogIngestService(
            self.project_id,
            SyslogParser(
                SyslogParserProfile(
                    timezone_name="UTC-fixed",
                    timezone_offset_minutes=0,
                )
            ),
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: _NOW_NS,
        )

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def test_reordered_source_timestamp_records_exact_raw_span(self) -> None:
        newer = b"<34>1 2026-07-31T10:00:02Z router app 7 event - newer"
        older = b"<34>1 2026-07-31T10:00:01Z router app 7 event - older"

        first = self.service.ingest_datagram(
            newer,
            source_host="192.0.2.10",
            source_port=514,
        )
        second = self.service.ingest_datagram(
            older,
            source_host="192.0.2.10",
            source_port=514,
        )
        issue = next(
            item for item in second.event.issues if item.code == "SOURCE_TIMESTAMP_REORDERED"
        )

        self.assertFalse(
            any(item.code == "SOURCE_TIMESTAMP_REORDERED" for item in first.event.issues)
        )
        self.assertEqual(older[issue.offset : issue.offset + issue.length], b"2026-07-31T10:00:01Z")
        self.assertEqual(second.event.raw, older)

        stored = self.repository.list_observations(self.project_id, protocol="syslog")
        payload = json.loads(stored[1].payload_json)
        self.assertEqual(base64.b64decode(payload["raw_base64"]), older)
        self.assertEqual(payload["raw_sha256"], hashlib.sha256(older).hexdigest())
        self.assertIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item["code"] for item in payload["issues"]},
        )

    def test_reorder_state_is_scoped_by_source_host_hostname_and_app(self) -> None:
        newer = b"<34>1 2026-07-31T10:00:02Z router app 7 event - newer"
        older_other_app = b"<34>1 2026-07-31T10:00:01Z router other 7 event - older"
        older_other_source = b"<34>1 2026-07-31T10:00:01Z router app 7 event - older"

        self.service.ingest_datagram(newer, source_host="192.0.2.10", source_port=514)
        app_result = self.service.ingest_datagram(
            older_other_app,
            source_host="192.0.2.10",
            source_port=514,
        )
        source_result = self.service.ingest_datagram(
            older_other_source,
            source_host="192.0.2.11",
            source_port=514,
        )

        self.assertNotIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item.code for item in app_result.event.issues},
        )
        self.assertNotIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item.code for item in source_result.event.issues},
        )

    def test_reorder_does_not_move_high_watermark_backwards(self) -> None:
        messages = (
            b"<34>1 2026-07-31T10:00:03Z router app 7 event - 3",
            b"<34>1 2026-07-31T10:00:01Z router app 7 event - 1",
            b"<34>1 2026-07-31T10:00:02Z router app 7 event - 2",
        )

        results = [
            self.service.ingest_datagram(
                raw,
                source_host="192.0.2.10",
                source_port=514,
            )
            for raw in messages
        ]

        self.assertNotIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item.code for item in results[0].event.issues},
        )
        self.assertIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item.code for item in results[1].event.issues},
        )
        self.assertIn(
            "SOURCE_TIMESTAMP_REORDERED",
            {item.code for item in results[2].event.issues},
        )

    def test_profile_binds_edge_sources_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/syslog/parser.py",
            "src/netverify/syslog/ingest.py",
            "tests/test_syslog_edge.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
