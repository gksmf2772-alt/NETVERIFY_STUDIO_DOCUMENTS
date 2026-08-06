from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    SyslogFraming,
    SyslogFramingError,
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogStreamDecoder,
    SyslogTcpCollector,
    SyslogTcpProfile,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "syslog-tcp-profile.json"
_NOW_NS = 1_783_542_700_000_000_000


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_300_200_000 + sequence,
            random_bits=sequence,
        )


class SyslogStreamDecoderTests(unittest.TestCase):
    def test_octet_counting_accepts_arbitrary_split_multi_frame_and_embedded_lf(self) -> None:
        decoder = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.OCTET_COUNTING))
        first = b"<13>1 - host app - - - one\ninside"
        second = b"<13>1 - host app - - - two"
        wire = str(len(first)).encode() + b" " + first + str(len(second)).encode() + b" " + second

        frames = (
            decoder.feed(wire[:1])
            + decoder.feed(wire[1:7])
            + decoder.feed(wire[7:-3])
            + decoder.feed(wire[-3:])
        )
        decoder.end_of_stream()

        self.assertEqual(frames, (first, second))

    def test_non_transparent_accepts_split_and_multiple_frames(self) -> None:
        decoder = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.NON_TRANSPARENT))

        frames = (
            decoder.feed(b"<13>first")
            + decoder.feed(b"\n<14>second\n<15>")
            + decoder.feed(b"third\n")
        )
        decoder.end_of_stream()

        self.assertEqual(frames, (b"<13>first", b"<14>second", b"<15>third"))

    def test_auto_bounded_selects_only_after_first_complete_frame(self) -> None:
        octet = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.AUTO_BOUNDED))
        line = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.AUTO_BOUNDED))

        self.assertEqual(octet.feed(b"4 te"), ())
        self.assertIsNone(octet.effective_framing)
        self.assertEqual(octet.feed(b"st"), (b"test",))
        self.assertEqual(octet.effective_framing, SyslogFraming.OCTET_COUNTING)
        self.assertEqual(line.feed(b"<13>message"), ())
        self.assertIsNone(line.effective_framing)
        self.assertEqual(line.feed(b"\n"), (b"<13>message",))
        self.assertEqual(line.effective_framing, SyslogFraming.NON_TRANSPARENT)

    def test_auto_bounded_rejects_ambiguous_first_frame(self) -> None:
        decoder = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.AUTO_BOUNDED))

        with self.assertRaises(SyslogFramingError) as caught:
            decoder.feed(b"5 hello\n")

        self.assertEqual(caught.exception.code, "SYSLOG_AUTO_FRAMING_AMBIGUOUS")

    def test_oversized_length_and_truncated_eof_fail_connection(self) -> None:
        oversized = SyslogStreamDecoder(
            SyslogTcpProfile(
                SyslogFraming.OCTET_COUNTING,
                max_frame_bytes=16,
            )
        )
        truncated = SyslogStreamDecoder(SyslogTcpProfile(SyslogFraming.OCTET_COUNTING))

        with self.assertRaises(SyslogFramingError) as too_large:
            oversized.feed(b"17 ")
        truncated.feed(b"10 short")
        with self.assertRaises(SyslogFramingError) as ended:
            truncated.end_of_stream()

        self.assertEqual(too_large.exception.code, "SYSLOG_FRAME_TOO_LARGE")
        self.assertEqual(ended.exception.code, "SYSLOG_FRAME_TRUNCATED")

    def test_profile_hash_changes_with_framing_or_bound(self) -> None:
        octet = SyslogTcpProfile(SyslogFraming.OCTET_COUNTING)
        line = SyslogTcpProfile(SyslogFraming.NON_TRANSPARENT)
        smaller = SyslogTcpProfile(
            SyslogFraming.OCTET_COUNTING,
            max_frame_bytes=4096,
        )

        self.assertNotEqual(octet.profile_sha256, line.profile_sha256)
        self.assertNotEqual(octet.profile_sha256, smaller.profile_sha256)


class SyslogTcpCollectorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.repository = SqliteRepository(
            Path(self._temporary_directory.name) / "syslog-tcp.sqlite3"
        )
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog-tcp",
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
        self.profile = SyslogTcpProfile(
            SyslogFraming.OCTET_COUNTING,
            max_frame_bytes=128,
            read_chunk_bytes=5,
        )
        self.collector = await SyslogTcpCollector.start(
            self.service,
            self.profile,
        )

    async def asyncTearDown(self) -> None:
        await self.collector.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    async def test_real_tcp_split_prefix_body_and_multi_frame_are_stored(self) -> None:
        first = b"<13>1 - host app - - - first"
        second = b"<14>1 - host app - - - second"
        first_wire = str(len(first)).encode() + b" " + first
        second_wire = str(len(second)).encode() + b" " + second
        _, writer = await asyncio.open_connection(*self.collector.local_address)
        try:
            writer.write(first_wire[:1])
            await writer.drain()
            writer.write(first_wire[1:9])
            await writer.drain()
            writer.write(first_wire[9:] + second_wire)
            await writer.drain()
            first_result = await self.collector.receive()
            second_result = await self.collector.receive()
        finally:
            writer.close()
            await writer.wait_closed()

        self.assertEqual(first_result.event.message, "first")
        self.assertEqual(second_result.event.message, "second")
        stored = self.repository.list_observations(
            self.project_id,
            protocol="syslog",
        )
        payload = json.loads(stored[0].payload_json)
        self.assertEqual(payload["transport"], "tcp")
        self.assertEqual(payload["framing"], "octet-counting")
        self.assertEqual(
            payload["transport_context"]["profile_sha256"],
            self.profile.profile_sha256,
        )
        self.assertEqual(self.collector.stats.frames_received, 2)
        self.assertEqual(self.collector.stats.observations_stored, 2)

    async def test_framing_error_isolates_only_bad_connection(self) -> None:
        _, bad_writer = await asyncio.open_connection(*self.collector.local_address)
        bad_writer.write(b"129 ")
        await bad_writer.drain()
        bad_writer.close()
        await bad_writer.wait_closed()
        for _ in range(3):
            await asyncio.sleep(0)

        message = b"<13>1 - host app - - - recovered"
        _, good_writer = await asyncio.open_connection(*self.collector.local_address)
        good_writer.write(str(len(message)).encode() + b" " + message)
        await good_writer.drain()
        result = await self.collector.receive()
        good_writer.close()
        await good_writer.wait_closed()

        self.assertEqual(result.event.message, "recovered")
        self.assertEqual(self.collector.stats.connections_failed, 1)
        self.assertEqual(
            self.collector.last_framing_error.code,
            "SYSLOG_FRAME_TOO_LARGE",
        )
        self.assertEqual(self.collector.stats.observations_stored, 1)

    async def test_non_loopback_bind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            await SyslogTcpCollector.start(
                self.service,
                self.profile,
                host="0.0.0.0",
            )

    def test_profile_binds_tcp_sources_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/syslog/framing.py",
            "src/netverify/syslog/tcp.py",
            "src/netverify/syslog/ingest.py",
            "src/netverify/syslog/__init__.py",
            "tests/test_syslog_tcp.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
