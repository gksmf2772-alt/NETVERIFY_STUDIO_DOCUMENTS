from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.security import (
    ArtifactAad,
    ArtifactClassification,
    NonceReservation,
    encrypt_secret_artifact,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7
from netverify.syslog import (
    AuthorizedExactWireReplay,
    ExactWireReplayApproval,
    SemanticReplaySource,
    SyslogDestination,
    SyslogFraming,
    SyslogGenerator,
    SyslogGeneratorError,
    SyslogGeneratorPlan,
    SyslogGeneratorPolicy,
    SyslogGeneratorTransport,
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogReplayMode,
    SyslogTcpCollector,
    SyslogTcpProfile,
    SyslogUdpCollector,
    authorize_exact_wire_replay,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "syslog-generator-profile.json"
_NOW_NS = 1_783_542_900_000_000_000


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_300_400_000 + sequence,
            random_bits=sequence,
        )


async def _no_sleep(delay: float) -> None:
    if delay < 0:
        raise AssertionError("negative generator delay")


class SyslogGeneratorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.repository = SqliteRepository(
            Path(self._temporary_directory.name) / "syslog-generator.sqlite3"
        )
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="syslog-generator",
                owner="operator",
                timezone="UTC",
            )
        )
        self.parser = SyslogParser(
            SyslogParserProfile(
                timezone_name="UTC-fixed",
                timezone_offset_minutes=0,
            )
        )
        self.service = SyslogIngestService(
            self.project_id,
            self.parser,
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: _NOW_NS,
        )
        self.udp_collector = await SyslogUdpCollector.start(self.service)
        self.generator = SyslogGenerator(
            clock_ns=lambda: _NOW_NS,
            sleep=_no_sleep,
        )

    async def asyncTearDown(self) -> None:
        await self.udp_collector.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _destination(
        self,
        transport: SyslogGeneratorTransport = SyslogGeneratorTransport.UDP,
        *,
        port: int | None = None,
    ) -> SyslogDestination:
        return SyslogDestination(
            transport,
            "127.0.0.1",
            port or self.udp_collector.local_address[1],
        )

    def _policy(
        self,
        *destinations: SyslogDestination,
        expires_at_ns: int = _NOW_NS + 1_000_000_000,
    ) -> SyslogGeneratorPolicy:
        return SyslogGeneratorPolicy(
            policy_id="policy-local-generator",
            allowed_destinations=destinations or (self._destination(),),
            allowed_source_hosts=("127.0.0.1",),
            max_count=10,
            max_rate_per_second=10000,
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=expires_at_ns,
        )

    def _plan(
        self,
        *,
        destination: SyslogDestination | None = None,
        replay_mode: SyslogReplayMode = SyslogReplayMode.GENERATE,
        count: int = 3,
        framing: SyslogFraming = SyslogFraming.OCTET_COUNTING,
        malformed_fixture: str | None = None,
        malformed_every: int | None = None,
    ) -> SyslogGeneratorPlan:
        return SyslogGeneratorPlan(
            seed=20260731,
            destination=destination or self._destination(),
            source_host="127.0.0.1",
            source_port=0,
            count=count,
            rate_per_second=10000,
            replay_mode=replay_mode,
            forwarding_loop_marker="loop-local-a",
            framing=framing,
            malformed_fixture=malformed_fixture,
            malformed_every=malformed_every,
        )

    async def test_same_seed_reproduces_sequence_ledger_and_semantic_messages(self) -> None:
        plan = self._plan()
        policy = self._policy()

        first = await self.generator.execute(plan, policy)
        first_events = [await self.udp_collector.receive() for _ in range(plan.count)]
        second = await self.generator.execute(plan, policy)
        second_events = [await self.udp_collector.receive() for _ in range(plan.count)]

        self.assertEqual(
            tuple(item.raw_sha256 for item in first.ledger),
            tuple(item.raw_sha256 for item in second.ledger),
        )
        self.assertEqual(
            tuple(item.event.raw for item in first_events),
            tuple(item.event.raw for item in second_events),
        )
        self.assertEqual(
            tuple(item.sequence for item in first.ledger),
            (1, 2, 3),
        )
        self.assertTrue(all(item.forwarding_loop_marker == "loop-local-a" for item in first.ledger))

    async def test_malformed_fixture_is_deterministic_and_does_not_stop_next_message(self) -> None:
        plan = self._plan(
            malformed_fixture="invalid-utf8",
            malformed_every=2,
        )

        result = await self.generator.execute(plan, self._policy())
        events = [await self.udp_collector.receive() for _ in range(3)]

        self.assertIsNone(result.ledger[0].malformed_fixture)
        self.assertEqual(result.ledger[1].malformed_fixture, "invalid-utf8")
        self.assertIn(
            "INVALID_UTF8",
            {issue.code for issue in events[1].event.issues},
        )
        self.assertEqual(events[2].event.format, "RFC5424")

    async def test_semantic_replay_is_new_wire_and_never_claims_exact(self) -> None:
        original = self.parser.parse(
            b"<13>1 - source oldapp 7 oldmsg - redacted body",
            event_id=self.ids(),
            received_at_ns=_NOW_NS,
            source_host="192.0.2.10",
            source_port=514,
        )
        source = SemanticReplaySource.from_event(
            original,
            source_was_redacted=True,
        )
        plan = self._plan(
            replay_mode=SyslogReplayMode.SEMANTIC_REGENERATE,
            count=1,
        )

        result = await self.generator.execute(
            plan,
            self._policy(),
            semantic_source=source,
        )
        received = await self.udp_collector.receive()

        self.assertNotEqual(received.event.raw, original.raw)
        self.assertIn(b'loop="loop-local-a"', received.event.raw)
        self.assertIn(b'redacted="true"', received.event.raw)
        self.assertFalse(result.ledger[0].original_wire_replayed)
        self.assertEqual(result.ledger[0].replay_mode, "semantic-regenerate")

    async def test_exact_wire_requires_current_approval_bound_to_encrypted_source(self) -> None:
        raw = b'<13>1 - source app 7 event [netverify@55555 loop="loop-local-a"] exact body'
        data_key = b"k" * 32
        aad = ArtifactAad(
            project_id=self.project_id,
            artifact_id="artifact-exact-wire",
            schema_version="syslog-wire/v1",
            classification=ArtifactClassification.SECRET_BEARING,
            provenance_hash="1" * 64,
            key_reference="key-local",
        )
        envelope = encrypt_secret_artifact(
            raw,
            data_key=data_key,
            aad=aad,
            nonce_reservation=NonceReservation(
                reservation_id="nonce-local-1",
                nonce=b"n" * 12,
                durable=True,
            ),
        )
        approval = ExactWireReplayApproval(
            approval_id="approval-exact-1",
            artifact_id=aad.artifact_id,
            ciphertext_sha256=envelope.ciphertext_sha256,
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=_NOW_NS + 1_000_000,
        )
        with self.assertRaises(TypeError):
            AuthorizedExactWireReplay(
                approval,
                envelope.ciphertext_sha256,
                raw,
                _authority=object(),
            )
        source = authorize_exact_wire_replay(
            envelope,
            data_key=data_key,
            aad=aad,
            approval=approval,
            now_ns=_NOW_NS,
        )
        plan = self._plan(
            replay_mode=SyslogReplayMode.EXACT_WIRE,
            count=1,
        )

        with self.assertRaises(SyslogGeneratorError) as missing:
            await self.generator.execute(plan, self._policy())
        result = await self.generator.execute(
            plan,
            self._policy(),
            exact_source=source,
        )
        received = await self.udp_collector.receive()

        self.assertEqual(missing.exception.code, "SYSLOG_EXACT_REPLAY_SOURCE_REQUIRED")
        self.assertEqual(received.event.raw, raw)
        self.assertTrue(result.ledger[0].original_wire_replayed)
        self.assertIsNone(result.ledger[0].forwarding_loop_marker)

    async def test_target_rate_count_and_lease_fail_before_socket_send(self) -> None:
        destination = self._destination()
        forbidden = SyslogDestination(
            SyslogGeneratorTransport.UDP,
            "127.0.0.1",
            destination.port + 1 if destination.port < 65535 else destination.port - 1,
        )
        plans = (
            (
                self._plan(destination=forbidden),
                self._policy(destination),
                "SYSLOG_GENERATOR_TARGET_FORBIDDEN",
            ),
            (
                replace(self._plan(), count=11),
                self._policy(destination),
                "SYSLOG_GENERATOR_COUNT_EXCEEDED",
            ),
            (
                replace(self._plan(), rate_per_second=10001),
                self._policy(destination),
                "SYSLOG_GENERATOR_RATE_EXCEEDED",
            ),
        )
        for plan, policy, code in plans:
            with self.assertRaises(SyslogGeneratorError) as caught:
                await self.generator.execute(plan, policy)
            self.assertEqual(caught.exception.code, code)

        expired = self._policy(destination, expires_at_ns=_NOW_NS)
        with self.assertRaises(SyslogGeneratorError) as caught:
            await self.generator.execute(self._plan(), expired)
        self.assertEqual(caught.exception.code, "SYSLOG_GENERATOR_POLICY_EXPIRED")
        self.assertEqual(self.udp_collector.stats.datagrams_received, 0)

    async def test_tcp_generation_uses_explicit_framing_and_same_ledger(self) -> None:
        tcp_collector = await SyslogTcpCollector.start(
            self.service,
            SyslogTcpProfile(SyslogFraming.OCTET_COUNTING),
        )
        try:
            destination = self._destination(
                SyslogGeneratorTransport.TCP,
                port=tcp_collector.local_address[1],
            )
            plan = self._plan(
                destination=destination,
                count=2,
                framing=SyslogFraming.OCTET_COUNTING,
            )

            result = await self.generator.execute(
                plan,
                self._policy(destination),
            )
            events = [await tcp_collector.receive() for _ in range(2)]

            self.assertEqual(result.transport, "tcp")
            self.assertEqual(
                tuple(entry.raw_sha256 for entry in result.ledger),
                tuple(event.event.raw_sha256 for event in events),
            )
            self.assertTrue(all(event.event.format == "RFC5424" for event in events))
        finally:
            await tcp_collector.close()

    def test_profile_binds_generator_sources_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/syslog/generator.py",
            "src/netverify/syslog/framing.py",
            "src/netverify/syslog/udp.py",
            "src/netverify/syslog/tcp.py",
            "src/netverify/syslog/__init__.py",
            "tests/test_syslog_generator.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
