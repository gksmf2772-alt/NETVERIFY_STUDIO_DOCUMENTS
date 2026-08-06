from __future__ import annotations

import unittest

from netverify.flow import (
    FlowDestination,
    FlowFixtureKind,
    FlowFixturePlan,
    FlowGenerator,
    FlowGeneratorError,
    FlowGeneratorPolicy,
    FlowReplayMode,
    FlowReplayPolicy,
    FlowReplaySchedule,
    FlowSequenceUnit,
    FlowWireProtocol,
    IpfixProcessor,
    NetFlowV5Collector,
    NetFlowV5SequenceClassification,
    NetFlowV9Processor,
    NetFlowV9SequenceClassification,
)


class FlowGeneratorTests(unittest.IsolatedAsyncioTestCase):
    async def test_deterministic_protocol_ledgers_and_bounded_loopback_replay(self) -> None:
        generator = FlowGenerator()
        v5_plan = FlowFixturePlan(
            protocol=FlowWireProtocol.NETFLOW_V5,
            seed=1234,
            data_record_counts=(1, 7, 30),
            initial_sequence=100,
            inter_unit_interval_ns=1_000_000,
        )
        v5 = generator.generate(v5_plan)
        self.assertEqual(v5, generator.generate(v5_plan))
        self.assertEqual([unit.sequence for unit in v5.units], [100, 101, 108])
        self.assertEqual(v5.ledger.datagram_count, 3)
        self.assertEqual(v5.ledger.data_record_count, 38)
        self.assertTrue(
            all(unit.sequence_unit is FlowSequenceUnit.PRECEDING_FLOW_RECORDS for unit in v5.units)
        )

        collector = await NetFlowV5Collector.start("generator-v5")
        destination = FlowDestination(*collector.local_address)
        replay_policy = FlowReplayPolicy(
            allowed_destination_cidrs=("127.0.0.0/8",),
            max_wire_units=10,
            max_data_records=100,
            max_wire_bytes=100_000,
            max_rate_per_second=2_000,
            max_duration_seconds=1,
        )
        try:
            replay = await generator.replay(
                v5,
                destination,
                policy=replay_policy,
                schedule=FlowReplaySchedule(
                    FlowReplayMode.FIXED_RATE,
                    fixed_rate_per_second=1_000,
                ),
            )
            events = [await collector.receive() for _ in range(3)]
            self.assertEqual(replay.sent_data_records, 38)
            self.assertEqual(
                [event.sequence.classification for event in events],
                [
                    NetFlowV5SequenceClassification.INITIAL,
                    NetFlowV5SequenceClassification.CONTIGUOUS,
                    NetFlowV5SequenceClassification.CONTIGUOUS,
                ],
            )
        finally:
            await collector.close()

        # v9 uses one sequence increment per export packet, independent of record count.
        v9 = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.NETFLOW_V9,
                seed=1234,
                data_record_counts=(1, 3),
                include_options=True,
                include_redefinition=True,
                include_reboot=True,
            )
        )
        self.assertEqual(v9.ledger.data_record_count, 6)
        v9_processor = NetFlowV9Processor()
        v9_results = [
            v9_processor.process_datagram(
                unit.raw,
                listener_instance="generator-v9",
                exporter_source_address="127.0.0.1",
                exporter_source_port_or_session=20_555,
                collector_destination_address="127.0.0.1",
                collector_destination_port=20_555,
            )
            for unit in v9.units
        ]
        self.assertTrue(
            all(unit.sequence_unit is FlowSequenceUnit.EXPORT_PACKETS for unit in v9.units)
        )
        self.assertEqual(
            v9_results[-1].sequence.classification, NetFlowV9SequenceClassification.RESET
        )
        self.assertIn(FlowFixtureKind.REDEFINITION, [unit.fixture_kind for unit in v9.units])

        v9_wrap = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.NETFLOW_V9,
                seed=2,
                data_record_counts=(1, 1),
                initial_sequence=0xFFFFFFFE,
            )
        )
        wrap_processor = NetFlowV9Processor()
        wrap_results = [
            wrap_processor.process_datagram(
                unit.raw,
                listener_instance="v9-wrap",
                exporter_source_address="127.0.0.1",
                exporter_source_port_or_session=9,
                collector_destination_address="127.0.0.1",
                collector_destination_port=9,
            )
            for unit in v9_wrap.units
        ]
        self.assertEqual(
            wrap_results[-1].sequence.classification, NetFlowV9SequenceClassification.WRAP
        )

        # IPFIX template-only messages leave sequence unchanged; data advances it by records.
        ipfix_plan = FlowFixturePlan(
            protocol=FlowWireProtocol.IPFIX,
            seed=1234,
            data_record_counts=(1, 3),
            include_options=True,
            include_redefinition=True,
            include_reboot=True,
        )
        ipfix = generator.generate(ipfix_plan)
        self.assertEqual(ipfix, generator.generate(ipfix_plan))
        self.assertEqual(ipfix.ledger.ipfix_message_count, len(ipfix.units))
        self.assertEqual(ipfix.ledger.data_record_count, 6)
        ipfix_processor = IpfixProcessor()
        ipfix_results = [
            ipfix_processor.process_message(
                unit.raw,
                listener_instance="generator-ipfix",
                exporter_source_address="127.0.0.1",
                exporter_source_port_or_session=4_739,
                collector_destination_address="127.0.0.1",
                collector_destination_port=4_739,
            )
            for unit in ipfix.units
        ]
        self.assertEqual(ipfix.units[0].sequence, ipfix.units[1].sequence)
        self.assertEqual(ipfix.units[2].sequence, ipfix.units[1].sequence + 1)
        self.assertTrue(
            all(
                unit.sequence_unit is FlowSequenceUnit.PRECEDING_DATA_RECORDS
                for unit in ipfix.units
            )
        )
        self.assertEqual(ipfix_results[-1].sequence.classification.value, "RESET")

        ipfix_wrap = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.IPFIX,
                seed=3,
                data_record_counts=(2, 1),
                initial_sequence=0xFFFFFFFE,
            )
        )
        ipfix_wrap_processor = IpfixProcessor()
        ipfix_wrap_results = [
            ipfix_wrap_processor.process_message(
                unit.raw,
                listener_instance="ipfix-wrap",
                exporter_source_address="127.0.0.1",
                exporter_source_port_or_session=10,
                collector_destination_address="127.0.0.1",
                collector_destination_port=10,
            )
            for unit in ipfix_wrap.units
        ]
        self.assertEqual(ipfix_wrap_results[-1].sequence.classification.value, "WRAP")

        # Reliable redefinition is generated only with explicit withdrawal approval.
        reliable_plan = FlowFixturePlan(
            protocol=FlowWireProtocol.IPFIX,
            seed=1,
            data_record_counts=(1,),
            transport_protocol="TCP",
            include_redefinition=True,
        )
        with self.assertRaises(FlowGeneratorError) as unapproved:
            generator.generate(reliable_plan)
        self.assertEqual(unapproved.exception.code, "FLOW_IPFIX_WITHDRAWAL_NOT_APPROVED")
        approved = FlowGenerator(
            policy=FlowGeneratorPolicy(approved_ipfix_withdrawal_transports=frozenset({"TCP"}))
        ).generate(reliable_plan)
        self.assertIn(FlowFixtureKind.WITHDRAWAL, [unit.fixture_kind for unit in approved.units])

        # Destination policy fails before any network operation.
        with self.assertRaises(FlowGeneratorError) as denied:
            await generator.replay(
                v5,
                FlowDestination("192.0.2.1", 2_055),
                policy=replay_policy,
                schedule=FlowReplaySchedule(
                    FlowReplayMode.FIXED_RATE,
                    fixed_rate_per_second=1_000,
                ),
            )
        self.assertEqual(denied.exception.code, "FLOW_REPLAY_DESTINATION_DENIED")


if __name__ == "__main__":
    unittest.main()
