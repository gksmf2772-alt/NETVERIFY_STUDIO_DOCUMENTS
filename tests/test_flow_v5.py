from __future__ import annotations

import asyncio
import ipaddress
import struct
import unittest

from netverify.flow import (
    NetFlowV5Collector,
    NetFlowV5Parser,
    NetFlowV5SamplingMode,
    NetFlowV5SequenceClassification,
)

HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")


def make_datagram(sequence: int, count: int, *, sys_uptime: int = 100_000) -> bytes:
    header = HEADER.pack(
        5,
        count,
        sys_uptime,
        1_700_000_000,
        123_456_789,
        sequence,
        1,
        7,
        (1 << 14) | 100,
    )
    records = []
    for index in range(count):
        records.append(
            RECORD.pack(
                int(ipaddress.IPv4Address(f"10.0.0.{index + 1}")),
                int(ipaddress.IPv4Address("192.0.2.10")),
                int(ipaddress.IPv4Address("192.0.2.1")),
                12,
                34,
                10 + index,
                1_000 + index,
                sys_uptime - 5_000,
                sys_uptime - 1_000,
                10_000 + index,
                443,
                0xA5,
                0x12,
                6,
                16,
                64_500,
                64_501,
                24,
                24,
                0xBEEF,
            )
        )
    return header + b"".join(records)


class FlowV5Tests(unittest.IsolatedAsyncioTestCase):
    async def test_bounded_parser_and_udp_record_sequence_contract(self) -> None:
        parser = NetFlowV5Parser()
        raw = make_datagram(100, 1)
        packet = parser.parse(raw)
        self.assertEqual(packet.raw, raw)
        self.assertEqual(packet.header.sampling_mode, NetFlowV5SamplingMode.DETERMINISTIC)
        self.assertEqual(packet.header.sampling_interval, 100)
        record = packet.records[0]
        self.assertEqual((record.input_interface, record.output_interface), (12, 34))
        self.assertEqual((record.packet_count, record.octet_count), (10, 1_000))
        self.assertEqual(record.end_time_ns - record.start_time_ns, 4_000_000_000)
        self.assertEqual((record.padding_one, record.padding_two), (0xA5, 0xBEEF))
        self.assertEqual(record.raw, raw[HEADER.size :])

        collector = await NetFlowV5Collector.start("flow-v5-test")
        loop = asyncio.get_running_loop()
        sender, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=collector.local_address,
        )
        try:
            for sequence, count in ((100, 1), (101, 7), (108, 30)):
                sender.sendto(make_datagram(sequence, count))
            events = [await collector.receive() for _ in range(3)]
            self.assertEqual(
                [event.sequence.classification for event in events],
                [
                    NetFlowV5SequenceClassification.INITIAL,
                    NetFlowV5SequenceClassification.CONTIGUOUS,
                    NetFlowV5SequenceClassification.CONTIGUOUS,
                ],
            )
            self.assertEqual(events[2].sequence.expected_sequence, 108)
            self.assertEqual(collector.stats.records_decoded, 38)
        finally:
            sender.close()
            await collector.close()

        # A separate stream demonstrates uint32 wrap and reset classification.
        wrap = await NetFlowV5Collector.start("flow-v5-wrap")
        sender, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=wrap.local_address,
        )
        try:
            sender.sendto(make_datagram(0xFFFFFFF0, 30))
            sender.sendto(make_datagram(14, 1))
            sender.sendto(make_datagram(0, 1))
            wrap_events = [await wrap.receive() for _ in range(3)]
            self.assertEqual(
                [event.sequence.classification for event in wrap_events],
                [
                    NetFlowV5SequenceClassification.INITIAL,
                    NetFlowV5SequenceClassification.WRAP,
                    NetFlowV5SequenceClassification.RESET,
                ],
            )
        finally:
            sender.close()
            await wrap.close()


if __name__ == "__main__":
    unittest.main()
