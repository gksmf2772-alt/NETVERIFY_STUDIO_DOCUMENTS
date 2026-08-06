from __future__ import annotations

import asyncio
import ipaddress
import struct
import unittest

from netverify.flow import (
    NetFlowV9Collector,
    NetFlowV9Processor,
    NetFlowV9ProcessorLimits,
    NetFlowV9QuarantineAction,
    NetFlowV9QuarantineLimits,
    NetFlowV9SequenceClassification,
    NetFlowV9SequenceLedger,
    NetFlowV9TemplateKind,
    NetFlowV9TemplateReason,
)

HEADER = struct.Struct("!HHIIII")
FLOWSET_HEADER = struct.Struct("!HH")


def flowset(flowset_id: int, body: bytes) -> bytes:
    padding = b"\x00" * ((-(FLOWSET_HEADER.size + len(body))) % 4)
    payload = body + padding
    return FLOWSET_HEADER.pack(flowset_id, FLOWSET_HEADER.size + len(payload)) + payload


def packet(
    sequence: int,
    sys_uptime_ms: int,
    *flowsets: bytes,
    source_id: int = 77,
) -> bytes:
    return HEADER.pack(
        9, len(flowsets), sys_uptime_ms, 1_700_000_000, sequence, source_id
    ) + b"".join(flowsets)


def data_template(template_id: int = 256) -> bytes:
    # source IPv4, packets, unknown private field: every field retains exact raw bytes.
    body = struct.pack("!HHHHHHHH", template_id, 3, 8, 4, 2, 4, 40_000, 4)
    return flowset(0, body)


def options_template(template_id: int = 256) -> bytes:
    # One 4-byte System scope and one 4-byte sampling interval option.
    body = struct.pack("!HHHHHHH", template_id, 4, 4, 1, 4, 34, 4)
    return flowset(1, body)


def data_record(template_id: int = 256, *, source: str = "10.0.0.1") -> bytes:
    body = ipaddress.IPv4Address(source).packed + (7).to_bytes(4, "big") + b"\xde\xad\xbe\xef"
    return flowset(template_id, body)


class FlowV9Tests(unittest.IsolatedAsyncioTestCase):
    async def test_template_quarantine_redefinition_isolation_reboot_and_udp(self) -> None:
        processor = NetFlowV9Processor(
            limits=NetFlowV9ProcessorLimits(
                quarantine=NetFlowV9QuarantineLimits(
                    max_bytes=4_096,
                    max_datagrams=8,
                    max_data_flowsets=8,
                    ttl_seconds=30,
                )
            )
        )
        collector = await NetFlowV9Collector.start("v9-listener", processor=processor)
        loop = asyncio.get_running_loop()
        sender_one, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=collector.local_address,
        )
        sender_two, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=collector.local_address,
        )
        try:
            # Data before template is quarantined without guessing record boundaries.
            sender_one.sendto(packet(100, 100_000, data_record()))
            missing = await collector.receive()
            self.assertFalse(missing.data_sets)
            self.assertEqual(
                missing.sequence.classification, NetFlowV9SequenceClassification.INITIAL
            )
            self.assertEqual(
                missing.quarantine_events[0].action,
                NetFlowV9QuarantineAction.QUARANTINED,
            )

            # A late template decodes forensics but permanently preserves ORDER_VIOLATION.
            sender_one.sendto(packet(101, 101_000, data_template()))
            installed = await collector.receive()
            self.assertEqual(
                installed.sequence.classification, NetFlowV9SequenceClassification.CONTIGUOUS
            )
            self.assertEqual(installed.template_events[0].reason, NetFlowV9TemplateReason.NEW)
            self.assertTrue(installed.data_sets[0].order_violation)
            late_record = installed.data_sets[0].records[0]
            self.assertEqual(late_record.fields[0].value, "10.0.0.1")
            self.assertEqual(late_record.fields[1].value, 7)
            self.assertIsNone(late_record.fields[2].name)
            self.assertEqual(late_record.fields[2].raw, b"\xde\xad\xbe\xef")
            self.assertEqual(
                installed.quarantine_events[0].action,
                NetFlowV9QuarantineAction.LATE_DECODED,
            )

            # Same definition creates an explicit refresh generation.
            sender_one.sendto(packet(102, 102_000, data_template()))
            refreshed = await collector.receive()
            self.assertEqual(refreshed.template_events[0].reason, NetFlowV9TemplateReason.REFRESH)
            self.assertEqual(refreshed.template_events[0].generation, 2)

            # Same template ID changing data->options replaces the old generation.
            options_data = flowset(256, (42).to_bytes(4, "big") + (100).to_bytes(4, "big"))
            sender_one.sendto(packet(103, 103_000, options_template(), options_data))
            redefined = await collector.receive()
            self.assertEqual(
                redefined.template_events[0].reason,
                NetFlowV9TemplateReason.KIND_REDEFINITION,
            )
            self.assertEqual(redefined.data_sets[0].template_kind, NetFlowV9TemplateKind.OPTIONS)
            self.assertTrue(redefined.data_sets[0].records[0].fields[0].specifier.scope)
            self.assertEqual(redefined.data_sets[0].records[0].fields[0].name, "SYSTEM")
            self.assertEqual(redefined.data_sets[0].records[0].fields[1].value, 100)

            # A second UDP source port cannot reuse the first exporter's template cache.
            sender_two.sendto(packet(500, 200_000, data_record()))
            isolated = await collector.receive()
            self.assertFalse(isolated.data_sets)
            self.assertEqual(
                isolated.sequence.classification, NetFlowV9SequenceClassification.INITIAL
            )
            self.assertNotEqual(
                isolated.exporter.exporter_source_port_or_session,
                redefined.exporter.exporter_source_port_or_session,
            )

            # Pre-reboot quarantine must not be decoded by a post-reboot template.
            sender_one.sendto(packet(104, 104_000, data_record(300)))
            old_quarantine = await collector.receive()
            self.assertFalse(old_quarantine.data_sets)

            sender_one.sendto(packet(0, 1, data_template(300)))
            rebooted = await collector.receive()
            self.assertEqual(
                rebooted.sequence.classification, NetFlowV9SequenceClassification.RESET
            )
            self.assertIn(
                NetFlowV9TemplateReason.EXPORTER_REBOOT,
                [event.reason for event in rebooted.template_events],
            )
            self.assertFalse(rebooted.data_sets)
            self.assertIn(
                "EXPORTER_REBOOT",
                [event.reason for event in rebooted.quarantine_events],
            )

            # The prior options definition was also expired by the reboot.
            sender_one.sendto(packet(1, 2, options_data))
            stale_generation = await collector.receive()
            self.assertEqual(
                stale_generation.sequence.classification, NetFlowV9SequenceClassification.CONTIGUOUS
            )
            self.assertFalse(stale_generation.data_sets)

            self.assertEqual(collector.stats.parse_errors, 0)
            self.assertEqual(collector.stats.packets_processed, 8)
        finally:
            sender_one.close()
            sender_two.close()
            await collector.close()

        # v9 wrap is packet-based and remains independent from the UDP streams above.
        scope = missing.exporter
        ledger = NetFlowV9SequenceLedger()
        ledger.observe(scope, sequence=0xFFFFFFFF, sys_uptime_ms=10)
        wrapped = ledger.observe(scope, sequence=0, sys_uptime_ms=11)
        self.assertEqual(wrapped.classification, NetFlowV9SequenceClassification.WRAP)


if __name__ == "__main__":
    unittest.main()
