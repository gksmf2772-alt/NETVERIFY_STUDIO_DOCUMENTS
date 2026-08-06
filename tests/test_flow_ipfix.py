from __future__ import annotations

import asyncio
import ipaddress
import struct
import unittest

from netverify.flow import (
    IpfixCollector,
    IpfixError,
    IpfixProcessor,
    IpfixQuarantineAction,
    IpfixSequenceClassification,
    IpfixTemplateReason,
    IpfixTransportPolicy,
)

HEADER = struct.Struct("!HHIII")
SET_HEADER = struct.Struct("!HH")
PEN = 32_473


def ipfix_set(set_id: int, body: bytes) -> bytes:
    padding = b"\x00" * ((-(SET_HEADER.size + len(body))) % 4)
    payload = body + padding
    return SET_HEADER.pack(set_id, SET_HEADER.size + len(payload)) + payload


def message(sequence: int, *sets: bytes, domain: int = 100) -> bytes:
    length = HEADER.size + sum(len(item) for item in sets)
    return HEADER.pack(10, length, 1_700_000_000, sequence, domain) + b"".join(sets)


def data_template(template_id: int = 256, *, packet_length: int = 4) -> bytes:
    # IPv4, reduced-size packetDeltaCount, enterprise variable-length IE 100.
    body = (
        struct.pack("!HH", template_id, 3)
        + struct.pack("!HH", 8, 4)
        + struct.pack("!HH", 2, packet_length)
        + struct.pack("!HHI", 0x8000 | 100, 0xFFFF, PEN)
    )
    return ipfix_set(2, body)


def data_set(template_id: int = 256, *, value: bytes = b"abc") -> bytes:
    if len(value) < 255:
        prefix = bytes((len(value),))
    else:
        prefix = b"\xff" + len(value).to_bytes(2, "big")
    body = ipaddress.IPv4Address("10.0.0.1").packed + (7).to_bytes(4, "big") + prefix + value
    return ipfix_set(template_id, body)


def options_template(template_id: int = 300) -> bytes:
    body = (
        struct.pack("!HHH", template_id, 3, 1)
        + struct.pack("!HH", 10, 4)
        + struct.pack("!HH", 34, 2)
        + struct.pack("!HHI", 0x8000 | 101, 0xFFFF, PEN)
    )
    return ipfix_set(3, body)


def options_data(template_id: int = 300) -> bytes:
    value = b"z" * 300
    body = (12).to_bytes(4, "big") + (100).to_bytes(2, "big") + b"\xff\x01\x2c" + value
    return ipfix_set(template_id, body)


def withdrawal(template_id: int = 256) -> bytes:
    return ipfix_set(2, struct.pack("!HH", template_id, 0))


def options_withdrawal(template_id: int = 300) -> bytes:
    return ipfix_set(3, struct.pack("!HH", template_id, 0))


class FlowIpfixTests(unittest.IsolatedAsyncioTestCase):
    async def test_ipfix_variable_enterprise_sequence_quarantine_and_transport_lifecycle(
        self,
    ) -> None:
        collector = await IpfixCollector.start("ipfix-listener")
        loop = asyncio.get_running_loop()
        sender, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=collector.local_address,
        )
        try:
            # Unknown variable-width Data Set is quarantined without record-boundary guessing.
            sender.sendto(message(100, data_set()))
            missing = await collector.receive()
            self.assertIsNone(missing.data_record_count)
            self.assertFalse(missing.data_sets)
            self.assertEqual(missing.quarantine_events[0].action, IpfixQuarantineAction.QUARANTINED)

            # Late template decodes forensic data but does not count it in this
            # template-only message.
            sender.sendto(message(100, data_template()))
            installed = await collector.receive()
            self.assertEqual(
                installed.sequence.classification, IpfixSequenceClassification.UNVERIFIABLE
            )
            self.assertEqual(installed.data_record_count, 0)
            self.assertTrue(installed.data_sets[0].order_violation)
            late = installed.data_sets[0].records[0]
            self.assertEqual(late.fields[0].value, "10.0.0.1")
            self.assertTrue(late.fields[1].specifier.reduced_size)
            self.assertEqual(late.fields[1].value, 7)
            self.assertEqual(late.fields[2].specifier.enterprise_number, PEN)
            self.assertIsNone(late.fields[2].name)
            self.assertEqual(late.fields[2].length_prefix_raw, b"\x03")
            self.assertEqual(late.fields[2].raw, b"abc")

            # Template-only count is zero, so the next sequence remains 100.
            sender.sendto(message(100, data_set(value=b"xyz")))
            data = await collector.receive()
            self.assertEqual(data.sequence.classification, IpfixSequenceClassification.CONTIGUOUS)
            self.assertEqual(data.data_record_count, 1)
            self.assertFalse(data.data_sets[0].order_violation)

            # Options, sampling, long variable encoding and record-count increment are preserved.
            sender.sendto(message(101, options_template(), options_data()))
            options = await collector.receive()
            self.assertEqual(
                options.sequence.classification, IpfixSequenceClassification.CONTIGUOUS
            )
            self.assertEqual(options.data_record_count, 1)
            self.assertEqual(options.data_sets[0].sampling_metadata, (("samplingInterval", 100),))
            option_record = options.data_sets[0].records[0]
            self.assertTrue(option_record.fields[0].specifier.scope)
            self.assertTrue(option_record.fields[1].specifier.reduced_size)
            self.assertEqual(option_record.fields[2].length_prefix_raw, b"\xff\x01\x2c")
            self.assertEqual(len(option_record.fields[2].raw), 300)

            # Same source and Template ID in another observation domain remains isolated.
            sender.sendto(message(0, data_set(), domain=101))
            isolated = await collector.receive()
            self.assertFalse(isolated.data_sets)
            self.assertNotEqual(
                isolated.exporter.observation_domain_id, data.exporter.observation_domain_id
            )
            self.assertEqual(collector.stats.parse_errors, 0)
        finally:
            sender.close()
            await collector.close()

        # UDP never interprets zero-field records as withdrawal.
        udp = IpfixProcessor()
        common = dict(
            listener_instance="direct",
            exporter_source_address="127.0.0.1",
            exporter_source_port_or_session=20_000,
            collector_destination_address="127.0.0.1",
            collector_destination_port=4_739,
        )
        udp.process_message(message(0, data_template()), transport_protocol="UDP", **common)
        with self.assertRaises(IpfixError) as unsupported:
            udp.process_message(message(0, withdrawal()), transport_protocol="UDP", **common)
        self.assertEqual(unsupported.exception.code, "IPFIX_WITHDRAWAL_UNSUPPORTED")
        # Atomic rollback retains the old template after the rejected message.
        retained = udp.process_message(message(0, data_set()), transport_protocol="UDP", **common)
        self.assertEqual(retained.data_record_count, 1)

        # Reliable transport rejects differing redefinition until an approved withdrawal.
        reliable = IpfixProcessor(
            transport_policy=IpfixTransportPolicy(approved_withdrawal_transports=frozenset({"TCP"}))
        )
        tcp_common = dict(common)
        tcp_common["exporter_source_port_or_session"] = "tcp-session-1"
        reliable.process_message(
            message(0, data_template()), transport_protocol="TCP", **tcp_common
        )
        with self.assertRaises(IpfixError) as ambiguous:
            reliable.process_message(
                message(0, data_template(packet_length=8)),
                transport_protocol="TCP",
                **tcp_common,
            )
        self.assertEqual(ambiguous.exception.code, "IPFIX_REDEFINITION_AMBIGUOUS")
        withdrawn = reliable.process_message(
            message(0, withdrawal()), transport_protocol="TCP", **tcp_common
        )
        self.assertEqual(withdrawn.template_events[0].reason, IpfixTemplateReason.WITHDRAWAL)
        replaced = reliable.process_message(
            message(0, data_template(packet_length=8)),
            transport_protocol="TCP",
            **tcp_common,
        )
        self.assertEqual(replaced.template_events[0].generation, 2)
        reliable.process_message(
            message(0, options_template()), transport_protocol="TCP", **tcp_common
        )
        options_withdrawn = reliable.process_message(
            message(0, options_withdrawal()),
            transport_protocol="TCP",
            **tcp_common,
        )
        self.assertEqual(
            options_withdrawn.template_events[0].reason, IpfixTemplateReason.WITHDRAWAL
        )


if __name__ == "__main__":
    unittest.main()
