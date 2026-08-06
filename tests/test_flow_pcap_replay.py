from __future__ import annotations

import hashlib
import ipaddress
import struct
import unittest

from netverify.flow import (
    FlowFixturePlan,
    FlowGenerator,
    FlowWireProtocol,
    NetFlowV5Parser,
    PcapNgError,
    PcapNgOfflineReplay,
    PcapNormalizedFlowRecord,
    PcapPacketDisposition,
)


def block(block_type: int, body: bytes) -> bytes:
    if len(body) % 4:
        raise AssertionError("test block body must be aligned")
    total = 12 + len(body)
    return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)


def option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * ((-len(value)) % 4)


def section_header() -> bytes:
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def interface_description(link_type: int = 1) -> bytes:
    options = option(2, b"flow-test") + option(9, b"\x06") + struct.pack("<HH", 0, 0)
    return block(1, struct.pack("<HHI", link_type, 0, 65_535) + options)


def enhanced_packet(packet: bytes, timestamp_raw: int) -> bytes:
    padded = packet + b"\x00" * ((-len(packet)) % 4)
    body = (
        struct.pack(
            "<IIIII",
            0,
            timestamp_raw >> 32,
            timestamp_raw & 0xFFFFFFFF,
            len(packet),
            len(packet),
        )
        + padded
        + struct.pack("<HH", 0, 0)
    )
    return block(6, body)


def ethernet_ipv4_udp(payload: bytes, *, source_port: int, destination_port: int) -> bytes:
    source = ipaddress.IPv4Address("198.51.100.1").packed
    destination = ipaddress.IPv4Address("192.0.2.10").packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0) + payload
    total_length = 20 + len(udp)
    ipv4 = (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_length,
            1,
            0,
            64,
            17,
            0,
            source,
            destination,
        )
        + udp
    )
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ipv4


def pcapng(packets: list[bytes], *, link_type: int = 1) -> bytes:
    return (
        section_header()
        + interface_description(link_type)
        + b"".join(
            enhanced_packet(packet, 1_000_000 + index * 1_000)
            for index, packet in enumerate(packets)
        )
    )


class FlowPcapReplayTests(unittest.TestCase):
    def test_bounded_offline_reference_decode_and_comparison(self) -> None:
        generator = FlowGenerator()
        generated_v5 = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.NETFLOW_V5,
                seed=55,
                data_record_counts=(1, 7),
                initial_sequence=100,
            )
        )
        v5_frames = [
            ethernet_ipv4_udp(unit.raw, source_port=9_999, destination_port=2_055)
            for unit in generated_v5.units
        ]
        offline = PcapNgOfflineReplay()
        result = offline.ingest_bytes(pcapng(v5_frames))
        self.assertEqual(result.transmitted_packet_count, 0)
        self.assertEqual(result.interfaces[0].name, "flow-test")
        self.assertEqual(result.packets[0].timestamp_ns, 1_000_000_000)
        self.assertEqual(
            result.packets[0].raw_packet_sha256, hashlib.sha256(v5_frames[0]).hexdigest()
        )
        self.assertEqual(len(result.normalized_records), 8)
        self.assertTrue(
            all(
                item.disposition is PcapPacketDisposition.FLOW_DECODED
                for item in result.packet_results
            )
        )

        # Product v5 normalization is compared with the independent offline reference decoder.
        parser = NetFlowV5Parser()
        actual: list[PcapNormalizedFlowRecord] = []
        for packet_index, unit in enumerate(generated_v5.units):
            decoded = parser.parse(unit.raw)
            for record_index, record in enumerate(decoded.records):
                actual.append(
                    PcapNormalizedFlowRecord(
                        "NETFLOW_V5",
                        packet_index,
                        record_index,
                        result.packets[packet_index].timestamp_ns,
                        "198.51.100.1",
                        9_999,
                        "192.0.2.10",
                        2_055,
                        (decoded.header.engine_type << 8) | decoded.header.engine_id,
                        None,
                        None,
                        decoded.header.flow_sequence,
                        record.source_address,
                        record.destination_address,
                        record.source_port,
                        record.destination_port,
                        record.protocol,
                        record.packet_count,
                        record.octet_count,
                        decoded.header.sampling_interval,
                        record.start_time_ns,
                        record.end_time_ns,
                        (),
                        hashlib.sha256(record.raw).hexdigest(),
                    )
                )
        comparison = offline.compare_normalized(tuple(actual), result)
        self.assertTrue(comparison.matches)
        self.assertEqual(comparison.expected_sha256, comparison.actual_sha256)

        # The same independent decoder tracks v9 and IPFIX templates without collector imports.
        generated_v9 = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.NETFLOW_V9,
                seed=56,
                data_record_counts=(1,),
                include_options=True,
            )
        )
        generated_ipfix = generator.generate(
            FlowFixturePlan(
                protocol=FlowWireProtocol.IPFIX,
                seed=57,
                data_record_counts=(1,),
                include_options=True,
            )
        )
        mixed_frames = [
            *(
                ethernet_ipv4_udp(unit.raw, source_port=20_555, destination_port=2_055)
                for unit in generated_v9.units
            ),
            *(
                ethernet_ipv4_udp(unit.raw, source_port=4_739, destination_port=4_739)
                for unit in generated_ipfix.units
            ),
        ]
        mixed = offline.ingest_bytes(pcapng(mixed_frames))
        self.assertEqual(
            {record.wire_protocol for record in mixed.normalized_records},
            {"NETFLOW_V9", "IPFIX"},
        )
        self.assertEqual(len(mixed.normalized_records), 4)

        # Structural corruption and unsupported link types fail before any replay result exists.
        unsupported = pcapng([], link_type=147)
        with self.assertRaises(PcapNgError) as link_error:
            offline.ingest_bytes(unsupported)
        self.assertEqual(link_error.exception.code, "PCAPNG_LINK_TYPE_UNSUPPORTED")
        malformed = bytearray(pcapng(v5_frames[:1]))
        malformed[-1] ^= 0x01
        with self.assertRaises(PcapNgError) as block_error:
            offline.ingest_bytes(malformed)
        self.assertEqual(block_error.exception.code, "PCAPNG_BLOCK_LENGTH_MISMATCH")


if __name__ == "__main__":
    unittest.main()
