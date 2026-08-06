from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from netverify.netconf import (
    NETCONF_BASE_1_0,
    NETCONF_EOM,
    NETCONF_XML_NAMESPACE,
    NetconfCodecError,
    NetconfFraming,
    NetconfFramingCodec,
    NetconfLimits,
)

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-codec-profile.json"


def _wire(name: str) -> bytes:
    return (_FIXTURE_DIR / name).read_bytes()


def _hello_payload(name: str) -> bytes:
    wire = _wire(name)
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _base10_hello(*, session_id: str | None = None) -> bytes:
    session = f"<session-id>{session_id}</session-id>" if session_id else ""
    return (
        f'<hello xmlns="{NETCONF_XML_NAMESPACE}">'
        "<capabilities>"
        f"<capability>{NETCONF_BASE_1_0}</capability>"
        "</capabilities>"
        f"{session}"
        "</hello>"
    ).encode()


def _base10_rpc(message_id: str = "701") -> bytes:
    return (f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}"><get/></rpc>').encode()


def _ready_base11_codec() -> NetconfFramingCodec:
    codec = NetconfFramingCodec()
    codec.encode_hello(_hello_payload("client-hello-base11.wire"))
    messages = codec.feed(_wire("server-hello-base11.wire"))
    if len(messages) != 1 or not messages[0].is_hello:
        raise AssertionError("fixture did not complete a base:1.1 hello exchange")
    return codec


def _ready_base10_codec(limits: NetconfLimits | None = None) -> NetconfFramingCodec:
    codec = NetconfFramingCodec(limits)
    codec.encode_hello(_base10_hello())
    messages = codec.feed(_base10_hello(session_id="702") + NETCONF_EOM)
    if len(messages) != 1 or not messages[0].is_hello:
        raise AssertionError("base:1.0 hello exchange did not complete")
    return codec


class NetconfFramingCodecTests(unittest.TestCase):
    def test_executable_profile_binds_defaults_and_fixture_manifest(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        fixture = profile["fixture_manifest"]
        fixture_path = Path(__file__).parents[1] / fixture["path"]

        self.assertEqual(NetconfLimits(**profile["limits"]), NetconfLimits())
        self.assertEqual(
            hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
            fixture["sha256"],
        )
        self.assertFalse(profile["network_side_effects"])

    def test_hello_is_always_eom_framed_and_can_arrive_one_byte_at_a_time(self) -> None:
        codec = NetconfFramingCodec()

        encoded = codec.encode_hello(_hello_payload("client-hello-base11.wire"))
        peer_wire = _wire("server-hello-base11.wire")
        published = []
        for value in peer_wire:
            published.extend(codec.feed(bytes((value,))))

        self.assertEqual(encoded, _wire("client-hello-base11.wire"))
        self.assertEqual(len(published), 1)
        self.assertTrue(published[0].is_hello)
        self.assertEqual(codec.peer_hello.session_id, "101")
        self.assertEqual(codec.negotiated_framing, NetconfFraming.CHUNKED)
        self.assertEqual(codec.buffered_bytes, 0)

    def test_merged_hello_and_first_chunked_rpc_switch_at_the_exact_boundary(self) -> None:
        codec = NetconfFramingCodec()
        codec.encode_hello(_hello_payload("client-hello-base11.wire"))

        messages = codec.feed(_wire("server-hello-base11.wire") + _wire("get-request-chunked.wire"))

        self.assertEqual([message.root_name for message in messages], ["hello", "rpc"])
        self.assertEqual(messages[1].message_id, "101")
        self.assertEqual(messages[1].operation, "get")

    def test_incomplete_chunked_message_is_not_published(self) -> None:
        codec = _ready_base11_codec()
        wire = _wire("get-request-chunked.wire")

        before_final_byte = codec.feed(wire[:-1])
        after_final_byte = codec.feed(wire[-1:])

        self.assertEqual(before_final_byte, ())
        self.assertEqual(len(after_final_byte), 1)
        self.assertEqual(after_final_byte[0].message_id, "101")

    def test_merged_pipelined_write_stream_preserves_message_ids(self) -> None:
        codec = _ready_base11_codec()

        messages = codec.feed(_wire("candidate-confirm-success.wire"))

        self.assertEqual(
            [message.message_id for message in messages],
            ["201", "202", "203", "204", "205", "206"],
        )
        self.assertEqual(
            [message.operation for message in messages],
            ["lock", "edit-config", "validate", "commit", "commit", "unlock"],
        )

    def test_chunked_pipeline_can_arrive_one_byte_at_a_time(self) -> None:
        codec = _ready_base11_codec()
        published = []

        for value in _wire("candidate-confirm-success.wire"):
            published.extend(codec.feed(bytes((value,))))

        self.assertEqual(
            [message.message_id for message in published],
            ["201", "202", "203", "204", "205", "206"],
        )
        self.assertEqual(codec.buffered_bytes, 0)

    def test_rfc5277_notification_is_published_without_a_message_id(self) -> None:
        codec = _ready_base11_codec()

        messages = codec.feed(_wire("rfc5277-notification.wire"))

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0].root_name, "notification")
        self.assertEqual(messages[0].operation, "notification")
        self.assertIsNone(messages[0].message_id)

    def test_base10_fallback_uses_eom_for_pipelined_messages(self) -> None:
        codec = _ready_base10_codec()
        first = _base10_rpc("801")
        second = _base10_rpc("802")

        encoded = codec.encode_message(first)
        messages = codec.feed(encoded + second + NETCONF_EOM)

        self.assertEqual(codec.negotiated_framing, NetconfFraming.EOM)
        self.assertEqual(encoded, first + NETCONF_EOM)
        self.assertEqual([message.message_id for message in messages], ["801", "802"])

    def test_chunked_encoder_round_trips_across_independent_session_states(self) -> None:
        client = NetconfFramingCodec(NetconfLimits(outbound_chunk_bytes=11))
        server = NetconfFramingCodec(NetconfLimits(outbound_chunk_bytes=13))
        client_hello = client.encode_hello(_hello_payload("client-hello-base11.wire"))
        server_hello = server.encode_hello(_hello_payload("server-hello-base11.wire"))
        client.feed(server_hello)
        server.feed(client_hello)
        payload = _base10_rpc("901")

        encoded = client.encode_message(payload)
        messages = server.feed(encoded)

        self.assertGreater(encoded.count(b"\n#"), 2)
        self.assertTrue(encoded.endswith(b"\n##\n"))
        self.assertEqual(messages[0].payload, payload)
        self.assertEqual(messages[0].message_id, "901")

    def test_invalid_chunk_header_is_rejected_with_a_stable_code(self) -> None:
        codec = _ready_base11_codec()

        with self.assertRaises(NetconfCodecError) as caught:
            codec.feed(b"\n#01\nx\n##\n")

        self.assertEqual(caught.exception.code, "NETCONF_CHUNK_SIZE_INVALID")

    def test_dtd_is_rejected_before_xml_is_published(self) -> None:
        codec = _ready_base10_codec()
        payload = (
            b'<!DOCTYPE rpc [<!ENTITY probe "forbidden">]>' + _base10_rpc("1001") + NETCONF_EOM
        )

        with self.assertRaises(NetconfCodecError) as caught:
            codec.feed(payload)

        self.assertEqual(caught.exception.code, "NETCONF_XML_DTD_FORBIDDEN")

    def test_non_utf8_dtd_cannot_bypass_the_declaration_filter(self) -> None:
        codec = _ready_base10_codec()
        payload = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE rpc [<!ENTITY probe "forbidden">]>'
            f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1002">'
            "<get>&probe;</get>"
            "</rpc>"
        ).encode("utf-16")

        with self.assertRaises(NetconfCodecError) as caught:
            codec.feed(payload + NETCONF_EOM)

        self.assertEqual(caught.exception.code, "NETCONF_XML_ENCODING_INVALID")

    def test_rpc_requires_the_netconf_namespace_and_message_id(self) -> None:
        invalid_messages = (
            (
                b'<rpc message-id="1101"><get/></rpc>',
                "NETCONF_XML_NAMESPACE_INVALID",
            ),
            (
                f'<rpc xmlns="{NETCONF_XML_NAMESPACE}"><get/></rpc>'.encode(),
                "NETCONF_MESSAGE_ID_REQUIRED",
            ),
        )
        for payload, expected_code in invalid_messages:
            with self.subTest(expected_code=expected_code):
                codec = _ready_base10_codec()
                with self.assertRaises(NetconfCodecError) as caught:
                    codec.feed(payload + NETCONF_EOM)
                self.assertEqual(caught.exception.code, expected_code)

    def test_xml_depth_limit_is_enforced_before_publish(self) -> None:
        codec = _ready_base10_codec(NetconfLimits(max_depth=3))
        payload = (
            f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1201">'
            "<get><filter><interfaces/></filter></get>"
            "</rpc>"
        ).encode()

        with self.assertRaises(NetconfCodecError) as caught:
            codec.feed(payload + NETCONF_EOM)

        self.assertEqual(caught.exception.code, "NETCONF_XML_DEPTH_LIMIT")

    def test_node_attribute_and_text_limits_are_enforced_before_publish(self) -> None:
        cases = (
            (
                NetconfLimits(max_nodes=4),
                (
                    f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1301">'
                    "<get><filter><interfaces><interface/></interfaces></filter></get>"
                    "</rpc>"
                ).encode(),
                "NETCONF_XML_NODE_LIMIT",
            ),
            (
                NetconfLimits(max_attributes_per_node=1),
                (
                    f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1302">'
                    '<get first="1" second="2"/>'
                    "</rpc>"
                ).encode(),
                "NETCONF_XML_ATTRIBUTE_LIMIT",
            ),
            (
                NetconfLimits(max_text_bytes=64),
                (
                    f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1303">'
                    f"<get><filter>{'x' * 65}</filter></get>"
                    "</rpc>"
                ).encode(),
                "NETCONF_XML_TEXT_LIMIT",
            ),
        )
        for limits, payload, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                codec = _ready_base10_codec(limits)
                with self.assertRaises(NetconfCodecError) as caught:
                    codec.feed(payload + NETCONF_EOM)
                self.assertEqual(caught.exception.code, expected_code)

    def test_application_message_requires_completed_hello_negotiation(self) -> None:
        codec = NetconfFramingCodec()

        with self.assertRaises(NetconfCodecError) as caught:
            codec.encode_message(_base10_rpc())

        self.assertEqual(caught.exception.code, "NETCONF_FRAMING_NOT_NEGOTIATED")

    def test_receive_buffer_limit_is_enforced_before_allocation_growth(self) -> None:
        codec = NetconfFramingCodec(
            NetconfLimits(
                max_message_bytes=128,
                max_chunk_bytes=128,
                max_buffer_bytes=128,
                outbound_chunk_bytes=64,
            )
        )

        with self.assertRaises(NetconfCodecError) as caught:
            codec.feed(b"x" * 129)

        self.assertEqual(caught.exception.code, "NETCONF_BUFFER_LIMIT")


if __name__ == "__main__":
    unittest.main()
