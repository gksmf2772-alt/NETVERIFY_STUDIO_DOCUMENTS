from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from netverify.netconf import (
    NETCONF_BASE_1_0,
    NETCONF_BASE_1_1,
    NETCONF_DEFAULT_NOTIFICATION_STREAM,
    NETCONF_INTERLEAVE_CAPABILITY,
    NETCONF_NOTIFICATION_1_0,
    NETCONF_NOTIFICATION_CAPABILITY,
    NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE,
    NETCONF_XML_NAMESPACE,
    NETCONF_XPATH_CAPABILITY,
    NetconfFramingCodec,
    NetconfMessage,
    NetconfNotificationError,
    NetconfNotificationFilterKind,
    NetconfNotificationKind,
    NetconfNotificationRequestBuilder,
    NetconfNotificationRequestLimits,
    NetconfNotificationStreamLimits,
    NetconfReadRequestLimits,
    NetconfRfc5277Subscriber,
    NetconfRpcReply,
    NetconfSession,
    NetconfSessionError,
    NetconfSessionState,
    NetconfSubscriptionPhase,
    NetconfSubtreeFilter,
    NetconfXPathFilter,
    calculate_notification_capabilities_hash,
    derive_notification_capabilities,
    parse_rfc5277_notification,
    parse_rfc5277_streams,
)
from tests.test_netconf_session import (
    ScriptedSshTransport,
    _context,
    _hello_payload,
    _reply,
    _rpc,
    _rpc_error_reply,
    _wait_until,
    _wire,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-notification-profile.json"
_FIXED_NOW = datetime(2026, 7, 31, 0, 0, 0, tzinfo=UTC)
_BASE_CAPABILITIES = (
    NETCONF_BASE_1_0,
    NETCONF_BASE_1_1,
    NETCONF_NOTIFICATION_CAPABILITY,
)


def _peer_hello(capabilities: tuple[str, ...] = _BASE_CAPABILITIES) -> bytes:
    capability_xml = "".join(
        f"<capability>{capability}</capability>" for capability in capabilities
    )
    return (
        f'<hello xmlns="{NETCONF_XML_NAMESPACE}"><capabilities>{capability_xml}'
        "</capabilities><session-id>101</session-id></hello>"
    ).encode()


async def _open_notification_session(
    capabilities: tuple[str, ...] = _BASE_CAPABILITIES,
) -> tuple[NetconfSession, ScriptedSshTransport, NetconfFramingCodec]:
    server = NetconfFramingCodec()
    server_hello = server.encode_hello(_peer_hello(capabilities))
    client_messages = server.feed(_wire("client-hello-base11.wire"))
    if len(client_messages) != 1 or not client_messages[0].is_hello:
        raise AssertionError("client hello fixture did not initialize server framing")
    transport = ScriptedSshTransport(_context())
    transport.push(server_hello)
    session = NetconfSession(transport, _hello_payload("client-hello-base11.wire"))
    await session.start()
    return session, transport, server


def _event_notification(
    *,
    event_time: str = "2026-07-30T04:00:00Z",
    content: str = '<fixture-event xmlns="urn:netverify:test">event-1</fixture-event>',
) -> bytes:
    return (
        f'<notification xmlns="{NETCONF_NOTIFICATION_1_0}">'
        f"<eventTime>{event_time}</eventTime>{content}</notification>"
    ).encode()


def _marker_notification(local_name: str) -> bytes:
    return _event_notification(
        content=(f'<{local_name} xmlns="{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}"/>')
    )


async def _accept_subscription(
    subscriber: NetconfRfc5277Subscriber,
    request: object,
    transport: ScriptedSshTransport,
    server: NetconfFramingCodec,
) -> object:
    task = asyncio.create_task(subscriber.subscribe(request))  # type: ignore[arg-type]
    expected_writes = len(transport.writes) + 1
    await _wait_until(lambda: len(transport.writes) == expected_writes)
    transport.push(server.encode_message(_reply(request.message_id)))  # type: ignore[attr-defined]
    return await task


def _stream_reply(content: str, *, message_id: str = "streams-1") -> NetconfRpcReply:
    payload = _reply(message_id, f"<data>{content}</data>")
    return NetconfRpcReply(
        message=NetconfMessage(
            payload=payload,
            root_name="rpc-reply",
            message_id=message_id,
            operation="rpc-reply",
        ),
        result_names=("data",),
        errors=(),
    )


class NetconfNotificationBuilderTests(unittest.TestCase):
    def test_default_subscription_is_deterministic_and_records_capabilities(self) -> None:
        builder = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: _FIXED_NOW,
        )

        request = builder.create_subscription("sub-1")

        self.assertEqual(
            request.payload,
            (
                f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="sub-1">'
                f'<create-subscription xmlns="{NETCONF_NOTIFICATION_1_0}"/>'
                "</rpc>"
            ).encode(),
        )
        self.assertEqual(request.stream, NETCONF_DEFAULT_NOTIFICATION_STREAM)
        self.assertFalse(request.stream_explicit)
        self.assertEqual(request.filter_kind, NetconfNotificationFilterKind.NONE)
        self.assertFalse(request.replay_requested)
        self.assertEqual(
            request.request_sha256,
            hashlib.sha256(request.payload).hexdigest(),
        )
        self.assertEqual(
            request.capabilities.peer_capabilities_hash,
            calculate_notification_capabilities_hash(_BASE_CAPABILITIES),
        )

    def test_subtree_stream_and_replay_are_serialized_in_rfc_order(self) -> None:
        builder = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: _FIXED_NOW,
        )
        start = datetime(2026, 7, 30, 9, 0, 0, tzinfo=timezone(timedelta(hours=9)))
        stop = start + timedelta(hours=2)

        request = builder.create_subscription(
            "sub-2",
            stream="NETCONF",
            request_filter=NetconfSubtreeFilter(
                '<netconf-config-change xmlns="urn:ietf:params:xml:ns:yang:'
                'ietf-netconf-notifications"/>'
            ),
            start_time=start,
            stop_time=stop,
        )

        root = ET.fromstring(request.payload)
        operation = next(iter(root))
        children = tuple(operation)
        self.assertEqual(
            [child.tag.rsplit("}", 1)[-1] for child in children],
            ["stream", "filter", "startTime", "stopTime"],
        )
        self.assertEqual(children[0].text, "NETCONF")
        self.assertEqual(children[2].text, "2026-07-30T00:00:00Z")
        self.assertEqual(children[3].text, "2026-07-30T02:00:00Z")
        self.assertEqual(request.filter_kind, NetconfNotificationFilterKind.SUBTREE)
        self.assertTrue(request.replay_requested)
        self.assertTrue(request.stream_explicit)
        self.assertEqual(
            children[1].attrib[f"{{{NETCONF_XML_NAMESPACE}}}type"],
            "subtree",
        )
        self.assertNotIn("type", children[1].attrib)

    def test_xpath_filter_requires_capability_and_sorts_bindings(self) -> None:
        without_xpath = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: _FIXED_NOW,
        )
        request_filter = NetconfXPathFilter(
            "/if:interfaces/if:interface",
            (("if", "urn:ietf:params:xml:ns:yang:ietf-interfaces"),),
        )

        with self.assertRaises(NetconfNotificationError) as missing:
            without_xpath.create_subscription("sub-3", request_filter=request_filter)

        self.assertEqual(
            missing.exception.code,
            "NETCONF_NOTIFICATION_XPATH_CAPABILITY_REQUIRED",
        )
        with_xpath = NetconfNotificationRequestBuilder(
            (*_BASE_CAPABILITIES, NETCONF_XPATH_CAPABILITY),
            clock=lambda: _FIXED_NOW,
        )
        request = with_xpath.create_subscription("sub-3", request_filter=request_filter)
        self.assertEqual(request.filter_kind, NetconfNotificationFilterKind.XPATH)
        filter_element = next(iter(next(iter(ET.fromstring(request.payload)))))
        self.assertEqual(
            filter_element.attrib[f"{{{NETCONF_XML_NAMESPACE}}}type"],
            "xpath",
        )
        self.assertNotIn("type", filter_element.attrib)
        self.assertIn(b'xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces"', request.payload)

    def test_notification_and_base_capabilities_are_required(self) -> None:
        for capabilities, expected_code in (
            ((NETCONF_BASE_1_0,), "NETCONF_NOTIFICATION_CAPABILITY_REQUIRED"),
            (
                (NETCONF_NOTIFICATION_CAPABILITY,),
                "NETCONF_NOTIFICATION_BASE_CAPABILITY_REQUIRED",
            ),
        ):
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfNotificationError) as caught:
                    NetconfNotificationRequestBuilder(capabilities)
                self.assertEqual(caught.exception.code, expected_code)

    def test_replay_time_contract_fails_before_payload_publish(self) -> None:
        builder = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: _FIXED_NOW,
        )
        earlier = _FIXED_NOW - timedelta(hours=2)
        cases = (
            (
                {"stop_time": _FIXED_NOW},
                "NETCONF_NOTIFICATION_START_TIME_REQUIRED",
            ),
            (
                {"start_time": _FIXED_NOW + timedelta(seconds=1)},
                "NETCONF_NOTIFICATION_START_TIME_FUTURE",
            ),
            (
                {"start_time": earlier, "stop_time": earlier},
                "NETCONF_NOTIFICATION_STOP_TIME_ORDER_INVALID",
            ),
            (
                {"start_time": datetime(2026, 7, 30, 0, 0, 0)},
                "NETCONF_NOTIFICATION_START_TIME_INVALID",
            ),
        )
        for arguments, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfNotificationError) as caught:
                    builder.create_subscription("sub-time", **arguments)
                self.assertEqual(caught.exception.code, expected_code)

        invalid_clock = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: datetime(2026, 7, 31, 0, 0, 0),
        )
        with self.assertRaises(NetconfNotificationError) as caught:
            invalid_clock.create_subscription("sub-clock", start_time=earlier)
        self.assertEqual(caught.exception.code, "NETCONF_NOTIFICATION_CLOCK_INVALID")

    def test_stream_message_id_and_total_request_limits_are_enforced(self) -> None:
        limits = NetconfNotificationRequestLimits(
            max_request_bytes=96,
            max_message_id_bytes=8,
            max_stream_bytes=8,
            filter_limits=NetconfReadRequestLimits(
                max_request_bytes=96,
                max_subtree_bytes=64,
            ),
        )
        builder = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            limits=limits,
            clock=lambda: _FIXED_NOW,
        )
        cases = (
            (
                {"message_id": "message-too-long"},
                "NETCONF_NOTIFICATION_MESSAGE_ID_INVALID",
            ),
            (
                {"message_id": "sub-1", "stream": " stream"},
                "NETCONF_NOTIFICATION_STREAM_INVALID",
            ),
            (
                {"message_id": "sub-1", "stream": "stream-too-long"},
                "NETCONF_NOTIFICATION_STREAM_INVALID",
            ),
        )
        for arguments, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfNotificationError) as caught:
                    builder.create_subscription(**arguments)
                self.assertEqual(caught.exception.code, expected_code)
        with self.assertRaises(NetconfNotificationError) as size:
            builder.create_subscription("sub-1", stream="NETCONF")
        self.assertEqual(size.exception.code, "NETCONF_NOTIFICATION_REQUEST_SIZE_LIMIT")

    def test_capability_derivation_is_exact_and_hash_stable(self) -> None:
        codec = NetconfFramingCodec()
        codec.encode_hello(_hello_payload("client-hello-base11.wire"))
        peer = NetconfFramingCodec()
        message = codec.feed(
            peer.encode_hello(
                _peer_hello(
                    (
                        *_BASE_CAPABILITIES,
                        NETCONF_XPATH_CAPABILITY,
                        NETCONF_INTERLEAVE_CAPABILITY,
                    )
                )
            )
        )[0]
        self.assertTrue(message.is_hello)
        assert codec.peer_hello is not None

        capabilities = derive_notification_capabilities(codec.peer_hello)

        self.assertTrue(capabilities.notification)
        self.assertTrue(capabilities.xpath)
        self.assertTrue(capabilities.interleave)
        self.assertEqual(
            capabilities.peer_capabilities_hash,
            calculate_notification_capabilities_hash(codec.peer_hello.capabilities),
        )

    def test_stream_discovery_request_is_subtree_filtered(self) -> None:
        builder = NetconfNotificationRequestBuilder(_BASE_CAPABILITIES)

        payload = builder.create_stream_discovery("streams-1")
        root = ET.fromstring(payload)
        operation = next(iter(root))
        request_filter = next(iter(operation))
        management = next(iter(request_filter))

        self.assertEqual(operation.tag, f"{{{NETCONF_XML_NAMESPACE}}}get")
        self.assertEqual(request_filter.attrib["type"], "subtree")
        self.assertEqual(
            management.tag,
            f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}netconf",
        )
        self.assertEqual(
            next(iter(management)).tag,
            f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}streams",
        )

    def test_stream_inventory_gates_unknown_stream_and_replay_support(self) -> None:
        management = NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE
        inventory = parse_rfc5277_streams(
            _stream_reply(
                f'<netconf xmlns="{management}"><streams>'
                "<stream><name>NETCONF</name><description>Default</description>"
                "<replaySupport>true</replaySupport>"
                "<replayLogCreationTime>2026-07-01T00:00:00Z</replayLogCreationTime>"
                "</stream>"
                "<stream><name>LIVE</name><description>Live only</description>"
                "<replaySupport>false</replaySupport></stream>"
                "</streams></netconf>"
            )
        )
        builder = NetconfNotificationRequestBuilder(
            _BASE_CAPABILITIES,
            clock=lambda: _FIXED_NOW,
        )

        request = builder.create_subscription(
            "sub-replay",
            start_time=_FIXED_NOW - timedelta(hours=1),
            stream_inventory=inventory,
        )

        self.assertTrue(request.stream_replay_support)
        self.assertEqual(request.stream_inventory_sha256, inventory.reply_sha256)
        with self.assertRaises(NetconfNotificationError) as unknown:
            builder.create_subscription(
                "sub-unknown",
                stream="UNKNOWN",
                stream_inventory=inventory,
            )
        self.assertEqual(
            unknown.exception.code,
            "NETCONF_NOTIFICATION_STREAM_NOT_DISCOVERED",
        )
        with self.assertRaises(NetconfNotificationError) as replay:
            builder.create_subscription(
                "sub-live",
                stream="LIVE",
                start_time=_FIXED_NOW - timedelta(hours=1),
                stream_inventory=inventory,
            )
        self.assertEqual(
            replay.exception.code,
            "NETCONF_NOTIFICATION_REPLAY_NOT_SUPPORTED",
        )

    def test_profile_binds_sources_tests_fixture_rfc_and_limits(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(profile["verifies"], ["FR-NCF-007"])
        self.assertEqual(
            profile["capability_id"],
            "CAP.NETCONF.NOTIFICATION.RFC5277",
        )
        self.assertEqual(
            NetconfNotificationRequestLimits(**profile["request_limits"]),
            NetconfNotificationRequestLimits(),
        )
        for binding in profile["source_bindings"] + [profile["fixture_manifest"]]:
            path = _ROOT / binding["path"]
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                binding["sha256"],
            )
        self.assertFalse(profile["network_side_effects"])
        self.assertFalse(profile["device_side_effects"])


class NetconfNotificationStreamTests(unittest.TestCase):
    def test_valid_stream_inventory_preserves_reply_and_replay_metadata(self) -> None:
        management = NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE
        reply = _stream_reply(
            f'<netconf xmlns="{management}"><streams>'
            "<stream><name>NETCONF</name><description>Default stream</description>"
            "<replaySupport>1</replaySupport>"
            "<replayLogCreationTime>2026-07-01T00:00:00Z</replayLogCreationTime>"
            "<replayLogAgedTime>2026-07-15T00:00:00+00:00</replayLogAgedTime>"
            "</stream>"
            "<stream><name>LIVE</name><description></description>"
            "<replaySupport>false</replaySupport></stream>"
            "</streams></netconf>"
        )

        inventory = parse_rfc5277_streams(reply)

        self.assertEqual([stream.name for stream in inventory.streams], ["NETCONF", "LIVE"])
        self.assertTrue(inventory.streams[0].replay_support)
        self.assertEqual(
            inventory.streams[0].replay_log_creation_time,
            "2026-07-01T00:00:00Z",
        )
        self.assertFalse(inventory.streams[1].replay_support)
        self.assertEqual(inventory.raw_xml, reply.message.payload)
        self.assertEqual(
            inventory.reply_sha256,
            hashlib.sha256(reply.message.payload).hexdigest(),
        )

    def test_empty_data_is_valid_access_filtered_inventory(self) -> None:
        inventory = parse_rfc5277_streams(_stream_reply(""))

        self.assertEqual(inventory.streams, ())

    def test_invalid_stream_inventory_fails_closed(self) -> None:
        management = NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE
        cases = (
            (
                "<stream><name>NETCONF</name><description>Default</description>"
                "<replaySupport>true</replaySupport></stream>",
                "NETCONF_NOTIFICATION_STREAM_CREATION_TIME_REQUIRED",
            ),
            (
                "<stream><name>NETCONF</name><description>Default</description>"
                "<replaySupport>yes</replaySupport></stream>",
                "NETCONF_NOTIFICATION_STREAM_REPLAY_SUPPORT_INVALID",
            ),
            (
                "<stream><name>NETCONF</name><description>Default</description>"
                "<replaySupport>true</replaySupport>"
                "<replayLogCreationTime>not-a-time</replayLogCreationTime></stream>",
                "NETCONF_NOTIFICATION_STREAM_TIME_INVALID",
            ),
            (
                "<stream><name>NETCONF</name><description>One</description>"
                "<replaySupport>false</replaySupport></stream>"
                "<stream><name>NETCONF</name><description>Two</description>"
                "<replaySupport>false</replaySupport></stream>",
                "NETCONF_NOTIFICATION_STREAM_NAME_DUPLICATE",
            ),
        )
        for stream_xml, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                reply = _stream_reply(
                    f'<netconf xmlns="{management}"><streams>{stream_xml}</streams></netconf>'
                )
                with self.assertRaises(NetconfNotificationError) as caught:
                    parse_rfc5277_streams(reply)
                self.assertEqual(caught.exception.code, expected_code)

    def test_stream_inventory_limits_are_enforced(self) -> None:
        management = NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE
        reply = _stream_reply(
            f'<netconf xmlns="{management}"><streams>'
            "<stream><name>NETCONF</name><description>Default</description>"
            "<replaySupport>false</replaySupport></stream>"
            "</streams></netconf>"
        )

        with self.assertRaises(NetconfNotificationError) as count:
            parse_rfc5277_streams(
                reply,
                limits=NetconfNotificationStreamLimits(max_streams=1, max_field_bytes=3),
            )
        self.assertEqual(
            count.exception.code,
            "NETCONF_NOTIFICATION_STREAM_FIELD_SIZE_LIMIT",
        )


class NetconfRfc5277SubscriberTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_subscription_preserves_exact_event_and_hash(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(
            session.peer_hello,
            clock=lambda: _FIXED_NOW,
        )
        request = builder.create_subscription("sub-live", stream="NETCONF")
        subscriber = NetconfRfc5277Subscriber(session)

        result = await _accept_subscription(
            subscriber,
            request,
            transport,
            server,
        )
        raw_event = _event_notification()
        transport.push(server.encode_message(raw_event))
        record = await subscriber.receive(timeout_seconds=1)

        self.assertTrue(result.accepted)
        self.assertEqual(subscriber.phase, NetconfSubscriptionPhase.LIVE)
        self.assertEqual(record.kind, NetconfNotificationKind.EVENT)
        self.assertEqual(record.phase_after, NetconfSubscriptionPhase.LIVE)
        self.assertEqual(record.raw_xml, raw_event)
        self.assertEqual(record.payload_sha256, hashlib.sha256(raw_event).hexdigest())
        self.assertTrue(session.notification_subscription_active)
        await subscriber.close()
        self.assertEqual(subscriber.phase, NetconfSubscriptionPhase.TERMINATED)

    async def test_replay_markers_complete_bounded_subscription_lifecycle(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(
            session.peer_hello,
            clock=lambda: _FIXED_NOW,
        )
        request = builder.create_subscription(
            "sub-replay",
            start_time=_FIXED_NOW - timedelta(hours=2),
            stop_time=_FIXED_NOW + timedelta(hours=1),
        )
        subscriber = NetconfRfc5277Subscriber(session)
        await _accept_subscription(subscriber, request, transport, server)

        transport.push(server.encode_message(_event_notification()))
        self.assertEqual(
            (await subscriber.receive(timeout_seconds=1)).phase_after,
            NetconfSubscriptionPhase.REPLAYING,
        )
        transport.push(server.encode_message(_marker_notification("replayComplete")))
        replay_complete = await subscriber.receive(timeout_seconds=1)
        self.assertEqual(
            replay_complete.phase_after,
            NetconfSubscriptionPhase.REPLAY_COMPLETE,
        )
        self.assertTrue(session.notification_rpc_interleave_allowed)

        get_task = asyncio.create_task(session.rpc(_rpc("after-replay")))
        await _wait_until(lambda: len(transport.writes) == 3)
        transport.push(server.encode_message(_reply("after-replay", "<data/>")))
        self.assertTrue((await get_task).successful)

        transport.push(server.encode_message(_marker_notification("notificationComplete")))
        completed = await subscriber.receive(timeout_seconds=1)
        self.assertEqual(
            completed.kind,
            NetconfNotificationKind.NOTIFICATION_COMPLETE,
        )
        self.assertEqual(subscriber.phase, NetconfSubscriptionPhase.COMPLETED)
        self.assertFalse(session.notification_subscription_active)
        await subscriber.close()

    async def test_reply_and_replay_marker_in_one_read_preserve_session_state(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        request = NetconfNotificationRequestBuilder.from_hello(
            session.peer_hello,
            clock=lambda: _FIXED_NOW,
        ).create_subscription(
            "sub-coalesced",
            start_time=_FIXED_NOW - timedelta(hours=2),
            stop_time=_FIXED_NOW + timedelta(hours=1),
        )
        subscriber = NetconfRfc5277Subscriber(session)
        task = asyncio.create_task(subscriber.subscribe(request))
        await _wait_until(lambda: len(transport.writes) == 2)
        transport.push(
            server.encode_message(_reply(request.message_id))
            + server.encode_message(_marker_notification("replayComplete"))
        )

        await task

        self.assertTrue(session.notification_subscription_active)
        self.assertTrue(session.notification_rpc_interleave_allowed)
        replay_complete = await subscriber.receive(timeout_seconds=1)
        self.assertEqual(
            replay_complete.kind,
            NetconfNotificationKind.REPLAY_COMPLETE,
        )
        transport.push(server.encode_message(_marker_notification("notificationComplete")))
        await subscriber.receive(timeout_seconds=1)
        self.assertFalse(session.notification_subscription_active)
        await subscriber.close()

    async def test_non_interleave_subscription_blocks_other_rpc_but_close_is_allowed(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(session.peer_hello)
        request = builder.create_subscription("sub-block")
        subscriber = NetconfRfc5277Subscriber(session)
        await _accept_subscription(subscriber, request, transport, server)
        writes_before = len(transport.writes)

        with self.assertRaises(NetconfSessionError) as blocked:
            await session.rpc(_rpc("blocked-get"))

        self.assertEqual(
            blocked.exception.code,
            "NETCONF_SUBSCRIPTION_INTERLEAVE_REQUIRED",
        )
        self.assertEqual(len(transport.writes), writes_before)
        close_task = asyncio.create_task(session.rpc(_rpc("close-1", "close-session")))
        await _wait_until(lambda: len(transport.writes) == writes_before + 1)
        transport.push(server.encode_message(_reply("close-1")))
        await close_task
        self.assertEqual(session.state, NetconfSessionState.CLOSED)

    async def test_interleave_capability_allows_rpc_during_live_subscription(self) -> None:
        session, transport, server = await _open_notification_session(
            (*_BASE_CAPABILITIES, NETCONF_INTERLEAVE_CAPABILITY)
        )
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(session.peer_hello)
        request = builder.create_subscription("sub-interleave")
        subscriber = NetconfRfc5277Subscriber(session)
        await _accept_subscription(subscriber, request, transport, server)
        self.assertTrue(session.notification_rpc_interleave_allowed)

        get_task = asyncio.create_task(session.rpc(_rpc("live-get")))
        await _wait_until(lambda: len(transport.writes) == 3)
        transport.push(server.encode_message(_reply("live-get", "<data/>")))
        self.assertTrue((await get_task).successful)
        await subscriber.close()

    async def test_duplicate_or_pending_subscription_is_blocked_before_wire(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(session.peer_hello)
        first = builder.create_subscription("sub-first")
        second = builder.create_subscription("sub-second")
        subscriber = NetconfRfc5277Subscriber(session)
        first_task = asyncio.create_task(subscriber.subscribe(first))
        await _wait_until(lambda: len(transport.writes) == 2)
        self.assertTrue(session.notification_subscription_pending)

        with self.assertRaises(NetconfSessionError) as pending:
            await session.rpc(second.payload)
        self.assertEqual(pending.exception.code, "NETCONF_SUBSCRIPTION_PENDING")
        self.assertEqual(len(transport.writes), 2)

        transport.push(server.encode_message(_reply(first.message_id)))
        await first_task
        with self.assertRaises(NetconfNotificationError) as active:
            await subscriber.subscribe(second)
        self.assertEqual(active.exception.code, "NETCONF_SUBSCRIPTION_ALREADY_ACTIVE")
        self.assertEqual(len(transport.writes), 2)
        await subscriber.close()

    async def test_rpc_error_retains_hash_only_result_and_allows_retry(self) -> None:
        session, transport, server = await _open_notification_session()
        assert session.peer_hello is not None
        request = NetconfNotificationRequestBuilder.from_hello(
            session.peer_hello
        ).create_subscription("sub-rejected")
        subscriber = NetconfRfc5277Subscriber(session)
        task = asyncio.create_task(subscriber.subscribe(request))
        await _wait_until(lambda: len(transport.writes) == 2)
        reply = _rpc_error_reply(request.message_id)
        transport.push(server.encode_message(reply))

        with self.assertRaises(NetconfNotificationError) as rejected:
            await task

        self.assertEqual(rejected.exception.code, "NETCONF_SUBSCRIPTION_RPC_REJECTED")
        result = rejected.exception.subscription_result
        assert result is not None
        self.assertFalse(result.accepted)
        self.assertEqual(result.reply_sha256, hashlib.sha256(reply).hexdigest())
        self.assertEqual(result.error_tags, ("invalid-value",))
        self.assertEqual(subscriber.phase, NetconfSubscriptionPhase.IDLE)
        self.assertFalse(session.notification_subscription_active)
        await subscriber.close()

    async def test_capability_drift_and_raw_unsupported_request_fail_before_wire(self) -> None:
        session, transport, _ = await _open_notification_session()
        assert session.peer_hello is not None
        bound_request = NetconfNotificationRequestBuilder.from_hello(
            session.peer_hello
        ).create_subscription("sub-hash")
        drifted_request = NetconfNotificationRequestBuilder(
            (*_BASE_CAPABILITIES, NETCONF_INTERLEAVE_CAPABILITY)
        ).create_subscription("sub-drift")
        subscriber = NetconfRfc5277Subscriber(session)

        with self.assertRaises(NetconfNotificationError) as tampered:
            await subscriber.subscribe(
                replace(bound_request, request_sha256="0" * 64),
            )
        self.assertEqual(
            tampered.exception.code,
            "NETCONF_SUBSCRIPTION_REQUEST_HASH_MISMATCH",
        )
        self.assertEqual(len(transport.writes), 1)
        with self.assertRaises(NetconfNotificationError) as drift:
            await subscriber.subscribe(drifted_request)

        self.assertEqual(drift.exception.code, "NETCONF_SUBSCRIPTION_CAPABILITIES_CHANGED")
        self.assertEqual(len(transport.writes), 1)
        await subscriber.close()

        unsupported, unsupported_transport, _ = await _open_notification_session(
            (NETCONF_BASE_1_0, NETCONF_BASE_1_1)
        )
        with self.assertRaises(NetconfSessionError) as missing:
            await unsupported.rpc(
                (
                    f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="raw-sub">'
                    f'<create-subscription xmlns="{NETCONF_NOTIFICATION_1_0}"/>'
                    "</rpc>"
                ).encode()
            )
        self.assertEqual(
            missing.exception.code,
            "NETCONF_NOTIFICATION_CAPABILITY_REQUIRED",
        )
        self.assertEqual(len(unsupported_transport.writes), 1)
        await unsupported.close()

    async def test_invalid_event_or_marker_order_fails_closed(self) -> None:
        for content, expected_code in (
            (
                '<fixture-event xmlns="urn:netverify:test"/>',
                "NETCONF_NOTIFICATION_EVENT_TIME_REQUIRED",
            ),
            (
                (
                    f"<eventTime>2026-07-30T04:00:00Z</eventTime>"
                    f'<notificationComplete xmlns="{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}"/>'
                ),
                "NETCONF_SUBSCRIPTION_COMPLETE_MARKER_UNEXPECTED",
            ),
        ):
            with self.subTest(expected_code=expected_code):
                session, transport, server = await _open_notification_session()
                assert session.peer_hello is not None
                request = NetconfNotificationRequestBuilder.from_hello(
                    session.peer_hello
                ).create_subscription("sub-invalid")
                subscriber = NetconfRfc5277Subscriber(session)
                await _accept_subscription(subscriber, request, transport, server)
                raw = (
                    f'<notification xmlns="{NETCONF_NOTIFICATION_1_0}">{content}</notification>'
                ).encode()
                transport.push(server.encode_message(raw))

                with self.assertRaises(NetconfNotificationError) as invalid:
                    await subscriber.receive(timeout_seconds=1)

                self.assertEqual(invalid.exception.code, expected_code)
                self.assertEqual(subscriber.phase, NetconfSubscriptionPhase.FAILED)
                self.assertEqual(session.state, NetconfSessionState.CLOSED)

    def test_fixture_notification_parser_preserves_exact_unframed_payload(self) -> None:
        codec = NetconfFramingCodec()
        codec.encode_hello(_hello_payload("client-hello-base11.wire"))
        codec.feed(_wire("server-hello-base11.wire"))
        message = codec.feed(_wire("rfc5277-notification.wire"))[0]

        record = parse_rfc5277_notification(message)

        self.assertEqual(record.kind, NetconfNotificationKind.EVENT)
        self.assertEqual(record.event_time, "2026-07-30T00:00:01Z")
        self.assertEqual(record.raw_xml, message.payload)
        self.assertEqual(
            record.payload_sha256,
            hashlib.sha256(message.payload).hexdigest(),
        )
