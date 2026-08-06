from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree as ET

from netverify.netconf import (
    NETCONF_EOM,
    NETCONF_MOCK_SYSTEM_NAMESPACE,
    NETCONF_NOTIFICATION_1_0,
    NETCONF_XML_NAMESPACE,
    NetconfFraming,
    NetconfFramingCodec,
    NetconfMessage,
    NetconfMockServer,
    NetconfMockServerError,
    NetconfMockServerProfile,
)

_ROOT = Path(__file__).parents[1]
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-mock-server-profile.json"


def _fixture(name: str) -> Path:
    return _FIXTURE_DIR / name


def _client_hello() -> bytes:
    wire = _fixture("client-hello-base11.wire").read_bytes()
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError("client hello fixture must use EOM framing")
    return wire[: -len(NETCONF_EOM)]


def _rpc(message_id: str, operation: str) -> bytes:
    return (
        f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">{operation}</rpc>'
    ).encode()


async def _open_server(
    profile: NetconfMockServerProfile | None = None,
    **server_options: object,
) -> tuple[NetconfMockServer, NetconfFramingCodec]:
    active_profile = profile or NetconfMockServerProfile.from_fixture_files(
        _fixture("mock-state-profile.json")
    )
    server = NetconfMockServer(active_profile, **server_options)  # type: ignore[arg-type]
    server_hello = server.start()
    client = NetconfFramingCodec()
    client_hello = client.encode_hello(_client_hello())
    messages = client.feed(server_hello)
    if len(messages) != 1 or not messages[0].is_hello:
        raise AssertionError("server hello did not negotiate")
    responses = await server.receive(client_hello)
    if responses:
        raise AssertionError("client hello must not receive an RPC response")
    return server, client


async def _exchange(
    server: NetconfMockServer,
    client: NetconfFramingCodec,
    payload: bytes,
) -> tuple[NetconfMessage, ...]:
    responses = await server.receive(client.encode_message(payload))
    messages: list[NetconfMessage] = []
    for response in responses:
        messages.extend(client.feed(response))
    return tuple(messages)


def _reply_root(message: NetconfMessage) -> ET.Element:
    return ET.fromstring(message.payload)


class NetconfMockServerTests(unittest.IsolatedAsyncioTestCase):
    async def test_hello_and_get_config_use_negotiated_framing_and_fixture_state(
        self,
    ) -> None:
        server, client = await _open_server()

        messages = await _exchange(
            server,
            client,
            _rpc("101", "<get-config><source><running/></source></get-config>"),
        )

        self.assertEqual(client.negotiated_framing, NetconfFraming.CHUNKED)
        self.assertEqual(len(messages), 1)
        root = _reply_root(messages[0])
        hostname = root.find(f".//{{{NETCONF_MOCK_SYSTEM_NAMESPACE}}}hostname")
        self.assertIsNotNone(hostname)
        self.assertEqual(hostname.text, "nv-before")  # type: ignore[union-attr]

    async def test_candidate_confirmed_commit_updates_and_confirms_running(self) -> None:
        server, client = await _open_server()
        operations = (
            ("201", "<lock><target><candidate/></target></lock>"),
            (
                "202",
                "<edit-config><target><candidate/></target><config>"
                f'<system xmlns="{NETCONF_MOCK_SYSTEM_NAMESPACE}">'
                "<hostname>nv-fixture</hostname></system>"
                "</config></edit-config>",
            ),
            ("203", "<validate><source><candidate/></source></validate>"),
            (
                "204",
                "<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>",
            ),
        )
        for message_id, operation in operations:
            messages = await _exchange(server, client, _rpc(message_id, operation))
            self.assertEqual(_reply_root(messages[0])[0].tag, f"{{{NETCONF_XML_NAMESPACE}}}ok")

        self.assertEqual(server.snapshot.running_hostname, "nv-fixture")
        self.assertTrue(server.snapshot.confirmed_commit_pending)

        messages = await _exchange(server, client, _rpc("205", "<commit/>"))

        self.assertEqual(_reply_root(messages[0])[0].tag, f"{{{NETCONF_XML_NAMESPACE}}}ok")
        self.assertFalse(server.snapshot.confirmed_commit_pending)
        self.assertEqual(server.snapshot.candidate_hostname, "nv-fixture")

    async def test_confirmed_commit_timeout_restores_before_state(self) -> None:
        now = [100.0]
        server, client = await _open_server(clock=lambda: now[0])
        await _exchange(
            server,
            client,
            _rpc(
                "301",
                "<edit-config><target><candidate/></target><config>"
                f'<system xmlns="{NETCONF_MOCK_SYSTEM_NAMESPACE}">'
                "<hostname>nv-timeout</hostname></system>"
                "</config></edit-config>",
            ),
        )
        await _exchange(
            server,
            client,
            _rpc("302", "<commit><confirmed/><confirm-timeout>5</confirm-timeout></commit>"),
        )
        self.assertEqual(server.snapshot.running_hostname, "nv-timeout")

        now[0] += 5

        self.assertEqual(server.snapshot.running_hostname, "nv-before")
        self.assertEqual(server.snapshot.candidate_hostname, "nv-before")
        self.assertFalse(server.snapshot.confirmed_commit_pending)

    async def test_lock_and_schema_errors_preserve_state(self) -> None:
        profile = NetconfMockServerProfile.from_fixture_files(_fixture("mock-state-profile.json"))
        server, client = await _open_server(replace(profile, candidate_lock_owner="999"))

        locked = await _exchange(
            server,
            client,
            _rpc("401", "<lock><target><candidate/></target></lock>"),
        )
        invalid = await _exchange(
            server,
            client,
            _rpc(
                "402",
                "<edit-config><target><candidate/></target><config>"
                '<system xmlns="urn:wrong"><hostname>changed</hostname></system>'
                "</config></edit-config>",
            ),
        )

        self.assertEqual(
            _reply_root(locked[0]).findtext(f".//{{{NETCONF_XML_NAMESPACE}}}error-tag"),
            "lock-denied",
        )
        self.assertEqual(
            _reply_root(invalid[0]).findtext(f".//{{{NETCONF_XML_NAMESPACE}}}error-tag"),
            "invalid-value",
        )
        self.assertEqual(server.snapshot.candidate_hostname, "nv-before")

    async def test_fault_profile_delays_and_drops_by_message_id(self) -> None:
        sleeps: list[float] = []

        async def record_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        profile = NetconfMockServerProfile.from_fixture_files(
            _fixture("mock-state-profile.json"),
            _fixture("mock-transport-fault-profile.json"),
        )
        server, client = await _open_server(profile, sleeper=record_sleep)

        delayed = await _exchange(server, client, _rpc("901", "<get/>"))
        dropped = await _exchange(server, client, _rpc("902", "<get/>"))

        self.assertEqual(len(delayed), 1)
        self.assertEqual(dropped, ())
        self.assertEqual(sleeps, [0.25])
        self.assertEqual(server.snapshot.dropped_messages, 1)

    async def test_stream_discovery_subscription_and_notification_are_stateful(
        self,
    ) -> None:
        server, client = await _open_server()
        discovery = await _exchange(
            server,
            client,
            _rpc(
                "501",
                '<get><filter type="subtree">'
                '<netconf xmlns="urn:ietf:params:xml:ns:netmod:notification">'
                "<streams/></netconf></filter></get>",
            ),
        )
        streams = _reply_root(discovery[0]).findall(
            ".//{urn:ietf:params:xml:ns:netmod:notification}stream"
        )
        self.assertEqual(len(streams), 1)
        self.assertEqual(
            streams[0].findtext("{urn:ietf:params:xml:ns:netmod:notification}name"),
            "NETCONF",
        )

        subscribed = await _exchange(
            server,
            client,
            _rpc(
                "502",
                f'<create-subscription xmlns="{NETCONF_NOTIFICATION_1_0}"/>',
            ),
        )
        self.assertEqual(_reply_root(subscribed[0])[0].tag, f"{{{NETCONF_XML_NAMESPACE}}}ok")
        notification_wire = server.emit_notification(
            b'<fixture-event xmlns="urn:netverify:fixture:notification">up</fixture-event>',
            event_time="2026-07-31T00:00:00Z",
        )
        notification = client.feed(notification_wire)

        self.assertEqual(notification[0].root_name, "notification")
        self.assertTrue(server.snapshot.subscription_active)

    async def test_close_session_releases_locks_and_stops_runtime(self) -> None:
        server, client = await _open_server()
        await _exchange(
            server,
            client,
            _rpc("601", "<lock><target><candidate/></target></lock>"),
        )

        reply = await _exchange(server, client, _rpc("602", "<close-session/>"))

        self.assertEqual(_reply_root(reply[0])[0].tag, f"{{{NETCONF_XML_NAMESPACE}}}ok")
        self.assertTrue(server.snapshot.closed)
        self.assertIsNone(server.snapshot.candidate_lock_owner)
        with self.assertRaises(NetconfMockServerError) as caught:
            await server.receive(client.encode_message(_rpc("603", "<get/>")))
        self.assertEqual(caught.exception.code, "NETCONF_MOCK_CLOSED")

    def test_profile_binds_runtime_tests_and_committed_fixtures(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(profile["verifies"], ["FR-NCF-015"])
        for binding in profile["source_bindings"] + profile["fixture_bindings"]:
            path = _ROOT / binding["path"]
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                binding["sha256"],
            )
        self.assertTrue(profile["in_process_only"])
        self.assertFalse(profile["network_listener"])


if __name__ == "__main__":
    unittest.main()
