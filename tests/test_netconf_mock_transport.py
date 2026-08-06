from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from netverify.netconf import (
    NETCONF_EOM,
    NETCONF_MOCK_SYSTEM_NAMESPACE,
    NetconfCandidateWriteExecutor,
    NetconfDatastore,
    NetconfMockServer,
    NetconfMockServerProfile,
    NetconfMockTransport,
    NetconfMockTransportError,
    NetconfNotificationRequestBuilder,
    NetconfReadRequestBuilder,
    NetconfRfc5277Subscriber,
    NetconfSession,
    NetconfSessionConfig,
    NetconfSessionError,
    NetconfWriteExecutionStatus,
    parse_rfc5277_streams,
)
from tests.test_netconf_write_executor import (
    _CONFIG,
    _ENDPOINT_ID,
    _NOW,
    _passing_post_check,
    _plan,
)

_ROOT = Path(__file__).parents[1]
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-mock-server-profile.json"


def _client_hello() -> bytes:
    wire = (_FIXTURE_DIR / "client-hello-base11.wire").read_bytes()
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError("client hello fixture must use EOM framing")
    return wire[: -len(NETCONF_EOM)]


def _profile(*, with_faults: bool = False) -> NetconfMockServerProfile:
    return NetconfMockServerProfile.from_fixture_files(
        _FIXTURE_DIR / "mock-state-profile.json",
        _FIXTURE_DIR / "mock-transport-fault-profile.json" if with_faults else None,
    )


async def _open_session(
    *,
    with_faults: bool = False,
    endpoint_id: str = "netconf-mock-local",
    config: NetconfSessionConfig | None = None,
) -> tuple[NetconfSession, NetconfMockTransport]:
    server = NetconfMockServer(_profile(with_faults=with_faults))
    transport = NetconfMockTransport(server, endpoint_id=endpoint_id)
    session = NetconfSession(transport, _client_hello(), config=config)
    await session.start()
    return session, transport


class NetconfMockTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_session_reads_mock_datastore_through_fragmented_transport(
        self,
    ) -> None:
        session, transport = await _open_session(config=NetconfSessionConfig(read_size_bytes=7))
        assert session.peer_hello is not None
        request = NetconfReadRequestBuilder.from_hello(session.peer_hello).get_config(
            "read-1",
            source=NetconfDatastore.RUNNING,
        )

        reply = await session.rpc(request)

        root = ET.fromstring(reply.message.payload)
        hostname = root.find(f".//{{{NETCONF_MOCK_SYSTEM_NAMESPACE}}}hostname")
        self.assertTrue(reply.successful)
        self.assertEqual(hostname.text, "nv-before")  # type: ignore[union-attr]
        self.assertEqual(transport.context.remote_host, "in-process.netconf.mock")
        self.assertEqual(
            transport.context.host_key_fingerprint,
            "fixture:in-process-no-host-key",
        )
        await session.close()

    async def test_stream_discovery_subscription_and_event_use_session_api(self) -> None:
        session, transport = await _open_session()
        assert session.peer_hello is not None
        builder = NetconfNotificationRequestBuilder.from_hello(session.peer_hello)
        discovery_reply = await session.rpc(builder.create_stream_discovery("streams-1"))
        inventory = parse_rfc5277_streams(discovery_reply)
        request = builder.create_subscription(
            "sub-1",
            stream_inventory=inventory,
        )
        subscriber = NetconfRfc5277Subscriber(session)

        result = await subscriber.subscribe(request)
        await transport.emit_notification(
            b'<fixture-event xmlns="urn:netverify:fixture:notification">local</fixture-event>',
            event_time="2026-07-31T00:00:00Z",
        )
        event = await subscriber.receive(timeout_seconds=1)

        self.assertTrue(result.accepted)
        self.assertEqual(inventory.streams[0].name, "NETCONF")
        self.assertEqual(
            event.content_qnames,
            ("{urn:netverify:fixture:notification}fixture-event",),
        )
        self.assertEqual(
            event.payload_sha256,
            hashlib.sha256(event.raw_xml).hexdigest(),
        )
        await subscriber.close()

    async def test_candidate_write_executor_runs_end_to_end_against_mock(self) -> None:
        session, transport = await _open_session(endpoint_id=_ENDPOINT_ID)
        executor = NetconfCandidateWriteExecutor(session, clock=lambda: _NOW)

        result = await executor.execute(
            _plan(),
            _CONFIG,
            post_check=_passing_post_check,
        )

        self.assertEqual(result.status, NetconfWriteExecutionStatus.CONFIRMED)
        self.assertEqual(transport.server.snapshot.running_hostname, "nv-write-fixture")
        self.assertEqual(transport.server.snapshot.candidate_hostname, "nv-write-fixture")
        self.assertIsNone(transport.server.snapshot.candidate_lock_owner)
        await session.close()

    async def test_dropped_reply_triggers_session_timeout_and_transport_cleanup(
        self,
    ) -> None:
        session, transport = await _open_session(
            with_faults=True,
            config=NetconfSessionConfig(default_rpc_timeout_seconds=0.05),
        )
        assert session.peer_hello is not None
        request = NetconfReadRequestBuilder.from_hello(session.peer_hello).get("902")

        with self.assertRaises(NetconfSessionError) as caught:
            await session.rpc(request)

        self.assertEqual(caught.exception.code, "NETCONF_RPC_TIMEOUT")
        self.assertTrue(transport.closed)
        self.assertEqual(transport.server.snapshot.dropped_messages, 1)

    async def test_transport_rejects_non_netconf_subsystem(self) -> None:
        transport = NetconfMockTransport(NetconfMockServer(_profile()))

        with self.assertRaises(NetconfMockTransportError) as caught:
            await transport.open_subsystem("shell")

        self.assertEqual(caught.exception.code, "NETCONF_MOCK_SUBSYSTEM_INVALID")

    def test_profile_binds_transport_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        for path in (
            "src/netverify/netconf/mock_transport.py",
            "tests/test_netconf_mock_transport.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
