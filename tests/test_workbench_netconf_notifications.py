from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from types import MethodType

from netverify.netconf import (
    NetconfMockServer,
    NetconfMockServerProfile,
    NetconfMockTransport,
    NetconfSession,
)
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig
from netverify.workbench.netconf_service import _LOCAL_HELLO, _OpenedSession


class WorkbenchNetconfNotificationTests(unittest.TestCase):
    def test_local_api_discovers_subscribes_receives_and_opens_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root,
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            transports: list[NetconfMockTransport] = []

            async def open_mock(service: object, endpoint: object) -> _OpenedSession:
                profile = NetconfMockServerProfile.from_fixture_files(
                    Path(__file__).parent
                    / "fixtures"
                    / "netconf"
                    / "mock-state-profile.json"
                )
                transport = NetconfMockTransport(NetconfMockServer(profile))
                session = NetconfSession(transport, _LOCAL_HELLO)
                hello = await session.start()
                transports.append(transport)
                return _OpenedSession(session, tuple(hello.capabilities), {})

            runtime._netconf._open = MethodType(open_mock, runtime._netconf)
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "RFC 5277 Lab", "owner": "local", "timezone": "UTC"},
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={"label": "mock", "username": "lab", "password": "secret"},
                    mutation=True,
                ).body["credential"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "mock-router", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                endpoint = client.request(
                    "POST",
                    f"/v1/devices/{device['id']}/endpoints",
                    payload={
                        "protocol": "netconf",
                        "role": "management",
                        "host": "127.0.0.1",
                        "port": 830,
                        "transport": "ssh",
                        "address_family": "ipv4",
                        "timeout_ms": 2000,
                        "trust_policy": {
                            "mode": "pinned-sha256",
                            "pinned_sha256": "SHA256:" + "A" * 43,
                        },
                        "credential_ref_id": credential["credential_id"],
                    },
                    mutation=True,
                ).body["endpoint"]

                discovered = client.request(
                    "POST",
                    "/v1/netconf/streams/discover",
                    payload={"endpoint_id": endpoint["id"]},
                    mutation=True,
                )
                started = client.request(
                    "POST",
                    "/v1/netconf/subscriptions",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "stream": "NETCONF",
                        "filter_kind": "none",
                        "filter_value": "",
                        "xpath_namespaces": {},
                        "start_time": "",
                        "stop_time": "",
                    },
                    mutation=True,
                )
                self.assertEqual(started.status, 201, str(started.body))
                subscription = started.body["subscription"]
                runtime._netconf._notification_async.submit(
                    transports[-1].emit_notification(
                        b'<link-state xmlns="urn:netverify:test">up</link-state>',
                        event_time="2026-08-07T00:00:00Z",
                    )
                )
                items: list[dict[str, object]] = []
                for _ in range(40):
                    response = client.request(
                        "GET",
                        f"/v1/netconf/notifications?project_id={project['id']}&limit=200",
                    )
                    items = response.body["items"]
                    if items:
                        break
                    time.sleep(0.025)
                evidence = client.request(
                    "GET",
                    f"/v1/netconf/notifications/{items[0]['notification_id']}/evidence",
                )
                stopped = client.request(
                    "DELETE",
                    f"/v1/netconf/subscriptions/{subscription['subscription_id']}",
                    mutation=True,
                )

                self.assertEqual(discovered.status, 200, str(discovered.body))
                self.assertEqual(discovered.body["inventory"]["streams"][0]["name"], "NETCONF")
                self.assertEqual(started.status, 201, str(started.body))
                self.assertEqual(subscription["phase"], "live")
                self.assertEqual(items[0]["kind"], "event")
                self.assertEqual(items[0]["content_qnames"], ["{urn:netverify:test}link-state"])
                self.assertIn("<link-state", evidence.body["evidence"]["raw_xml"])
                self.assertEqual(stopped.body["subscription"]["phase"], "terminated")
            finally:
                runtime.close()


if __name__ == "__main__":
    unittest.main()
