from __future__ import annotations

import asyncio
import re
import tempfile
import unittest
from pathlib import Path
from types import MethodType

from netverify.netconf import NetconfFramingCodec, NetconfSession
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig
from netverify.workbench.netconf_service import _LOCAL_HELLO, _OpenedSession
from tests.test_netconf_yang_library import (
    _ScriptedSshTransport,
    _fixture_message,
    _hello_payload,
    _wire,
)


class WorkbenchNetconfYangLibraryTests(unittest.TestCase):
    def test_local_api_queries_normalizes_and_protects_yang_inventory(self) -> None:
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

            async def open_fixture(service: object, endpoint: object) -> _OpenedSession:
                transport = _ScriptedSshTransport()
                transport.push(_wire("server-hello-base11.wire"))
                session = NetconfSession(transport, _LOCAL_HELLO)
                hello = await session.start()
                server_codec = NetconfFramingCodec()
                server_codec.encode_hello(_hello_payload("server-hello-base11.wire"))
                client_messages = server_codec.feed(transport.writes[0])
                if len(client_messages) != 1 or not client_messages[0].is_hello:
                    raise AssertionError("client hello did not initialize fixture codec")

                async def respond() -> None:
                    while len(transport.writes) < 2:
                        await asyncio.sleep(0)
                    match = re.search(br'message-id="([^"]+)"', transport.writes[1])
                    if match is None:
                        raise AssertionError("YANG request message-id was not framed")
                    response = _fixture_message().payload.replace(
                        b'message-id="601"',
                        b'message-id="' + match.group(1) + b'"',
                        1,
                    )
                    transport.push(server_codec.encode_message(response))

                asyncio.create_task(respond())
                return _OpenedSession(session, tuple(hello.capabilities), {})

            runtime._netconf._open = MethodType(open_fixture, runtime._netconf)
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "YANG Library Lab", "owner": "local", "timezone": "UTC"},
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={"label": "yang-lab", "username": "lab", "password": "secret"},
                    mutation=True,
                ).body["credential"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "yang-router", "mgmt_host": "127.0.0.1"},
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

                queried = client.request(
                    "POST",
                    "/v1/netconf/yang-library",
                    payload={"endpoint_id": endpoint["id"]},
                    mutation=True,
                )
                receipt = queried.body["receipt"]
                inventory = receipt["inventory"]
                evidence = client.request(
                    "GET", f"/v1/netconf/receipts/{receipt['receipt_id']}/evidence"
                )

                self.assertEqual(queried.status, 200, str(queried.body))
                self.assertEqual(receipt["status"], "PASSED", str(receipt))
                self.assertEqual(inventory["content_id"], "netverify-fixture-content-1")
                self.assertEqual(inventory["summary"]["module_count"], 1)
                module = inventory["module_sets"][0]["modules"][0]
                self.assertEqual(module["name"], "ietf-netconf")
                self.assertEqual(
                    module["features"], ["candidate", "confirmed-commit", "validate"]
                )
                self.assertEqual(inventory["summary"]["datastore_count"], 1)
                protected = evidence.body["evidence"]
                self.assertEqual(protected["yang_inventory"]["inventory_hash"], inventory["inventory_hash"])
                self.assertIn("<yang-library", protected["response_xml"])
            finally:
                runtime.close()


if __name__ == "__main__":
    unittest.main()
