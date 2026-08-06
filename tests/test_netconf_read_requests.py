from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from netverify.netconf import (
    NETCONF_BASE_1_0,
    NETCONF_BASE_1_1,
    NETCONF_CANDIDATE_CAPABILITY,
    NETCONF_EOM,
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NETCONF_STARTUP_CAPABILITY,
    NETCONF_XML_NAMESPACE,
    NETCONF_XPATH_CAPABILITY,
    NetconfDatastore,
    NetconfFramingCodec,
    NetconfReadRequestBuilder,
    NetconfReadRequestError,
    NetconfReadRequestLimits,
    NetconfSession,
    NetconfSessionConfig,
    NetconfSessionState,
    NetconfSshContext,
    NetconfSubtreeFilter,
    NetconfXPathFilter,
)

_ROOT = Path(__file__).parents[1]
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-read-request-profile.json"
_MODEL_NAMESPACE = "urn:ietf:params:xml:ns:yang:ietf-interfaces"


def _wire(name: str) -> bytes:
    return (_FIXTURE_DIR / name).read_bytes()


def _hello_payload(name: str) -> bytes:
    wire = _wire(name)
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _builder(*capabilities: str, limits: NetconfReadRequestLimits | None = None):
    return NetconfReadRequestBuilder(
        (NETCONF_BASE_1_0, *capabilities),
        limits=limits,
    )


def _local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _namespace(name: str) -> str:
    if name.startswith("{") and "}" in name:
        return name[1:].split("}", 1)[0]
    return ""


def _first(element: ET.Element) -> ET.Element:
    return next(iter(element))


def _reply(message_id: str, result: str = "<ok/>") -> bytes:
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">{result}</rpc-reply>'
    ).encode()


def _context() -> NetconfSshContext:
    return NetconfSshContext(
        endpoint_id="endpoint-netconf-read-builder",
        remote_host="192.0.2.20",
        remote_port=NETCONF_SSH_PORT,
        subsystem=NETCONF_SSH_SUBSYSTEM,
        host_key_verified=True,
        host_key_fingerprint="SHA256:fixture-read-builder",
        authenticated=True,
        credential_ref="credential-ref:read-builder",
    )


class _ScriptedSshTransport:
    def __init__(self) -> None:
        self.context = _context()
        self.opened_subsystems: list[str] = []
        self.writes: list[bytes] = []
        self.close_calls = 0
        self._reads: asyncio.Queue[bytes] = asyncio.Queue()

    def push(self, value: bytes) -> None:
        self._reads.put_nowait(value)

    async def open_subsystem(self, subsystem: str) -> None:
        self.opened_subsystems.append(subsystem)

    async def read(self, max_bytes: int) -> bytes:
        del max_bytes
        return await self._reads.get()

    async def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    async def close(self) -> None:
        self.close_calls += 1


def _server_codec() -> tuple[NetconfFramingCodec, bytes]:
    server = NetconfFramingCodec()
    server_hello = server.encode_hello(_hello_payload("server-hello-base11.wire"))
    messages = server.feed(_wire("client-hello-base11.wire"))
    if len(messages) != 1 or not messages[0].is_hello:
        raise AssertionError("client hello fixture did not initialize the server codec")
    return server, server_hello


async def _wait_until(predicate: object, *, turns: int = 200) -> None:
    for _ in range(turns):
        if predicate():  # type: ignore[operator]
            return
        await asyncio.sleep(0)
    raise AssertionError("condition did not become true")


class NetconfReadRequestBuilderTests(unittest.TestCase):
    def test_profile_binds_sources_session_codec_and_fixture_inputs(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))

        for binding in profile["source_bindings"]:
            actual = hashlib.sha256((_ROOT / binding["path"]).read_bytes()).hexdigest()
            self.assertEqual(binding["sha256"], actual)
        fixture = profile["fixture_manifest"]
        actual_fixture = hashlib.sha256((_ROOT / fixture["path"]).read_bytes()).hexdigest()
        self.assertEqual(fixture["sha256"], actual_fixture)
        self.assertEqual(profile["requirement_id"], "FR-NCF-003")
        self.assertEqual(
            profile["capability_gates"]["xpath"],
            NETCONF_XPATH_CAPABILITY,
        )
        self.assertEqual(
            NetconfReadRequestLimits(**profile["request_limits"]),
            NetconfReadRequestLimits(),
        )
        self.assertFalse(profile["network_side_effects"])
        self.assertFalse(profile["device_side_effects"])

    def test_get_and_close_session_are_deterministic(self) -> None:
        builder = _builder()

        self.assertEqual(
            builder.get("read-101"),
            (f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="read-101"><get/></rpc>').encode(),
        )
        self.assertEqual(
            builder.close_session("close-101"),
            (
                f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="close-101">'
                "<close-session/></rpc>"
            ).encode(),
        )

    def test_message_id_is_required_bounded_and_xml_escaped(self) -> None:
        builder = _builder(
            limits=NetconfReadRequestLimits(max_message_id_bytes=16),
        )
        payload = builder.get('read-"&-1')
        root = ET.fromstring(payload)

        self.assertEqual(root.attrib["message-id"], 'read-"&-1')
        for invalid in ("", " edge", "edge ", "line\nbreak", "x" * 17):
            with self.subTest(invalid=repr(invalid)):
                with self.assertRaises(NetconfReadRequestError) as caught:
                    builder.get(invalid)
                self.assertEqual(caught.exception.code, "NETCONF_MESSAGE_ID_INVALID")
        with self.assertRaises(TypeError):
            builder.get(101)  # type: ignore[arg-type]

    def test_subtree_filter_preserves_self_contained_multiple_roots(self) -> None:
        fragment = (
            f'<interfaces xmlns="{_MODEL_NAMESPACE}"><interface><name>eth0</name>'
            "</interface></interfaces>"
            '<system xmlns="urn:ietf:params:xml:ns:yang:ietf-system"/>'
        )
        payload = _builder().get(
            "subtree-101",
            request_filter=NetconfSubtreeFilter(fragment),
        )
        root = ET.fromstring(payload)
        operation = _first(root)
        request_filter = _first(operation)

        self.assertEqual(_local_name(operation.tag), "get")
        self.assertEqual(request_filter.attrib, {"type": "subtree"})
        self.assertEqual(
            tuple(_local_name(child.tag) for child in request_filter),
            ("interfaces", "system"),
        )
        self.assertEqual(
            tuple(_namespace(child.tag) for child in request_filter),
            (_MODEL_NAMESPACE, "urn:ietf:params:xml:ns:yang:ietf-system"),
        )
        self.assertEqual(
            payload,
            _builder().get(
                "subtree-101",
                request_filter=NetconfSubtreeFilter(fragment),
            ),
        )
        self.assertLess(
            payload.index(b'xmlns:n1="urn:ietf:params:xml:ns:yang:ietf-interfaces"'),
            payload.index(b'xmlns:n2="urn:ietf:params:xml:ns:yang:ietf-system"'),
        )

        wildcard_payload = _builder().get(
            "subtree-wildcard",
            request_filter=NetconfSubtreeFilter("<interfaces/>"),
        )
        wildcard_filter = _first(_first(ET.fromstring(wildcard_payload)))
        wildcard_node = _first(wildcard_filter)
        self.assertEqual(wildcard_node.tag, "interfaces")
        self.assertIn(b'<interfaces xmlns=""/>', wildcard_payload)

    def test_empty_subtree_filter_is_distinct_from_no_filter(self) -> None:
        builder = _builder()
        no_filter = ET.fromstring(builder.get("no-filter"))
        empty_filter = ET.fromstring(
            builder.get(
                "empty-filter",
                request_filter=NetconfSubtreeFilter(""),
            )
        )

        self.assertEqual(len(_first(no_filter)), 0)
        request_filter = _first(_first(empty_filter))
        self.assertEqual(request_filter.attrib, {"type": "subtree"})
        self.assertEqual(len(request_filter), 0)

    def test_subtree_filter_rejects_unsafe_or_ambiguous_markup(self) -> None:
        cases = (
            (b"\xff", "NETCONF_SUBTREE_ENCODING_INVALID"),
            ("<broken>", "NETCONF_SUBTREE_XML_INVALID"),
            ("outside<interfaces/>", "NETCONF_SUBTREE_TOP_LEVEL_TEXT"),
            ("<!DOCTYPE x><x/>", "NETCONF_SUBTREE_DTD_FORBIDDEN"),
            ("<!ENTITY x 'y'><x/>", "NETCONF_SUBTREE_DTD_FORBIDDEN"),
            ("<!-- hidden --><x/>", "NETCONF_SUBTREE_MARKUP_FORBIDDEN"),
            ("<?probe hidden?><x/>", "NETCONF_SUBTREE_MARKUP_FORBIDDEN"),
            ('<x xmlns="urn:has space"/>', "NETCONF_SUBTREE_NAMESPACE_INVALID"),
        )
        for content, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(NetconfReadRequestError) as caught:
                    _builder().get(
                        "subtree-invalid",
                        request_filter=NetconfSubtreeFilter(content),
                    )
                self.assertEqual(caught.exception.code, code)

    def test_subtree_hard_limits_apply_before_request_publish(self) -> None:
        cases = (
            (
                NetconfReadRequestLimits(max_subtree_bytes=8),
                "<interfaces/>",
                "NETCONF_SUBTREE_SIZE_LIMIT",
            ),
            (
                NetconfReadRequestLimits(max_subtree_nodes=2),
                "<a><b><c/></b></a>",
                "NETCONF_SUBTREE_NODE_LIMIT",
            ),
            (
                NetconfReadRequestLimits(max_subtree_depth=2),
                "<a><b><c/></b></a>",
                "NETCONF_SUBTREE_DEPTH_LIMIT",
            ),
            (
                NetconfReadRequestLimits(max_attributes_per_node=1),
                '<a first="1" second="2"/>',
                "NETCONF_SUBTREE_ATTRIBUTE_LIMIT",
            ),
            (
                NetconfReadRequestLimits(max_text_bytes=3),
                "<a>four</a>",
                "NETCONF_SUBTREE_TEXT_LIMIT",
            ),
        )
        for limits, content, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(NetconfReadRequestError) as caught:
                    _builder(limits=limits).get(
                        "subtree-limit",
                        request_filter=NetconfSubtreeFilter(content),
                    )
                self.assertEqual(caught.exception.code, code)

    def test_xpath_requires_capability_and_serializes_sorted_prefix_bindings(self) -> None:
        request_filter = NetconfXPathFilter(
            '/if:interfaces/if:interface[if:name="eth0"]',
            {
                "z": "urn:example:z",
                "if": _MODEL_NAMESPACE,
            },
        )
        with self.assertRaises(NetconfReadRequestError) as caught:
            _builder().get("xpath-blocked", request_filter=request_filter)
        self.assertEqual(caught.exception.code, "NETCONF_XPATH_CAPABILITY_REQUIRED")

        payload = _builder(NETCONF_XPATH_CAPABILITY).get(
            "xpath-101",
            request_filter=request_filter,
        )
        root = ET.fromstring(payload)
        xpath_filter = _first(_first(root))

        self.assertEqual(xpath_filter.attrib["type"], "xpath")
        self.assertEqual(xpath_filter.attrib["select"], request_filter.select)
        self.assertEqual(len(xpath_filter), 0)
        self.assertLess(payload.index(b"xmlns:if="), payload.index(b"xmlns:z="))
        self.assertIn(b"&quot;eth0&quot;", payload)

    def test_xpath_expression_and_namespace_bindings_are_bounded(self) -> None:
        builder = _builder(
            NETCONF_XPATH_CAPABILITY,
            limits=NetconfReadRequestLimits(
                max_xpath_bytes=8,
                max_xpath_namespaces=2,
                max_namespace_uri_bytes=16,
            ),
        )
        cases = (
            (NetconfXPathFilter(""), "NETCONF_XPATH_SELECT_INVALID"),
            (NetconfXPathFilter(" /x"), "NETCONF_XPATH_SELECT_INVALID"),
            (NetconfXPathFilter("/x\n/y"), "NETCONF_XPATH_SELECT_INVALID"),
            (NetconfXPathFilter("/too-long"), "NETCONF_XPATH_SELECT_INVALID"),
            (
                NetconfXPathFilter("/x", [("bad:prefix", "urn:x")]),
                "NETCONF_XPATH_PREFIX_INVALID",
            ),
            (
                NetconfXPathFilter("/x", [("xmlns", "urn:x")]),
                "NETCONF_XPATH_PREFIX_INVALID",
            ),
            (
                NetconfXPathFilter("/x", [("xml", "urn:not-xml")]),
                "NETCONF_XPATH_PREFIX_INVALID",
            ),
            (
                NetconfXPathFilter("/x", [("x", "urn:x"), ("x", "urn:y")]),
                "NETCONF_XPATH_PREFIX_DUPLICATE",
            ),
            (
                NetconfXPathFilter("/x", [("x", "urn:has space")]),
                "NETCONF_XPATH_NAMESPACE_INVALID",
            ),
            (
                NetconfXPathFilter(
                    "/x",
                    [("x", "urn:x"), ("y", "urn:y"), ("z", "urn:z")],
                ),
                "NETCONF_XPATH_NAMESPACE_LIMIT",
            ),
        )
        for request_filter, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(NetconfReadRequestError) as caught:
                    builder.get("xpath-invalid", request_filter=request_filter)
                self.assertEqual(caught.exception.code, code)

    def test_get_config_gates_candidate_and_startup_datastores(self) -> None:
        base_builder = _builder()
        running = ET.fromstring(base_builder.get_config("running-101"))
        running_source = _first(_first(_first(running)))
        self.assertEqual(_local_name(running_source.tag), "running")

        cases = (
            (
                NetconfDatastore.CANDIDATE,
                NETCONF_CANDIDATE_CAPABILITY,
                "candidate",
            ),
            (
                NetconfDatastore.STARTUP,
                NETCONF_STARTUP_CAPABILITY,
                "startup",
            ),
        )
        for datastore, capability, expected_name in cases:
            with self.subTest(datastore=datastore.value):
                with self.assertRaises(NetconfReadRequestError) as caught:
                    base_builder.get_config("blocked", source=datastore)
                self.assertEqual(
                    caught.exception.code,
                    "NETCONF_DATASTORE_CAPABILITY_REQUIRED",
                )

                payload = _builder(capability).get_config(
                    f"{expected_name}-101",
                    source=datastore,
                )
                source = _first(_first(_first(ET.fromstring(payload))))
                self.assertEqual(_local_name(source.tag), expected_name)
        with self.assertRaises(TypeError):
            base_builder.get_config("invalid", source="running")  # type: ignore[arg-type]

    def test_builder_requires_a_valid_peer_base_capability_set(self) -> None:
        with self.assertRaises(TypeError):
            NetconfReadRequestBuilder(NETCONF_BASE_1_0)
        with self.assertRaises(NetconfReadRequestError) as missing:
            NetconfReadRequestBuilder(())
        self.assertEqual(missing.exception.code, "NETCONF_BASE_CAPABILITY_REQUIRED")
        with self.assertRaises(NetconfReadRequestError) as invalid:
            NetconfReadRequestBuilder((NETCONF_BASE_1_0, ""))
        self.assertEqual(invalid.exception.code, "NETCONF_PEER_CAPABILITY_INVALID")

    def test_overall_request_limit_and_filter_type_fail_closed(self) -> None:
        limits = NetconfReadRequestLimits(
            max_request_bytes=80,
            max_subtree_bytes=64,
        )
        with self.assertRaises(NetconfReadRequestError) as caught:
            _builder(limits=limits).get(
                "request-limit",
                request_filter=NetconfSubtreeFilter("<a>" + ("x" * 40) + "</a>"),
            )
        self.assertEqual(caught.exception.code, "NETCONF_REQUEST_SIZE_LIMIT")
        with self.assertRaises(TypeError):
            _builder().get("wrong-filter", request_filter=object())  # type: ignore[arg-type]

    def test_from_hello_binds_the_negotiated_capability_set(self) -> None:
        local_codec = NetconfFramingCodec()
        local_codec.encode_hello(_hello_payload("client-hello-base11.wire"))
        peer_payload = (
            f'<hello xmlns="{NETCONF_XML_NAMESPACE}"><capabilities>'
            f"<capability>{NETCONF_BASE_1_0}</capability>"
            f"<capability>{NETCONF_BASE_1_1}</capability>"
            f"<capability>{NETCONF_XPATH_CAPABILITY}</capability>"
            "</capabilities><session-id>501</session-id></hello>"
        ).encode()
        local_codec.feed(peer_payload + NETCONF_EOM)
        peer_hello = local_codec.peer_hello
        if peer_hello is None:
            self.fail("peer hello was not retained")

        builder = NetconfReadRequestBuilder.from_hello(peer_hello)

        self.assertEqual(builder.peer_capabilities, peer_hello.capabilities)
        self.assertIn(
            b'type="xpath"',
            builder.get(
                "from-hello",
                request_filter=NetconfXPathFilter("/interfaces"),
            ),
        )
        with self.assertRaises(TypeError):
            NetconfReadRequestBuilder.from_hello(object())  # type: ignore[arg-type]


class NetconfReadRequestSessionIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_builder_get_and_close_session_follow_the_existing_rpc_contract(self) -> None:
        server, server_hello = _server_codec()
        transport = _ScriptedSshTransport()
        transport.push(server_hello)
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
            config=NetconfSessionConfig(
                hello_timeout_seconds=2,
                default_rpc_timeout_seconds=2,
                close_timeout_seconds=2,
            ),
        )
        peer_hello = await session.start()
        builder = NetconfReadRequestBuilder.from_hello(peer_hello)

        get_task = asyncio.create_task(
            session.rpc(
                builder.get(
                    "session-get-101",
                    request_filter=NetconfSubtreeFilter(
                        f'<interfaces xmlns="{_MODEL_NAMESPACE}"/>'
                    ),
                )
            )
        )
        await _wait_until(lambda: len(transport.writes) == 2)
        outbound_get = server.feed(transport.writes[1])
        self.assertEqual(len(outbound_get), 1)
        self.assertEqual(outbound_get[0].operation, "get")
        transport.push(
            server.encode_message(
                _reply(
                    "session-get-101",
                    '<data><interfaces xmlns="' + _MODEL_NAMESPACE + '"/></data>',
                )
            )
        )
        get_reply = await get_task
        self.assertTrue(get_reply.successful)
        self.assertEqual(get_reply.result_names, ("data",))

        close_task = asyncio.create_task(session.rpc(builder.close_session("session-close-101")))
        await _wait_until(lambda: len(transport.writes) == 3)
        outbound_close = server.feed(transport.writes[2])
        self.assertEqual(len(outbound_close), 1)
        self.assertEqual(outbound_close[0].operation, "close-session")
        transport.push(server.encode_message(_reply("session-close-101")))
        close_reply = await close_task

        self.assertTrue(close_reply.has_ok)
        self.assertEqual(session.state, NetconfSessionState.CLOSED)
        self.assertEqual(transport.close_calls, 1)

    async def test_capability_rejection_occurs_before_any_rpc_write(self) -> None:
        server, server_hello = _server_codec()
        del server
        transport = _ScriptedSshTransport()
        transport.push(server_hello)
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
        )
        peer_hello = await session.start()
        builder = NetconfReadRequestBuilder.from_hello(peer_hello)
        writes_before = tuple(transport.writes)

        with self.assertRaises(NetconfReadRequestError) as caught:
            builder.get(
                "xpath-before-wire",
                request_filter=NetconfXPathFilter("/interfaces"),
            )

        self.assertEqual(caught.exception.code, "NETCONF_XPATH_CAPABILITY_REQUIRED")
        self.assertEqual(tuple(transport.writes), writes_before)
        self.assertEqual(session.state, NetconfSessionState.OPEN)
        await session.close()


if __name__ == "__main__":
    unittest.main()
