from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from dataclasses import asdict, replace
from pathlib import Path

from netverify.netconf import (
    NETCONF_EOM,
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NETCONF_XML_NAMESPACE,
    YANG_LIBRARY_NAMESPACE,
    NetconfFramingCodec,
    NetconfReadRequestBuilder,
    NetconfSession,
    NetconfSshContext,
    NetconfSubtreeFilter,
    NetconfUnknownXml,
    NetconfYangLibraryError,
    NetconfYangLibraryLimits,
    NetconfYangModuleConformance,
    parse_yang_library_reply,
)

_ROOT = Path(__file__).parents[1]
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-yang-library-profile.json"


def _wire(name: str) -> bytes:
    return (_FIXTURE_DIR / name).read_bytes()


def _hello_payload(name: str) -> bytes:
    wire = _wire(name)
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _fixture_message():
    codec = NetconfFramingCodec()
    codec.encode_hello(_hello_payload("client-hello-base11.wire"))
    codec.feed(_wire("server-hello-base11.wire"))
    messages = codec.feed(_wire("yang-library-reply.wire"))
    if len(messages) != 1:
        raise AssertionError("YANG Library fixture did not decode to one message")
    return messages[0]


def _reply(library: str, *, extra_data: str = "", message_id: str = "yl-1") -> bytes:
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">'
        f"<data>{library}{extra_data}</data></rpc-reply>"
    ).encode()


def _library(body: str) -> str:
    return f'<yang-library xmlns="{YANG_LIBRARY_NAMESPACE}">{body}</yang-library>'


def _simple_library(*, content_id: str = "content-1", extra: str = "") -> str:
    return _library(
        "<module-set><name>complete</name>"
        "<module><name>ietf-netconf</name><revision>2011-06-01</revision>"
        "<namespace>urn:ietf:params:xml:ns:netconf:base:1.0</namespace>"
        "<feature>candidate</feature><feature>validate</feature>"
        "</module></module-set>"
        "<schema><name>complete</name><module-set>complete</module-set></schema>"
        '<datastore><name xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">'
        "ds:running</name><schema>complete</schema></datastore>"
        f"{extra}<content-id>{content_id}</content-id>"
    )


def _complex_library(*, reordered: bool = False, extra: str = "") -> str:
    features = (
        "<feature>beta</feature><feature>alpha</feature>"
        if reordered
        else "<feature>alpha</feature><feature>beta</feature>"
    )
    modules = (
        "<module><name>vendor-deviations</name><revision>2026-01-02</revision>"
        "<namespace>urn:vendor:deviations</namespace></module>"
        "<module><name>example-main</name><revision>2026-01-01</revision>"
        "<namespace>urn:example:main</namespace>"
        "<location>https://example.test/main.yang</location>"
        "<submodule><name>example-sub</name><revision>2026-01-01</revision>"
        "<location>https://example.test/sub.yang</location></submodule>"
        f"{features}<deviation>vendor-deviations</deviation></module>"
        if reordered
        else "<module><name>example-main</name><revision>2026-01-01</revision>"
        "<namespace>urn:example:main</namespace>"
        "<location>https://example.test/main.yang</location>"
        "<submodule><name>example-sub</name><revision>2026-01-01</revision>"
        "<location>https://example.test/sub.yang</location></submodule>"
        f"{features}<deviation>vendor-deviations</deviation></module>"
        "<module><name>vendor-deviations</name><revision>2026-01-02</revision>"
        "<namespace>urn:vendor:deviations</namespace></module>"
    )
    return _library(
        f"<module-set><name>implemented</name>{modules}{extra}</module-set>"
        "<module-set><name>imports</name>"
        "<import-only-module><name>ietf-yang-types</name><revision>2013-07-15</revision>"
        "<namespace>urn:ietf:params:xml:ns:yang:ietf-yang-types</namespace>"
        "<submodule><name>types-extra</name></submodule>"
        "</import-only-module></module-set>"
        "<schema><name>complete</name><module-set>imports</module-set>"
        "<module-set>implemented</module-set></schema>"
        '<datastore><name xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">'
        "ds:running</name><schema>complete</schema></datastore>"
        "<content-id>complex-content</content-id>"
    )


def _assert_error(
    testcase: unittest.TestCase,
    payload: object,
    expected_code: str,
    *,
    limits: NetconfYangLibraryLimits | None = None,
) -> None:
    with testcase.assertRaises(NetconfYangLibraryError) as caught:
        parse_yang_library_reply(payload, limits=limits)  # type: ignore[arg-type]
    testcase.assertEqual(caught.exception.code, expected_code)


def _context() -> NetconfSshContext:
    return NetconfSshContext(
        endpoint_id="endpoint-yang-library",
        remote_host="192.0.2.30",
        remote_port=NETCONF_SSH_PORT,
        subsystem=NETCONF_SSH_SUBSYSTEM,
        host_key_verified=True,
        host_key_fingerprint="SHA256:fixture-yang-library",
        authenticated=True,
        credential_ref="credential-ref:yang-library",
    )


class _ScriptedSshTransport:
    def __init__(self) -> None:
        self.context = _context()
        self.writes: list[bytes] = []
        self.close_calls = 0
        self._reads: asyncio.Queue[bytes] = asyncio.Queue()

    def push(self, value: bytes) -> None:
        self._reads.put_nowait(value)

    async def open_subsystem(self, subsystem: str) -> None:
        if subsystem != NETCONF_SSH_SUBSYSTEM:
            raise AssertionError("unexpected subsystem")

    async def read(self, max_bytes: int) -> bytes:
        del max_bytes
        return await self._reads.get()

    async def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    async def close(self) -> None:
        self.close_calls += 1


async def _wait_until(predicate: object, *, turns: int = 200) -> None:
    for _ in range(turns):
        if predicate():  # type: ignore[operator]
            return
        await asyncio.sleep(0)
    raise AssertionError("condition did not become true")


class NetconfYangLibraryInventoryTests(unittest.TestCase):
    def test_profile_binds_sources_fixture_rfc_and_limits(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(profile["schema_version"], "netconf-yang-library-profile/v1")
        self.assertEqual(profile["verifies"], ["FR-NCF-006"])
        self.assertEqual(profile["rfc_contract"]["document"], "RFC8525")
        self.assertEqual(
            profile["source_sha256"],
            hashlib.sha256(
                (_ROOT / "src/netverify/netconf/yang_library.py").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            profile["test_sha256"],
            hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        )
        self.assertEqual(
            profile["fixture_manifest_sha256"],
            hashlib.sha256(
                (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            profile["fixture_sha256"],
            hashlib.sha256(_wire("yang-library-reply.wire")).hexdigest(),
        )
        self.assertEqual(profile["limits"], asdict(NetconfYangLibraryLimits()))
        self.assertFalse(profile["network_side_effects"])
        self.assertFalse(profile["device_side_effects"])

    def test_golden_fixture_inventory_preserves_exact_raw_xml(self) -> None:
        message = _fixture_message()

        inventory = parse_yang_library_reply(message)

        self.assertEqual(inventory.content_id, "netverify-fixture-content-1")
        self.assertEqual(len(inventory.module_sets), 1)
        self.assertEqual(inventory.module_sets[0].name, "complete")
        module = inventory.modules[0]
        self.assertEqual(module.name, "ietf-netconf")
        self.assertEqual(module.revision, "2011-06-01")
        self.assertEqual(module.features, ("candidate", "confirmed-commit", "validate"))
        self.assertEqual(module.deviations, ())
        self.assertEqual(module.conformance, NetconfYangModuleConformance.IMPLEMENTED)
        self.assertEqual(inventory.schemas[0].module_sets, ("complete",))
        self.assertEqual(inventory.datastores[0].name, "ds:running")
        self.assertEqual(inventory.raw_reply_xml, message.payload)
        self.assertIn(b"<yang-library", inventory.raw_library_xml)
        self.assertEqual(
            inventory.raw_reply_sha256,
            hashlib.sha256(message.payload).hexdigest(),
        )
        self.assertEqual(
            inventory.raw_library_sha256,
            hashlib.sha256(inventory.raw_library_xml).hexdigest(),
        )
        self.assertRegex(inventory.inventory_hash, r"^[0-9a-f]{64}$")
        self.assertEqual(inventory.unknown_xml, ())

    def test_full_rfc8525_shape_is_normalized_into_a_semantic_hash(self) -> None:
        first = parse_yang_library_reply(_reply(_complex_library()))
        second = parse_yang_library_reply(
            _reply(_complex_library(reordered=True), message_id="another-id")
        )

        self.assertEqual(first.inventory_hash, second.inventory_hash)
        self.assertNotEqual(first.raw_reply_sha256, second.raw_reply_sha256)
        self.assertEqual([item.name for item in first.module_sets], ["implemented", "imports"])
        implemented = first.module_sets[0].modules
        main = next(module for module in implemented if module.name == "example-main")
        self.assertEqual(main.features, ("alpha", "beta"))
        self.assertEqual(main.deviations, ("vendor-deviations",))
        self.assertEqual(main.submodules[0].name, "example-sub")
        imported = first.module_sets[1].modules[0]
        self.assertEqual(imported.conformance, NetconfYangModuleConformance.IMPORT_ONLY)
        self.assertEqual(imported.revision, "2013-07-15")
        self.assertEqual(first.schemas[0].module_sets, ("implemented", "imports"))

    def test_semantic_content_change_changes_inventory_hash(self) -> None:
        first = parse_yang_library_reply(_reply(_simple_library(content_id="content-1")))
        second = parse_yang_library_reply(_reply(_simple_library(content_id="content-2")))
        third = parse_yang_library_reply(
            _reply(
                _simple_library().replace(
                    "<feature>validate</feature>",
                    "<feature>writable-running</feature>",
                )
            )
        )

        self.assertNotEqual(first.inventory_hash, second.inventory_hash)
        self.assertNotEqual(first.inventory_hash, third.inventory_hash)

    def test_foreign_and_future_xml_fragments_are_preserved_exactly(self) -> None:
        vendor = (
            '<vendor:metadata xmlns:vendor="urn:vendor:yang-meta" flag="A">'
            "<vendor:item>raw &amp; exact</vendor:item></vendor:metadata>"
        )
        future = "<future-node><value>future</value></future-node>"
        opaque = '<opaque xmlns="urn:vendor:opaque"><x/></opaque>'
        payload = _reply(
            _simple_library(extra=vendor + future),
            extra_data=opaque,
        )

        inventory = parse_yang_library_reply(payload)

        self.assertEqual(inventory.raw_reply_xml, payload)
        self.assertEqual(len(inventory.unknown_xml), 3)
        by_namespace = {fragment.namespace: fragment for fragment in inventory.unknown_xml}
        self.assertEqual(by_namespace["urn:vendor:yang-meta"].raw_xml, vendor.encode())
        self.assertEqual(by_namespace["urn:vendor:opaque"].raw_xml, opaque.encode())
        self.assertEqual(
            by_namespace[YANG_LIBRARY_NAMESPACE].raw_xml,
            future.encode(),
        )
        for fragment in inventory.unknown_xml:
            self.assertIsInstance(fragment, NetconfUnknownXml)
            self.assertEqual(fragment.sha256, hashlib.sha256(fragment.raw_xml).hexdigest())
        self.assertEqual(
            inventory.unknown_namespaces,
            (
                YANG_LIBRARY_NAMESPACE,
                "urn:vendor:opaque",
                "urn:vendor:yang-meta",
            ),
        )

    def test_unknown_fragment_bytes_participate_in_inventory_hash(self) -> None:
        first = parse_yang_library_reply(
            _reply(_simple_library(extra='<v:metadata xmlns:v="urn:vendor:meta">one</v:metadata>'))
        )
        second = parse_yang_library_reply(
            _reply(_simple_library(extra='<v:metadata xmlns:v="urn:vendor:meta">two</v:metadata>'))
        )

        self.assertNotEqual(first.inventory_hash, second.inventory_hash)

        stamped_one = parse_yang_library_reply(
            _reply(
                _simple_library().replace(
                    "<content-id>",
                    '<content-id xmlns:m="urn:vendor:metadata" m:stamp="one">',
                )
            )
        )
        stamped_two = parse_yang_library_reply(
            _reply(
                _simple_library().replace(
                    "<content-id>",
                    '<content-id xmlns:m="urn:vendor:metadata" m:stamp="two">',
                )
            )
        )
        self.assertEqual(stamped_one.unknown_xml[0].local_name, "content-id")
        self.assertNotEqual(stamped_one.inventory_hash, stamped_two.inventory_hash)

    def test_source_types_and_rpc_errors_are_handled(self) -> None:
        message = _fixture_message()
        from netverify.netconf import NetconfRpcError, NetconfRpcReply

        reply = NetconfRpcReply(message=message, result_names=("data",), errors=())
        self.assertEqual(
            parse_yang_library_reply(reply).inventory_hash,
            parse_yang_library_reply(message).inventory_hash,
        )
        error = NetconfRpcError(
            error_type="protocol",
            error_tag="operation-failed",
            error_severity="error",
            error_app_tag=None,
            error_path=None,
            error_message="failed",
            error_message_language="en",
            error_info_xml=None,
        )
        _assert_error(
            self,
            NetconfRpcReply(message=message, result_names=("rpc-error",), errors=(error,)),
            "NETCONF_YANG_LIBRARY_RPC_ERROR",
        )
        with self.assertRaises(TypeError):
            parse_yang_library_reply(object())  # type: ignore[arg-type]

    def test_invalid_envelope_encoding_markup_and_cardinality_fail_closed(self) -> None:
        cases = (
            (b"", "NETCONF_YANG_LIBRARY_XML_EMPTY"),
            (b"\xff", "NETCONF_YANG_LIBRARY_ENCODING_INVALID"),
            (
                b'<!DOCTYPE x [<!ENTITY e "x">]><x/>',
                "NETCONF_YANG_LIBRARY_DTD_FORBIDDEN",
            ),
            (b"<broken>", "NETCONF_YANG_LIBRARY_XML_INVALID"),
            (
                b'<rpc-reply xmlns="urn:wrong" message-id="1"/>',
                "NETCONF_YANG_LIBRARY_RPC_REPLY_REQUIRED",
            ),
            (
                f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}"><data/></rpc-reply>'.encode(),
                "NETCONF_YANG_LIBRARY_RPC_REPLY_REQUIRED",
            ),
            (
                (
                    f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="1">'
                    "<rpc-error><error-type>protocol</error-type></rpc-error></rpc-reply>"
                ).encode(),
                "NETCONF_YANG_LIBRARY_RPC_ERROR",
            ),
            (
                (
                    f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="1">'
                    f"<data>{_simple_library()}{_simple_library()}</data></rpc-reply>"
                ).encode(),
                "NETCONF_YANG_LIBRARY_COUNT_INVALID",
            ),
            (
                _reply(_library("<module-set><name>x</name></module-set>")),
                "NETCONF_YANG_LIBRARY_FIELD_REQUIRED",
            ),
            (
                _reply(_library("<content-id>a</content-id><content-id>b</content-id>")),
                "NETCONF_YANG_LIBRARY_FIELD_DUPLICATE",
            ),
        )
        for payload, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                _assert_error(self, payload, expected_code)

    def test_duplicate_keys_and_values_are_rejected(self) -> None:
        cases = (
            (
                _library(
                    "<module-set><name>same</name></module-set>"
                    "<module-set><name>same</name></module-set>"
                    "<content-id>x</content-id>"
                ),
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
            ),
            (
                _simple_library().replace(
                    "<feature>validate</feature>",
                    "<feature>candidate</feature>",
                ),
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
            ),
            (
                _library(
                    "<module-set><name>same</name>"
                    "<module><name>duplicate</name><revision>2026-01-01</revision>"
                    "<namespace>urn:example:one</namespace></module>"
                    "<module><name>duplicate</name><revision>2026-01-02</revision>"
                    "<namespace>urn:example:two</namespace></module>"
                    "</module-set><content-id>x</content-id>"
                ),
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
            ),
            (
                _simple_library().replace(
                    "<schema><name>complete</name>",
                    "<schema><name>complete</name><name>duplicate</name>",
                ),
                "NETCONF_YANG_LIBRARY_FIELD_DUPLICATE",
            ),
            (
                _simple_library().replace(
                    "<content-id>",
                    "<datastore><name>ds:running</name><schema>complete</schema></datastore>"
                    "<content-id>",
                ),
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
            ),
        )
        for library, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                _assert_error(self, _reply(library), expected_code)

    def test_identifiers_revisions_namespaces_and_leaf_shapes_are_validated(self) -> None:
        cases = (
            (
                _simple_library().replace("ietf-netconf", "bad:name", 1),
                "NETCONF_YANG_LIBRARY_IDENTIFIER_INVALID",
            ),
            (
                _simple_library().replace("2011-06-01", "2011-02-30"),
                "NETCONF_YANG_LIBRARY_REVISION_INVALID",
            ),
            (
                _simple_library().replace(
                    "urn:ietf:params:xml:ns:netconf:base:1.0",
                    "urn:bad namespace",
                ),
                "NETCONF_YANG_LIBRARY_NAMESPACE_INVALID",
            ),
            (
                _simple_library().replace(
                    "<name>ietf-netconf</name>",
                    "<name><nested/></name>",
                ),
                "NETCONF_YANG_LIBRARY_FIELD_INVALID",
            ),
            (
                _library(
                    "<module-set><name>x</name><import-only-module>"
                    "<name>types</name><namespace>urn:types</namespace>"
                    "</import-only-module></module-set><content-id>x</content-id>"
                ),
                "NETCONF_YANG_LIBRARY_FIELD_REQUIRED",
            ),
        )
        for library, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                _assert_error(self, _reply(library), expected_code)

    def test_broken_deviation_schema_and_datastore_references_are_rejected(self) -> None:
        cases = (
            _simple_library().replace(
                "</module>",
                "<deviation>missing-deviation-module</deviation></module>",
                1,
            ),
            _simple_library().replace(
                "</module>",
                "<deviation>ietf-netconf</deviation></module>",
                1,
            ),
            _simple_library().replace(
                "<module-set>complete</module-set></schema>",
                "<module-set>missing</module-set></schema>",
            ),
            _simple_library().replace(
                "<schema>complete</schema></datastore>",
                "<schema>missing</schema></datastore>",
            ),
            _library(
                "<module-set><name>cycle</name>"
                "<module><name>a</name><namespace>urn:a</namespace>"
                "<deviation>b</deviation></module>"
                "<module><name>b</name><namespace>urn:b</namespace>"
                "<deviation>c</deviation></module>"
                "<module><name>c</name><namespace>urn:c</namespace>"
                "<deviation>a</deviation></module>"
                "</module-set><content-id>x</content-id>"
            ),
        )
        for library in cases:
            with self.subTest(library=library[:80]):
                _assert_error(
                    self,
                    _reply(library),
                    "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
                )

        chain_length = 1100

        def chain_module(index: int, target: str | None) -> str:
            deviation = f"<deviation>{target}</deviation>" if target else ""
            return (
                f"<module><name>m{index}</name><namespace>urn:m:{index}</namespace>"
                f"{deviation}</module>"
            )

        acyclic_modules = [
            chain_module(index, f"m{index + 1}" if index + 1 < chain_length else None)
            for index in range(chain_length)
        ]
        acyclic = _library(
            "<module-set><name>long-chain</name>"
            f"{''.join(acyclic_modules)}</module-set><content-id>x</content-id>"
        )
        self.assertEqual(len(parse_yang_library_reply(_reply(acyclic)).modules), chain_length)

        acyclic_modules[-1] = chain_module(chain_length - 1, "m0")
        cyclic = _library(
            "<module-set><name>long-cycle</name>"
            f"{''.join(acyclic_modules)}</module-set><content-id>x</content-id>"
        )
        _assert_error(
            self,
            _reply(cyclic),
            "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
        )

    def test_repeated_implemented_module_must_match_across_module_sets(self) -> None:
        first_module = (
            "<module><name>shared</name><revision>2026-01-01</revision>"
            "<namespace>urn:example:shared</namespace><feature>enabled</feature></module>"
        )
        consistent = _library(
            f"<module-set><name>one</name>{first_module}</module-set>"
            f"<module-set><name>two</name>{first_module}</module-set>"
            "<content-id>x</content-id>"
        )
        self.assertEqual(len(parse_yang_library_reply(_reply(consistent)).module_sets), 2)

        second_module = first_module.replace(
            "<feature>enabled</feature>",
            "<feature>different</feature>",
        )
        library = _library(
            f"<module-set><name>one</name>{first_module}</module-set>"
            f"<module-set><name>two</name>{second_module}</module-set>"
            "<content-id>x</content-id>"
        )
        _assert_error(
            self,
            _reply(library),
            "NETCONF_YANG_LIBRARY_MODULE_INCONSISTENT",
        )

    def test_structural_and_inventory_hard_limits_are_enforced(self) -> None:
        base = NetconfYangLibraryLimits()
        cases = (
            (
                _reply(_simple_library()),
                replace(base, max_reply_bytes=64, max_unknown_xml_bytes=64),
                "NETCONF_YANG_LIBRARY_SIZE_LIMIT",
            ),
            (
                _reply(_simple_library()),
                replace(base, max_nodes=4),
                "NETCONF_YANG_LIBRARY_NODE_LIMIT",
            ),
            (
                _reply(_simple_library()),
                replace(base, max_depth=3),
                "NETCONF_YANG_LIBRARY_DEPTH_LIMIT",
            ),
            (
                _reply(_simple_library(content_id="long-content")),
                replace(base, max_field_bytes=4),
                "NETCONF_YANG_LIBRARY_FIELD_LIMIT",
            ),
            (
                _reply(
                    _library(
                        "<module-set><name>a</name></module-set>"
                        "<module-set><name>b</name></module-set>"
                        "<content-id>x</content-id>"
                    )
                ),
                replace(base, max_module_sets=1),
                "NETCONF_YANG_LIBRARY_MODULE_SET_LIMIT",
            ),
            (
                _reply(_complex_library()),
                replace(base, max_modules=1),
                "NETCONF_YANG_LIBRARY_MODULE_LIMIT",
            ),
            (
                _reply(_complex_library()),
                replace(base, max_submodules=1),
                "NETCONF_YANG_LIBRARY_SUBMODULE_LIMIT",
            ),
            (
                _reply(_complex_library()),
                replace(base, max_locations=1),
                "NETCONF_YANG_LIBRARY_LOCATION_LIMIT",
            ),
            (
                _reply(_complex_library()),
                replace(base, max_features=1),
                "NETCONF_YANG_LIBRARY_FEATURE_LIMIT",
            ),
            (
                _reply(
                    _complex_library().replace(
                        "<deviation>vendor-deviations</deviation>",
                        "<deviation>vendor-deviations</deviation>"
                        "<deviation>example-main</deviation>",
                    )
                ),
                replace(base, max_deviations=1),
                "NETCONF_YANG_LIBRARY_DEVIATION_LIMIT",
            ),
            (
                _reply(
                    _simple_library().replace(
                        "<datastore>",
                        "<schema><name>second</name><module-set>complete</module-set></schema>"
                        "<datastore>",
                    )
                ),
                replace(base, max_schemas=1),
                "NETCONF_YANG_LIBRARY_SCHEMA_LIMIT",
            ),
            (
                _reply(
                    _simple_library().replace(
                        "<content-id>",
                        "<datastore><name>ds:candidate</name><schema>complete</schema></datastore>"
                        "<content-id>",
                    )
                ),
                replace(base, max_datastores=1),
                "NETCONF_YANG_LIBRARY_DATASTORE_LIMIT",
            ),
            (
                _reply(_simple_library(extra='<a xmlns="urn:a"/><b xmlns="urn:b"/>')),
                replace(base, max_unknown_fragments=1),
                "NETCONF_YANG_LIBRARY_UNKNOWN_LIMIT",
            ),
            (
                _reply(_simple_library(extra='<a xmlns="urn:a">unknown-data</a>')),
                replace(base, max_unknown_xml_bytes=8),
                "NETCONF_YANG_LIBRARY_UNKNOWN_SIZE_LIMIT",
            ),
        )
        for payload, limits, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                _assert_error(self, payload, expected_code, limits=limits)

    def test_limits_reject_boolean_zero_and_inconsistent_values(self) -> None:
        for field_name in NetconfYangLibraryLimits.__dataclass_fields__:
            with self.subTest(field_name=field_name):
                values = {field_name: 0}
                with self.assertRaises(ValueError):
                    NetconfYangLibraryLimits(**values)
        with self.assertRaises(ValueError):
            NetconfYangLibraryLimits(max_nodes=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NetconfYangLibraryLimits(max_reply_bytes=16, max_unknown_xml_bytes=17)


class NetconfYangLibrarySessionIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_session_reply_flows_into_inventory_without_losing_raw_xml(self) -> None:
        transport = _ScriptedSshTransport()
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
        )
        open_task = asyncio.create_task(session.start())
        await _wait_until(lambda: len(transport.writes) == 1)
        transport.push(_wire("server-hello-base11.wire"))
        peer_hello = await open_task

        builder = NetconfReadRequestBuilder.from_hello(peer_hello)
        request = builder.get(
            "601",
            request_filter=NetconfSubtreeFilter(
                f'<yang-library xmlns="{YANG_LIBRARY_NAMESPACE}"/>'
            ),
        )
        rpc_task = asyncio.create_task(session.rpc(request))
        await _wait_until(lambda: len(transport.writes) == 2)
        transport.push(_wire("yang-library-reply.wire"))
        reply = await rpc_task

        inventory = parse_yang_library_reply(reply)

        self.assertEqual(inventory.content_id, "netverify-fixture-content-1")
        self.assertEqual(reply.message.message_id, "601")
        self.assertEqual(inventory.raw_reply_xml, reply.message.payload)
        self.assertEqual(len(inventory.modules), 1)
        await session.close()
        self.assertEqual(transport.close_calls, 1)


if __name__ == "__main__":
    unittest.main()
