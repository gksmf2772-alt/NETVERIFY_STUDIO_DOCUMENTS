from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.snmp import (
    CounterTracker,
    MibRegistry,
    MibRegistryError,
    SnmpManager,
    SnmpMockAgent,
    SnmpTarget,
    SnmpVarBind,
    SnmpVersion,
    UdpSnmpTransport,
    integer_value,
    octet_string_value,
    parse_oid,
    unsigned_value,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_ROOT = Path(__file__).parents[1]
_FIXTURE_PATH = Path(__file__).parent / "fixtures" / "snmp" / "netverify-test-mib.json"
_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-mib-profile.json"


def _registry() -> MibRegistry:
    raw = _FIXTURE_PATH.read_bytes()
    registry = MibRegistry()
    registry.import_manifest(raw, expected_sha256=hashlib.sha256(raw).hexdigest())
    return registry


class MibRegistryTests(unittest.TestCase):
    def test_exact_hash_import_is_idempotent_and_rejects_unapproved_bytes(self) -> None:
        raw = _FIXTURE_PATH.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        registry = MibRegistry()

        first = registry.import_manifest(raw, expected_sha256=digest)
        second = registry.import_manifest(raw, expected_sha256=digest)

        self.assertIs(first, second)
        self.assertEqual(first.name, "NETVERIFY-TEST-MIB")
        with self.assertRaises(MibRegistryError) as mismatch:
            MibRegistry().import_manifest(raw, expected_sha256="0" * 64)
        self.assertEqual(mismatch.exception.code, "MIB_MANIFEST_HASH_MISMATCH")

    def test_module_and_oid_conflicts_fail_without_replacing_imported_symbols(self) -> None:
        raw = _FIXTURE_PATH.read_bytes()
        registry = _registry()
        changed = json.loads(raw)
        changed["revision"] = "2026-08-01"
        changed_raw = json.dumps(changed, sort_keys=True).encode()

        with self.assertRaises(MibRegistryError) as conflict:
            registry.import_manifest(
                changed_raw,
                expected_sha256=hashlib.sha256(changed_raw).hexdigest(),
            )

        self.assertEqual(conflict.exception.code, "MIB_MODULE_CONFLICT")
        self.assertEqual(registry.resolve("1.3.6.1.4.1.55555.10.0").symbol.revision, "2026-07-31")

    def test_scalar_resolution_preserves_provenance_and_numeric_oid(self) -> None:
        varbind = SnmpVarBind(
            parse_oid("1.3.6.1.4.1.55555.12.0"),
            integer_value(1),
        )

        payload = _registry().enrich_varbind(varbind, counter_scope="device-a")

        self.assertEqual(payload["oid"], "1.3.6.1.4.1.55555.12.0")
        self.assertEqual(payload["mib_module"], "NETVERIFY-TEST-MIB")
        self.assertEqual(payload["mib_symbol"], "nvTruth")
        self.assertEqual(payload["mib_revision"], "2026-07-31")
        self.assertEqual(payload["mib_source"], "local-approved-fixture")
        self.assertEqual(payload["mib_license"], "CC0-1.0")
        self.assertEqual(payload["mib_syntax"], "INTEGER")
        self.assertTrue(payload["mib_type_matches"])
        self.assertEqual(payload["textual_display"], "true")

    def test_table_indexes_and_textual_conventions_are_decoded(self) -> None:
        registry = _registry()
        interface = registry.enrich_varbind(
            SnmpVarBind(
                parse_oid("1.3.6.1.4.1.55555.20.1.2.7"),
                octet_string_value(b"uplink"),
            ),
            counter_scope="device-a",
        )
        address = registry.enrich_varbind(
            SnmpVarBind(
                parse_oid("1.3.6.1.4.1.55555.21.1.5.192.0.2.10.7"),
                integer_value(1),
            ),
            counter_scope="device-a",
        )

        self.assertEqual(interface["table_indexes"], [{"name": "ifIndex", "value": 7}])
        self.assertEqual(interface["textual_display"], "uplink")
        self.assertEqual(
            address["table_indexes"],
            [
                {"name": "address", "value": "192.0.2.10"},
                {"name": "ifIndex", "value": 7},
            ],
        )
        self.assertEqual(address["textual_display"], "active")

    def test_truncated_or_trailing_table_indexes_are_rejected(self) -> None:
        registry = _registry()

        with self.assertRaises(MibRegistryError) as truncated:
            registry.resolve("1.3.6.1.4.1.55555.21.1.5.192.0.2")
        with self.assertRaises(MibRegistryError) as trailing:
            registry.resolve("1.3.6.1.4.1.55555.20.1.2.7.8")

        self.assertEqual(truncated.exception.code, "MIB_INDEX_TRUNCATED")
        self.assertEqual(trailing.exception.code, "MIB_INDEX_TRAILING_ARCS")

    def test_counter32_and_counter64_wrap_are_distinct_from_reset(self) -> None:
        tracker = CounterTracker()
        oid32 = parse_oid("1.3.6.1.4.1.55555.10.0")
        oid64 = parse_oid("1.3.6.1.4.1.55555.11.0")

        self.assertEqual(
            tracker.observe(
                "device-a", oid32, unsigned_value("COUNTER32", (1 << 32) - 2)
            ).transition,
            "INITIAL",
        )
        wrapped32 = tracker.observe("device-a", oid32, unsigned_value("COUNTER32", 3))
        tracker.observe("device-a", oid64, unsigned_value("COUNTER64", (1 << 64) - 1))
        wrapped64 = tracker.observe("device-a", oid64, unsigned_value("COUNTER64", 4))
        tracker.observe("device-b", oid32, unsigned_value("COUNTER32", 100))
        reset = tracker.observe("device-b", oid32, unsigned_value("COUNTER32", 50))

        self.assertEqual((wrapped32.transition, wrapped32.delta), ("WRAP", 5))
        self.assertEqual((wrapped64.transition, wrapped64.delta), ("WRAP", 5))
        self.assertEqual((reset.transition, reset.delta), ("RESET", None))

    def test_unknown_oid_keeps_numeric_type_raw_and_display_without_symbol(self) -> None:
        varbind = SnmpVarBind(
            parse_oid("1.3.6.1.4.1.55555.99.0"),
            octet_string_value(b"opaque"),
        )

        payload = _registry().enrich_varbind(varbind, counter_scope="device-a")

        self.assertEqual(payload["oid"], "1.3.6.1.4.1.55555.99.0")
        self.assertIsNone(payload["mib_symbol"])
        self.assertIsNone(payload["mib_syntax"])
        self.assertEqual(payload["value"]["type"], "OCTET_STRING")
        self.assertEqual(payload["value"]["display"], "opaque")
        self.assertEqual(payload["value"]["raw_base64"], "b3BhcXVl")

    def test_profile_binds_mib_sources_fixture_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        for path in (
            "src/netverify/snmp/mib.py",
            "src/netverify/snmp/manager.py",
            "src/netverify/snmp/v3_manager.py",
            "src/netverify/snmp/__init__.py",
            "tests/fixtures/snmp/netverify-test-mib.json",
            "tests/test_snmp_mib.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


class MibObservationIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_loopback_observation_contains_mib_counter_and_index_metadata(self) -> None:
        temporary_directory = TemporaryDirectory()
        repository = SqliteRepository(Path(temporary_directory.name) / "snmp-mib.sqlite3")
        project_id = new_uuid7(unix_ms=1_720_400_000_000, random_bits=91)
        repository.add_project(
            ProjectRecord(
                id=project_id,
                name="snmp-mib-loopback",
                owner="operator",
                timezone="Asia/Seoul",
            )
        )
        agent = await SnmpMockAgent.start(
            {
                "1.3.6.1.4.1.55555.10.0": unsigned_value("COUNTER32", 42),
                "1.3.6.1.4.1.55555.12.0": integer_value(2),
                "1.3.6.1.4.1.55555.20.1.2.7": octet_string_value(b"uplink"),
                "1.3.6.1.4.1.55555.99.0": octet_string_value(b"unknown"),
            },
            community=b"private-test",
        )
        try:
            host, port = agent.local_address
            manager = SnmpManager(
                SnmpTarget(host, port, SnmpVersion.V2C, b"private-test"),
                UdpSnmpTransport(),
                project_id=project_id,
                store=repository,
                mib_registry=_registry(),
                counter_tracker=CounterTracker(),
            )

            await manager.get(
                (
                    "1.3.6.1.4.1.55555.10.0",
                    "1.3.6.1.4.1.55555.12.0",
                    "1.3.6.1.4.1.55555.20.1.2.7",
                    "1.3.6.1.4.1.55555.99.0",
                )
            )

            stored = repository.list_observations(project_id, protocol="snmp")
            payload = json.loads(stored[0].payload_json)
            by_oid = {varbind["oid"]: varbind for varbind in payload["varbinds"]}
            counter = by_oid["1.3.6.1.4.1.55555.10.0"]
            self.assertEqual(counter["mib_symbol"], "nvCounter32")
            self.assertEqual(counter["counter"]["transition"], "INITIAL")
            self.assertEqual(
                by_oid["1.3.6.1.4.1.55555.12.0"]["textual_display"],
                "false",
            )
            self.assertEqual(
                by_oid["1.3.6.1.4.1.55555.20.1.2.7"]["table_indexes"],
                [{"name": "ifIndex", "value": 7}],
            )
            self.assertIsNone(by_oid["1.3.6.1.4.1.55555.99.0"]["mib_symbol"])
        finally:
            await agent.close()
            repository.close()
            temporary_directory.cleanup()


if __name__ == "__main__":
    unittest.main()
