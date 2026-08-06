from __future__ import annotations

import unittest

from netverify.nms import (
    NmsTopologyError,
    NmsTopologyInventoryDevice,
    NmsTopologyLinkState,
    NmsTopologyNodeState,
    NmsTopologyObservation,
    NmsTopologyProfile,
    NmsTopologyService,
    NmsTopologySourceKind,
    topology_observations_from_lldp_snmp,
)
from netverify.snmp import SnmpValue, SnmpVarBind

SECOND = 1_000_000_000


def device(device_id: str, chassis_id: str) -> NmsTopologyInventoryDevice:
    return NmsTopologyInventoryDevice(
        device_id=device_id,
        display_name=device_id.upper(),
        chassis_ids=(chassis_id,),
        management_addresses=(f"192.0.2.{1 if device_id == 'a' else 2}",),
    )


def observation(
    observation_id: str,
    local_device_id: str,
    local_port_id: str,
    remote_chassis_id: str,
    remote_port_id: str,
    *,
    observed_at_ns: int = 100 * SECOND,
    ttl_seconds: int = 120,
    remote_system_name: str | None = None,
) -> NmsTopologyObservation:
    return NmsTopologyObservation(
        observation_id=observation_id,
        source_kind=NmsTopologySourceKind.LLDP,
        local_device_id=local_device_id,
        local_port_id=local_port_id,
        remote_chassis_id=remote_chassis_id,
        remote_port_id=remote_port_id,
        observed_at_ns=observed_at_ns,
        ttl_seconds=ttl_seconds,
        raw_event_sha256=("a" if observation_id.endswith("1") else "b") * 64,
        remote_system_name=remote_system_name,
    )


class NmsTopologyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = NmsTopologyProfile(
            profile_id="lab-neighbors-v1",
            allowed_sources=(NmsTopologySourceKind.LLDP, NmsTopologySourceKind.CDP),
        )
        self.service = NmsTopologyService(self.profile)
        self.inventory = (device("a", "chassis-a"), device("b", "chassis-b"))

    def build(
        self,
        observations: tuple[NmsTopologyObservation, ...],
        *,
        snapshot_at_ns: int = 110 * SECOND,
    ):
        return self.service.build_snapshot(
            project_id="project-1",
            discovery_run_id="discovery-1",
            inventory=self.inventory,
            observations=observations,
            snapshot_at_ns=snapshot_at_ns,
        )

    def test_reciprocal_lldp_is_one_deterministic_bidirectional_link(self) -> None:
        first = observation("obs-1", "a", "ethernet-1/1", "chassis-b", "ethernet-2/1")
        second = observation("obs-2", "b", "ethernet-2/1", "chassis-a", "ethernet-1/1")

        snapshot = self.build((first, second))
        reversed_snapshot = self.build((second, first))

        self.assertEqual(snapshot.snapshot_sha256, reversed_snapshot.snapshot_sha256)
        self.assertEqual(len(snapshot.nodes), 2)
        self.assertEqual(len(snapshot.links), 1)
        link = snapshot.links[0]
        self.assertEqual(link.state, NmsTopologyLinkState.BIDIRECTIONAL)
        self.assertEqual(link.observation_ids, ("obs-1", "obs-2"))
        self.assertEqual(link.raw_event_sha256s, ("a" * 64, "b" * 64))
        self.assertFalse(hasattr(snapshot, "assignment"))

    def test_external_neighbor_and_expired_evidence_remain_visible_as_stale(self) -> None:
        evidence = observation(
            "obs-1",
            "a",
            "ethernet-1/2",
            "unmanaged-switch-7",
            "port-24",
            observed_at_ns=10 * SECOND,
            ttl_seconds=30,
            remote_system_name="edge-unmanaged",
        )

        snapshot = self.build((evidence,), snapshot_at_ns=50 * SECOND)

        discovered = next(node for node in snapshot.nodes if node.device_id is None)
        self.assertEqual(discovered.state, NmsTopologyNodeState.DISCOVERED)
        self.assertEqual(discovered.display_name, "edge-unmanaged")
        self.assertEqual(snapshot.links[0].state, NmsTopologyLinkState.STALE)
        self.assertEqual(snapshot.stale_observation_count, 1)

    def test_conflicting_local_port_is_preserved_and_diff_marks_state_change(self) -> None:
        to_b = observation("obs-1", "a", "ethernet-1/1", "chassis-b", "ethernet-2/1")
        to_c = observation("obs-2", "a", "ethernet-1/1", "chassis-c", "ethernet-3/1")
        one_sided = self.build((to_b,))
        conflict = self.build((to_b, to_c))

        self.assertEqual({link.state for link in conflict.links}, {NmsTopologyLinkState.CONFLICT})
        diff = self.service.diff(one_sided, conflict)
        self.assertEqual(len(diff.added_node_ids), 1)
        self.assertEqual(len(diff.added_link_ids), 1)
        self.assertEqual(diff.changed_link_ids, (one_sided.links[0].link_id,))

    def test_source_inventory_and_bound_gates_fail_before_snapshot(self) -> None:
        unapproved = NmsTopologyObservation(
            observation_id="static-1",
            source_kind=NmsTopologySourceKind.STATIC_IMPORT,
            local_device_id="a",
            local_port_id="p1",
            remote_chassis_id="chassis-b",
            remote_port_id="p2",
            observed_at_ns=100 * SECOND,
            ttl_seconds=60,
            raw_event_sha256="c" * 64,
        )
        with self.assertRaises(NmsTopologyError) as caught:
            self.build((unapproved,))
        self.assertEqual(caught.exception.code, "NMS_TOPOLOGY_SOURCE_NOT_ALLOWED")

        unknown_local = observation("obs-1", "unknown", "p1", "chassis-b", "p2")
        with self.assertRaises(NmsTopologyError) as caught:
            self.build((unknown_local,))
        self.assertEqual(caught.exception.code, "NMS_TOPOLOGY_LOCAL_DEVICE_UNKNOWN")

        limited = NmsTopologyService(
            NmsTopologyProfile(
                "bounded",
                (NmsTopologySourceKind.LLDP,),
                max_observations=1,
            )
        )
        with self.assertRaises(NmsTopologyError) as caught:
            limited.build_snapshot(
                project_id="project-1",
                discovery_run_id="discovery-1",
                inventory=self.inventory,
                observations=(
                    observation("obs-1", "a", "p1", "chassis-b", "p2"),
                    observation("obs-2", "b", "p2", "chassis-a", "p1"),
                ),
                snapshot_at_ns=110 * SECOND,
            )
        self.assertEqual(caught.exception.code, "NMS_TOPOLOGY_LIMIT_EXCEEDED")

    def test_lldp_mib_walk_adapter_feeds_topology_snapshot(self) -> None:
        local_prefix = (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1)
        remote_prefix = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1)

        def integer(oid: tuple[int, ...], value: int) -> SnmpVarBind:
            raw = value.to_bytes(1, "big")
            return SnmpVarBind(oid, SnmpValue("INTEGER", 2, value, raw, str(value)))

        def octets(oid: tuple[int, ...], value: bytes) -> SnmpVarBind:
            return SnmpVarBind(oid, SnmpValue("OCTET_STRING", 4, value, value, value.hex()))

        row = (7, 10, 1)
        varbinds = (
            octets((*local_prefix, 3, 10), b"ethernet-1/1"),
            integer((*remote_prefix, 4, *row), 7),
            octets((*remote_prefix, 5, *row), b"chassis-b"),
            integer((*remote_prefix, 6, *row), 5),
            octets((*remote_prefix, 7, *row), b"ethernet-2/1"),
            octets((*remote_prefix, 9, *row), b"B"),
        )

        discovery = topology_observations_from_lldp_snmp(
            tuple(reversed(varbinds)),
            local_device_id="a",
            observed_at_ns=100 * SECOND,
            ttl_seconds=120,
        )
        snapshot = self.build(discovery.observations)

        self.assertEqual(len(discovery.observations), 1)
        self.assertEqual(discovery.observations[0].local_port_id, "ethernet-1/1")
        self.assertEqual(discovery.observations[0].remote_chassis_id, "chassis-b")
        self.assertEqual(snapshot.links[0].state, NmsTopologyLinkState.ONE_SIDED)

        incomplete = tuple(item for item in varbinds if item.oid[len(remote_prefix)] != 7)
        with self.assertRaises(NmsTopologyError) as caught:
            topology_observations_from_lldp_snmp(
                incomplete,
                local_device_id="a",
                observed_at_ns=100 * SECOND,
                ttl_seconds=120,
            )
        self.assertEqual(caught.exception.code, "NMS_LLDP_ROW_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
