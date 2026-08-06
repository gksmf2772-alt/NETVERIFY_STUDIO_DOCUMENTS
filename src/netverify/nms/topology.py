"""Bounded POST-V1 discovery/topology snapshots without active network scanning."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from enum import Enum

from netverify.snmp import SnmpVarBind

_LLDP_LOC_PORT_ENTRY = (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1)
_LLDP_REM_ENTRY = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1)


class NmsTopologyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


class NmsTopologySourceKind(str, Enum):
    LLDP = "LLDP"
    CDP = "CDP"
    STATIC_IMPORT = "STATIC_IMPORT"


class NmsTopologyNodeState(str, Enum):
    INVENTORY = "INVENTORY"
    DISCOVERED = "DISCOVERED"
    IDENTITY_CONFLICT = "IDENTITY_CONFLICT"


class NmsTopologyLinkState(str, Enum):
    BIDIRECTIONAL = "BIDIRECTIONAL"
    ONE_SIDED = "ONE_SIDED"
    STALE = "STALE"
    CONFLICT = "CONFLICT"


@dataclass(frozen=True, slots=True)
class NmsTopologyProfile:
    profile_id: str
    allowed_sources: tuple[NmsTopologySourceKind, ...]
    max_inventory_devices: int = 10_000
    max_observations: int = 100_000
    max_nodes: int = 200_000
    max_links: int = 200_000
    max_future_skew_ns: int = 300_000_000_000

    def __post_init__(self) -> None:
        _text(self.profile_id, "topology profile ID")
        if not self.allowed_sources or len(set(self.allowed_sources)) != len(self.allowed_sources):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_PROFILE_INVALID",
                "allowed topology sources must be non-empty and unique",
            )
        if any(not isinstance(item, NmsTopologySourceKind) for item in self.allowed_sources):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_PROFILE_INVALID", "topology source kind is invalid"
            )
        for value, label in (
            (self.max_inventory_devices, "inventory device limit"),
            (self.max_observations, "observation limit"),
            (self.max_nodes, "node limit"),
            (self.max_links, "link limit"),
        ):
            _positive_int(value, label)
        if (
            isinstance(self.max_future_skew_ns, bool)
            or not isinstance(self.max_future_skew_ns, int)
            or self.max_future_skew_ns < 0
        ):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_PROFILE_INVALID",
                "future clock skew bound must be a non-negative integer",
            )

    @property
    def profile_sha256(self) -> str:
        return _json_hash(
            {
                "allowed_sources": sorted(item.value for item in self.allowed_sources),
                "max_future_skew_ns": self.max_future_skew_ns,
                "max_inventory_devices": self.max_inventory_devices,
                "max_links": self.max_links,
                "max_nodes": self.max_nodes,
                "max_observations": self.max_observations,
                "profile_id": self.profile_id,
            }
        )


@dataclass(frozen=True, slots=True)
class NmsTopologyInventoryDevice:
    device_id: str
    display_name: str
    chassis_ids: tuple[str, ...]
    management_addresses: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.device_id, "topology device ID")
        _text(self.display_name, "topology device display name")
        if not self.chassis_ids:
            raise NmsTopologyError(
                "NMS_TOPOLOGY_DEVICE_INVALID", "at least one chassis identity is required"
            )
        _unique_normalized(self.chassis_ids, "chassis identities")
        normalized_addresses = tuple(_ip_address(item) for item in self.management_addresses)
        if len(set(normalized_addresses)) != len(normalized_addresses):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_DEVICE_INVALID", "management addresses must be unique"
            )


@dataclass(frozen=True, slots=True)
class NmsTopologyObservation:
    observation_id: str
    source_kind: NmsTopologySourceKind
    local_device_id: str
    local_port_id: str
    remote_chassis_id: str
    remote_port_id: str
    observed_at_ns: int
    ttl_seconds: int
    raw_event_sha256: str
    remote_system_name: str | None = None
    remote_management_address: str | None = None

    def __post_init__(self) -> None:
        for value, label in (
            (self.observation_id, "topology observation ID"),
            (self.local_device_id, "local device ID"),
            (self.local_port_id, "local port ID"),
            (self.remote_chassis_id, "remote chassis ID"),
            (self.remote_port_id, "remote port ID"),
        ):
            _text(value, label)
        if not isinstance(self.source_kind, NmsTopologySourceKind):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_OBSERVATION_INVALID", "topology source kind is invalid"
            )
        if (
            isinstance(self.observed_at_ns, bool)
            or not isinstance(self.observed_at_ns, int)
            or self.observed_at_ns < 0
        ):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_OBSERVATION_INVALID",
                "observation timestamp must be a non-negative integer",
            )
        if (
            isinstance(self.ttl_seconds, bool)
            or not isinstance(self.ttl_seconds, int)
            or not 1 <= self.ttl_seconds <= 86_400
        ):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_OBSERVATION_INVALID",
                "observation TTL must be from 1 through 86400 seconds",
            )
        _sha256(self.raw_event_sha256, "topology raw event hash")
        if self.remote_system_name is not None:
            _text(self.remote_system_name, "remote system name")
        if self.remote_management_address is not None:
            _ip_address(self.remote_management_address)

    def is_stale(self, snapshot_at_ns: int) -> bool:
        return snapshot_at_ns >= self.observed_at_ns + self.ttl_seconds * 1_000_000_000


@dataclass(frozen=True, slots=True, order=True)
class NmsTopologyEndpoint:
    node_id: str
    port_id: str


@dataclass(frozen=True, slots=True)
class NmsTopologyNode:
    node_id: str
    state: NmsTopologyNodeState
    display_name: str
    device_id: str | None
    chassis_id: str
    management_addresses: tuple[str, ...]
    candidate_device_ids: tuple[str, ...]
    last_observed_at_ns: int | None


@dataclass(frozen=True, slots=True)
class NmsTopologyLink:
    link_id: str
    endpoint_a: NmsTopologyEndpoint
    endpoint_b: NmsTopologyEndpoint
    state: NmsTopologyLinkState
    source_kinds: tuple[NmsTopologySourceKind, ...]
    observation_ids: tuple[str, ...]
    raw_event_sha256s: tuple[str, ...]
    first_observed_at_ns: int
    last_observed_at_ns: int


@dataclass(frozen=True, slots=True)
class NmsTopologySnapshot:
    project_id: str
    discovery_run_id: str
    profile_id: str
    profile_sha256: str
    snapshot_at_ns: int
    nodes: tuple[NmsTopologyNode, ...]
    links: tuple[NmsTopologyLink, ...]
    observation_count: int
    stale_observation_count: int
    snapshot_sha256: str


@dataclass(frozen=True, slots=True)
class NmsLldpDiscoveryResult:
    local_device_id: str
    observed_at_ns: int
    ttl_seconds: int
    source_snapshot_sha256: str
    observations: tuple[NmsTopologyObservation, ...]


@dataclass(frozen=True, slots=True)
class NmsTopologyDiff:
    before_snapshot_sha256: str
    after_snapshot_sha256: str
    added_node_ids: tuple[str, ...]
    removed_node_ids: tuple[str, ...]
    changed_node_ids: tuple[str, ...]
    added_link_ids: tuple[str, ...]
    removed_link_ids: tuple[str, ...]
    changed_link_ids: tuple[str, ...]
    diff_sha256: str


class NmsTopologyService:
    """Normalize already collected neighbor evidence into deterministic topology."""

    def __init__(self, profile: NmsTopologyProfile) -> None:
        if not isinstance(profile, NmsTopologyProfile):
            raise TypeError("profile must be NmsTopologyProfile")
        self._profile = profile

    def build_snapshot(
        self,
        *,
        project_id: str,
        discovery_run_id: str,
        inventory: Iterable[NmsTopologyInventoryDevice],
        observations: Iterable[NmsTopologyObservation],
        snapshot_at_ns: int,
    ) -> NmsTopologySnapshot:
        _text(project_id, "topology project ID")
        _text(discovery_run_id, "topology discovery run ID")
        if (
            isinstance(snapshot_at_ns, bool)
            or not isinstance(snapshot_at_ns, int)
            or snapshot_at_ns < 0
        ):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_SNAPSHOT_INVALID",
                "snapshot timestamp must be a non-negative integer",
            )
        devices = tuple(inventory)
        evidence = tuple(observations)
        if len(devices) > self._profile.max_inventory_devices:
            self._limit("inventory device")
        if len(evidence) > self._profile.max_observations:
            self._limit("observation")
        if any(not isinstance(item, NmsTopologyInventoryDevice) for item in devices):
            raise TypeError("inventory entries must be NmsTopologyInventoryDevice")
        if any(not isinstance(item, NmsTopologyObservation) for item in evidence):
            raise TypeError("observations must be NmsTopologyObservation")
        device_by_id = {item.device_id: item for item in devices}
        if len(device_by_id) != len(devices):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_DEVICE_DUPLICATE", "inventory device IDs must be unique"
            )
        observation_ids = [item.observation_id for item in evidence]
        if len(set(observation_ids)) != len(observation_ids):
            raise NmsTopologyError(
                "NMS_TOPOLOGY_OBSERVATION_DUPLICATE",
                "topology observation IDs must be unique",
            )
        allowed = set(self._profile.allowed_sources)
        for item in evidence:
            if item.source_kind not in allowed:
                raise NmsTopologyError(
                    "NMS_TOPOLOGY_SOURCE_NOT_ALLOWED",
                    f"source {item.source_kind.value} is not approved by the topology profile",
                )
            if item.local_device_id not in device_by_id:
                raise NmsTopologyError(
                    "NMS_TOPOLOGY_LOCAL_DEVICE_UNKNOWN",
                    "active/blind discovery is forbidden; local device must exist in inventory",
                )
            if item.observed_at_ns > snapshot_at_ns + self._profile.max_future_skew_ns:
                raise NmsTopologyError(
                    "NMS_TOPOLOGY_FUTURE_OBSERVATION",
                    "observation timestamp exceeds the approved future skew bound",
                )

        aliases = self._alias_candidates(devices)
        nodes = self._nodes(devices, evidence, aliases)
        if len(nodes) > self._profile.max_nodes:
            self._limit("node")
        links = self._links(evidence, aliases, snapshot_at_ns)
        if len(links) > self._profile.max_links:
            self._limit("link")
        payload = {
            "discovery_run_id": discovery_run_id,
            "links": [_encode(item) for item in links],
            "nodes": [_encode(item) for item in nodes],
            "observation_count": len(evidence),
            "profile_sha256": self._profile.profile_sha256,
            "project_id": project_id,
            "snapshot_at_ns": snapshot_at_ns,
            "stale_observation_count": sum(item.is_stale(snapshot_at_ns) for item in evidence),
        }
        return NmsTopologySnapshot(
            project_id=project_id,
            discovery_run_id=discovery_run_id,
            profile_id=self._profile.profile_id,
            profile_sha256=self._profile.profile_sha256,
            snapshot_at_ns=snapshot_at_ns,
            nodes=nodes,
            links=links,
            observation_count=len(evidence),
            stale_observation_count=sum(item.is_stale(snapshot_at_ns) for item in evidence),
            snapshot_sha256=_json_hash(payload),
        )

    @staticmethod
    def diff(before: NmsTopologySnapshot, after: NmsTopologySnapshot) -> NmsTopologyDiff:
        if not isinstance(before, NmsTopologySnapshot) or not isinstance(
            after, NmsTopologySnapshot
        ):
            raise TypeError("topology diff requires two snapshots")
        if before.project_id != after.project_id:
            raise NmsTopologyError(
                "NMS_TOPOLOGY_DIFF_PROJECT_MISMATCH",
                "topology snapshots belong to different projects",
            )
        before_nodes = {item.node_id: item for item in before.nodes}
        after_nodes = {item.node_id: item for item in after.nodes}
        before_links = {item.link_id: item for item in before.links}
        after_links = {item.link_id: item for item in after.links}
        added_nodes, removed_nodes, changed_nodes = _changes(
            before_nodes, after_nodes, _node_semantics
        )
        added_links, removed_links, changed_links = _changes(
            before_links, after_links, _link_semantics
        )
        payload = {
            "added_link_ids": added_links,
            "added_node_ids": added_nodes,
            "after_snapshot_sha256": after.snapshot_sha256,
            "before_snapshot_sha256": before.snapshot_sha256,
            "changed_link_ids": changed_links,
            "changed_node_ids": changed_nodes,
            "removed_link_ids": removed_links,
            "removed_node_ids": removed_nodes,
        }
        return NmsTopologyDiff(
            before.snapshot_sha256,
            after.snapshot_sha256,
            added_nodes,
            removed_nodes,
            changed_nodes,
            added_links,
            removed_links,
            changed_links,
            _json_hash(payload),
        )

    @staticmethod
    def _alias_candidates(
        devices: tuple[NmsTopologyInventoryDevice, ...],
    ) -> dict[str, tuple[str, ...]]:
        aliases: dict[str, set[str]] = {}
        for device in devices:
            values = list(device.chassis_ids)
            values.extend(device.management_addresses)
            for value in values:
                alias = _identity(value)
                aliases.setdefault(alias, set()).add(device.device_id)
        return {key: tuple(sorted(value)) for key, value in aliases.items()}

    def _nodes(
        self,
        devices: tuple[NmsTopologyInventoryDevice, ...],
        observations: tuple[NmsTopologyObservation, ...],
        aliases: dict[str, tuple[str, ...]],
    ) -> tuple[NmsTopologyNode, ...]:
        node_by_id: dict[str, NmsTopologyNode] = {}
        last_seen_by_device: dict[str, int] = {}
        for item in observations:
            last_seen_by_device[item.local_device_id] = max(
                last_seen_by_device.get(item.local_device_id, 0), item.observed_at_ns
            )
        for device in devices:
            node_by_id[f"device:{device.device_id}"] = NmsTopologyNode(
                node_id=f"device:{device.device_id}",
                state=NmsTopologyNodeState.INVENTORY,
                display_name=device.display_name,
                device_id=device.device_id,
                chassis_id=sorted(device.chassis_ids, key=_identity)[0],
                management_addresses=tuple(
                    sorted(_ip_address(item) for item in device.management_addresses)
                ),
                candidate_device_ids=(device.device_id,),
                last_observed_at_ns=last_seen_by_device.get(device.device_id),
            )
        remote_groups: dict[str, list[NmsTopologyObservation]] = {}
        for item in observations:
            remote_groups.setdefault(_identity(item.remote_chassis_id), []).append(item)
        for alias, items in remote_groups.items():
            candidates = aliases.get(alias, ())
            if len(candidates) == 1:
                device_id = candidates[0]
                previous = node_by_id[f"device:{device_id}"]
                node_by_id[previous.node_id] = NmsTopologyNode(
                    previous.node_id,
                    previous.state,
                    previous.display_name,
                    previous.device_id,
                    previous.chassis_id,
                    previous.management_addresses,
                    previous.candidate_device_ids,
                    max(
                        previous.last_observed_at_ns or 0,
                        max(item.observed_at_ns for item in items),
                    ),
                )
                continue
            node_id = (
                f"conflict:{hashlib.sha256(alias.encode()).hexdigest()}"
                if candidates
                else f"discovered:{hashlib.sha256(alias.encode()).hexdigest()}"
            )
            names = sorted(
                {item.remote_system_name for item in items if item.remote_system_name is not None}
            )
            addresses = sorted(
                {
                    _ip_address(item.remote_management_address)
                    for item in items
                    if item.remote_management_address is not None
                }
            )
            chassis_id = min(
                (item.remote_chassis_id for item in items),
                key=lambda value: (_identity(value), value),
            )
            node_by_id[node_id] = NmsTopologyNode(
                node_id=node_id,
                state=(
                    NmsTopologyNodeState.IDENTITY_CONFLICT
                    if candidates
                    else NmsTopologyNodeState.DISCOVERED
                ),
                display_name=names[0] if names else chassis_id,
                device_id=None,
                chassis_id=chassis_id,
                management_addresses=tuple(addresses),
                candidate_device_ids=candidates,
                last_observed_at_ns=max(item.observed_at_ns for item in items),
            )
        return tuple(sorted(node_by_id.values(), key=lambda item: item.node_id))

    def _links(
        self,
        observations: tuple[NmsTopologyObservation, ...],
        aliases: dict[str, tuple[str, ...]],
        snapshot_at_ns: int,
    ) -> tuple[NmsTopologyLink, ...]:
        grouped: dict[
            tuple[NmsTopologyEndpoint, NmsTopologyEndpoint], list[NmsTopologyObservation]
        ] = {}
        endpoint_neighbors: dict[NmsTopologyEndpoint, set[NmsTopologyEndpoint]] = {}
        directions: dict[
            tuple[NmsTopologyEndpoint, NmsTopologyEndpoint],
            set[tuple[NmsTopologyEndpoint, NmsTopologyEndpoint]],
        ] = {}
        for item in observations:
            local = NmsTopologyEndpoint(f"device:{item.local_device_id}", item.local_port_id)
            candidates = aliases.get(_identity(item.remote_chassis_id), ())
            remote_identity_sha256 = hashlib.sha256(
                _identity(item.remote_chassis_id).encode()
            ).hexdigest()
            if len(candidates) == 1:
                remote_node_id = f"device:{candidates[0]}"
            elif candidates:
                remote_node_id = f"conflict:{remote_identity_sha256}"
            else:
                remote_node_id = f"discovered:{remote_identity_sha256}"
            remote = NmsTopologyEndpoint(remote_node_id, item.remote_port_id)
            key = tuple(sorted((local, remote)))
            grouped.setdefault(key, []).append(item)
            directions.setdefault(key, set()).add((local, remote))
            endpoint_neighbors.setdefault(local, set()).add(remote)
            endpoint_neighbors.setdefault(remote, set()).add(local)
        conflicting_endpoints = {
            endpoint for endpoint, neighbors in endpoint_neighbors.items() if len(neighbors) > 1
        }
        links: list[NmsTopologyLink] = []
        for (endpoint_a, endpoint_b), items in grouped.items():
            direction_set = directions[(endpoint_a, endpoint_b)]
            is_conflict = (
                endpoint_a in conflicting_endpoints
                or endpoint_b in conflicting_endpoints
                or endpoint_a.node_id.startswith("conflict:")
                or endpoint_b.node_id.startswith("conflict:")
            )
            if is_conflict:
                state = NmsTopologyLinkState.CONFLICT
            elif all(item.is_stale(snapshot_at_ns) for item in items):
                state = NmsTopologyLinkState.STALE
            elif (endpoint_a, endpoint_b) in direction_set and (
                endpoint_b,
                endpoint_a,
            ) in direction_set:
                state = NmsTopologyLinkState.BIDIRECTIONAL
            else:
                state = NmsTopologyLinkState.ONE_SIDED
            link_id = _json_hash(
                {
                    "endpoint_a": asdict(endpoint_a),
                    "endpoint_b": asdict(endpoint_b),
                }
            )
            links.append(
                NmsTopologyLink(
                    link_id=link_id,
                    endpoint_a=endpoint_a,
                    endpoint_b=endpoint_b,
                    state=state,
                    source_kinds=tuple(
                        sorted({item.source_kind for item in items}, key=lambda value: value.value)
                    ),
                    observation_ids=tuple(sorted(item.observation_id for item in items)),
                    raw_event_sha256s=tuple(sorted(item.raw_event_sha256 for item in items)),
                    first_observed_at_ns=min(item.observed_at_ns for item in items),
                    last_observed_at_ns=max(item.observed_at_ns for item in items),
                )
            )
        return tuple(sorted(links, key=lambda item: item.link_id))

    @staticmethod
    def _limit(kind: str) -> None:
        raise NmsTopologyError(
            "NMS_TOPOLOGY_LIMIT_EXCEEDED", f"bounded topology {kind} limit exceeded"
        )


def topology_observations_from_lldp_snmp(
    varbinds: Iterable[SnmpVarBind],
    *,
    local_device_id: str,
    observed_at_ns: int,
    ttl_seconds: int,
    max_varbinds: int = 100_000,
    max_neighbors: int = 20_000,
) -> NmsLldpDiscoveryResult:
    """Convert one bounded LLDP-MIB walk snapshot into topology observations."""

    _text(local_device_id, "LLDP local device ID")
    if (
        isinstance(observed_at_ns, bool)
        or not isinstance(observed_at_ns, int)
        or observed_at_ns < 0
    ):
        raise NmsTopologyError(
            "NMS_LLDP_SNAPSHOT_INVALID", "LLDP observation timestamp must be non-negative"
        )
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not 1 <= ttl_seconds <= 86_400
    ):
        raise NmsTopologyError(
            "NMS_LLDP_SNAPSHOT_INVALID", "LLDP TTL must be from 1 through 86400 seconds"
        )
    _positive_int(max_varbinds, "LLDP varbind limit")
    _positive_int(max_neighbors, "LLDP neighbor limit")
    items = tuple(varbinds)
    if len(items) > max_varbinds:
        raise NmsTopologyError(
            "NMS_LLDP_LIMIT_EXCEEDED", "LLDP varbind snapshot exceeds the bounded limit"
        )
    if any(not isinstance(item, SnmpVarBind) for item in items):
        raise TypeError("LLDP discovery input must contain SnmpVarBind values")
    local_ports: dict[int, str] = {}
    remote_rows: dict[tuple[int, int, int], dict[int, SnmpVarBind]] = {}
    snapshot_items: list[dict[str, str]] = []
    for item in items:
        snapshot_items.append({"oid": item.oid_text, "raw": item.value.raw.hex()})
        if item.oid[: len(_LLDP_LOC_PORT_ENTRY)] == _LLDP_LOC_PORT_ENTRY:
            suffix = item.oid[len(_LLDP_LOC_PORT_ENTRY) :]
            if len(suffix) == 2 and suffix[0] == 3:
                local_ports[suffix[1]] = _lldp_identifier(_snmp_octets(item), subtype=None)
            continue
        if item.oid[: len(_LLDP_REM_ENTRY)] != _LLDP_REM_ENTRY:
            continue
        suffix = item.oid[len(_LLDP_REM_ENTRY) :]
        if len(suffix) != 4:
            raise NmsTopologyError(
                "NMS_LLDP_INDEX_INVALID", "LLDP remote table index must have three arcs"
            )
        column, time_mark, local_port_number, remote_index = suffix
        remote_rows.setdefault((time_mark, local_port_number, remote_index), {})[column] = item
    if len(remote_rows) > max_neighbors:
        raise NmsTopologyError(
            "NMS_LLDP_LIMIT_EXCEEDED", "LLDP neighbor snapshot exceeds the bounded limit"
        )
    observations: list[NmsTopologyObservation] = []
    for row_key, columns in sorted(remote_rows.items()):
        required = {4, 5, 6, 7}
        if not required <= set(columns):
            raise NmsTopologyError(
                "NMS_LLDP_ROW_INCOMPLETE",
                f"LLDP remote row {row_key} lacks chassis or port identity columns",
            )
        chassis_subtype = _snmp_int(columns[4])
        port_subtype = _snmp_int(columns[6])
        remote_chassis = _lldp_identifier(_snmp_octets(columns[5]), subtype=chassis_subtype)
        remote_port = _lldp_identifier(_snmp_octets(columns[7]), subtype=port_subtype)
        local_port_number = row_key[1]
        local_port = local_ports.get(local_port_number, f"lldp-local-port:{local_port_number}")
        remote_name = None
        if 9 in columns:
            remote_name = _lldp_identifier(_snmp_octets(columns[9]), subtype=None)
        row_payload = [
            {"oid": columns[column].oid_text, "raw": columns[column].value.raw.hex()}
            for column in sorted(columns)
        ]
        raw_hash = _json_hash(row_payload)
        observations.append(
            NmsTopologyObservation(
                observation_id=_json_hash(
                    {
                        "local_device_id": local_device_id,
                        "raw_event_sha256": raw_hash,
                        "row_index": row_key,
                    }
                ),
                source_kind=NmsTopologySourceKind.LLDP,
                local_device_id=local_device_id,
                local_port_id=local_port,
                remote_chassis_id=remote_chassis,
                remote_port_id=remote_port,
                observed_at_ns=observed_at_ns,
                ttl_seconds=ttl_seconds,
                raw_event_sha256=raw_hash,
                remote_system_name=remote_name,
            )
        )
    return NmsLldpDiscoveryResult(
        local_device_id=local_device_id,
        observed_at_ns=observed_at_ns,
        ttl_seconds=ttl_seconds,
        source_snapshot_sha256=_json_hash(sorted(snapshot_items, key=lambda item: item["oid"])),
        observations=tuple(observations),
    )


def _changes(
    before: dict, after: dict, semantics
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    before_ids = set(before)
    after_ids = set(after)
    changed = tuple(
        sorted(
            identity
            for identity in before_ids & after_ids
            if semantics(before[identity]) != semantics(after[identity])
        )
    )
    return tuple(sorted(after_ids - before_ids)), tuple(sorted(before_ids - after_ids)), changed


def _node_semantics(item: NmsTopologyNode) -> tuple:
    return (
        item.state,
        item.display_name,
        item.device_id,
        item.chassis_id,
        item.management_addresses,
        item.candidate_device_ids,
    )


def _link_semantics(item: NmsTopologyLink) -> tuple:
    return item.endpoint_a, item.endpoint_b, item.state, item.source_kinds


def _snmp_int(varbind: SnmpVarBind) -> int:
    value = varbind.value.value
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise NmsTopologyError(
            "NMS_LLDP_VALUE_INVALID", f"LLDP integer expected at {varbind.oid_text}"
        )
    return value


def _snmp_octets(varbind: SnmpVarBind) -> bytes:
    value = varbind.value.value
    if not isinstance(value, bytes) or not value:
        raise NmsTopologyError(
            "NMS_LLDP_VALUE_INVALID", f"LLDP octet string expected at {varbind.oid_text}"
        )
    if len(value) > 512:
        raise NmsTopologyError(
            "NMS_LLDP_VALUE_INVALID", f"LLDP value at {varbind.oid_text} exceeds 512 bytes"
        )
    return value


def _lldp_identifier(value: bytes, *, subtype: int | None) -> str:
    if subtype in {3, 4} and len(value) == 6:
        return ":".join(f"{item:02x}" for item in value)
    if subtype in {4, 5} and len(value) in {5, 17} and value[0] in {1, 2}:
        expected = 4 if value[0] == 1 else 16
        if len(value[1:]) == expected:
            return str(ipaddress.ip_address(value[1:]))
    try:
        text = value.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "hex:" + value.hex()
    text = text.strip()
    if not text or any(ord(character) < 32 for character in text):
        return "hex:" + value.hex()
    _text(text, "LLDP identifier")
    return text


def _encode(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "__dataclass_fields__"):
        return {key: _encode(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): _encode(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_encode(item) for item in value]
    return value


def _identity(value: str) -> str:
    _text(value, "topology identity")
    try:
        return f"ip:{_ip_address(value)}"
    except NmsTopologyError:
        return "id:" + " ".join(value.casefold().split())


def _unique_normalized(values: tuple[str, ...], label: str) -> None:
    normalized = tuple(_identity(item) for item in values)
    if len(set(normalized)) != len(normalized):
        raise NmsTopologyError("NMS_TOPOLOGY_DEVICE_INVALID", f"{label} must be unique")


def _ip_address(value: str | None) -> str:
    if value is None:
        raise NmsTopologyError("NMS_TOPOLOGY_ADDRESS_INVALID", "IP address is required")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as cause:
        raise NmsTopologyError(
            "NMS_TOPOLOGY_ADDRESS_INVALID", f"invalid topology IP address: {value}"
        ) from cause


def _text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise NmsTopologyError("NMS_TOPOLOGY_TEXT_INVALID", f"{label} is required")
    if len(value) > 512 or any(ord(character) < 32 for character in value):
        raise NmsTopologyError("NMS_TOPOLOGY_TEXT_INVALID", f"{label} is invalid")


def _positive_int(value: int, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise NmsTopologyError("NMS_TOPOLOGY_PROFILE_INVALID", f"{label} must be positive")


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise NmsTopologyError("NMS_TOPOLOGY_HASH_INVALID", f"{label} must be lowercase SHA-256")


def _json_hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
