"""Typed build, Windows host, and DUT environment evidence."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class EnvironmentSnapshotError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ComponentRole(StrEnum):
    APP = "app"
    ENGINE = "engine"
    WORKER = "worker"


class OperationStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class SnapshotReason:
    code: str
    message: str

    def __post_init__(self) -> None:
        _required_text(self.code, "reason.code")
        _required_text(self.message, "reason.message")


@dataclass(frozen=True, slots=True)
class ComponentBuild:
    role: ComponentRole
    name: str
    version: str
    build_id: str
    commit_sha: str
    binary_sha256: str
    dependency_sha256: str
    sbom_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, ComponentRole):
            raise TypeError("role must be ComponentRole")
        for label in ("name", "version", "build_id", "commit_sha"):
            _required_text(getattr(self, label), label)
        for label in ("binary_sha256", "dependency_sha256", "sbom_sha256"):
            _sha256(getattr(self, label), label)


@dataclass(frozen=True, slots=True)
class VersionedAsset:
    name: str
    version: str
    sha256: str

    def __post_init__(self) -> None:
        _required_text(self.name, "asset.name")
        _required_text(self.version, "asset.version")
        _sha256(self.sha256, "asset.sha256")


@dataclass(frozen=True, slots=True)
class SupplyChainSnapshot:
    vendor_packs: tuple[VersionedAsset, ...]
    mibs: tuple[VersionedAsset, ...]
    yang_modules: tuple[VersionedAsset, ...]
    dictionaries: tuple[VersionedAsset, ...]
    o02_oracles: tuple[VersionedAsset, ...]

    def __post_init__(self) -> None:
        for label in (
            "vendor_packs",
            "mibs",
            "yang_modules",
            "dictionaries",
            "o02_oracles",
        ):
            values = getattr(self, label)
            _typed_nonempty_tuple(values, VersionedAsset, label)
            if len({(item.name, item.version) for item in values}) != len(values):
                raise EnvironmentSnapshotError(
                    "ENVIRONMENT_ASSET_DUPLICATE",
                    f"{label} identities must be unique",
                )


@dataclass(frozen=True, slots=True)
class WatchdogSnapshot:
    version: str
    binary_sha256: str
    api_version: str
    arm_schema_version: str
    arm_schema_sha256: str
    sbom_sha256: str
    o08_policy_version: str
    o08_policy_sha256: str
    signed_arm_receipt_sha256: str

    def __post_init__(self) -> None:
        for label in (
            "version",
            "api_version",
            "arm_schema_version",
            "o08_policy_version",
        ):
            _required_text(getattr(self, label), label)
        for label in (
            "binary_sha256",
            "arm_schema_sha256",
            "sbom_sha256",
            "o08_policy_sha256",
            "signed_arm_receipt_sha256",
        ):
            _sha256(getattr(self, label), label)


@dataclass(frozen=True, slots=True)
class NicOffload:
    name: str
    enabled: bool

    def __post_init__(self) -> None:
        _required_text(self.name, "offload.name")
        if not isinstance(self.enabled, bool):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_VALUE_INVALID",
                "offload.enabled must be a boolean",
            )


@dataclass(frozen=True, slots=True)
class NicSnapshot:
    name: str
    interface_index: int
    driver_name: str
    driver_version: str
    offloads: tuple[NicOffload, ...]
    mtu: int

    def __post_init__(self) -> None:
        _required_text(self.name, "nic.name")
        _positive_integer(self.interface_index, "nic.interface_index")
        _required_text(self.driver_name, "nic.driver_name")
        _required_text(self.driver_version, "nic.driver_version")
        _typed_nonempty_tuple(self.offloads, NicOffload, "nic.offloads")
        if len({item.name for item in self.offloads}) != len(self.offloads):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_NIC_OFFLOAD_DUPLICATE",
                "NIC offload names must be unique",
            )
        _positive_integer(self.mtu, "nic.mtu")


@dataclass(frozen=True, slots=True)
class RouteSnapshot:
    destination_prefix: str
    next_hop: str
    interface_index: int
    metric: int

    def __post_init__(self) -> None:
        _required_text(self.destination_prefix, "route.destination_prefix")
        _required_text(self.next_hop, "route.next_hop")
        _positive_integer(self.interface_index, "route.interface_index")
        _nonnegative_integer(self.metric, "route.metric")


@dataclass(frozen=True, slots=True)
class FirewallSnapshot:
    active_profiles: tuple[str, ...]
    rule_count: int
    policy_sha256: str

    def __post_init__(self) -> None:
        _text_tuple(self.active_profiles, "firewall.active_profiles", nonempty=True)
        _nonnegative_integer(self.rule_count, "firewall.rule_count")
        _sha256(self.policy_sha256, "firewall.policy_sha256")


@dataclass(frozen=True, slots=True)
class GpoSnapshot:
    applied_policy_ids: tuple[str, ...]
    snapshot_sha256: str

    def __post_init__(self) -> None:
        _text_tuple(self.applied_policy_ids, "gpo.applied_policy_ids", nonempty=False)
        _sha256(self.snapshot_sha256, "gpo.snapshot_sha256")


@dataclass(frozen=True, slots=True)
class WindowsSnapshot:
    edition: str
    build: str
    locale: str
    timezone: str
    cpu_model: str
    cpu_logical_processors: int
    ram_bytes: int
    nics: tuple[NicSnapshot, ...]
    routes: tuple[RouteSnapshot, ...]
    firewall: FirewallSnapshot
    gpo: GpoSnapshot

    def __post_init__(self) -> None:
        for label in ("edition", "build", "locale", "timezone", "cpu_model"):
            _required_text(getattr(self, label), label)
        _positive_integer(self.cpu_logical_processors, "cpu_logical_processors")
        _positive_integer(self.ram_bytes, "ram_bytes")
        _typed_nonempty_tuple(self.nics, NicSnapshot, "nics")
        _typed_nonempty_tuple(self.routes, RouteSnapshot, "routes")
        if not isinstance(self.firewall, FirewallSnapshot):
            raise TypeError("firewall must be FirewallSnapshot")
        if not isinstance(self.gpo, GpoSnapshot):
            raise TypeError("gpo must be GpoSnapshot")


@dataclass(frozen=True, slots=True)
class OperationOutcome:
    status: OperationStatus
    reason_code: str
    reason_message: str
    evidence_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.status, OperationStatus):
            raise TypeError("status must be OperationStatus")
        _required_text(self.reason_code, "outcome.reason_code")
        _required_text(self.reason_message, "outcome.reason_message")
        _sha256(self.evidence_sha256, "outcome.evidence_sha256")


@dataclass(frozen=True, slots=True)
class DutSnapshot:
    alias: str
    vendor: str
    product: str
    release: str
    features: tuple[str, ...]
    serial_alias: str
    before_config_sha256: str
    after_config_sha256: str
    oob_result: OperationOutcome
    rollback_result: OperationOutcome

    def __post_init__(self) -> None:
        for label in ("alias", "vendor", "product", "release", "serial_alias"):
            _required_text(getattr(self, label), label)
        _text_tuple(self.features, "features", nonempty=True)
        _sha256(self.before_config_sha256, "before_config_sha256")
        _sha256(self.after_config_sha256, "after_config_sha256")
        if not isinstance(self.oob_result, OperationOutcome):
            raise TypeError("oob_result must be OperationOutcome")
        if not isinstance(self.rollback_result, OperationOutcome):
            raise TypeError("rollback_result must be OperationOutcome")


@dataclass(frozen=True, slots=True)
class EnvironmentSnapshot:
    app: ComponentBuild
    engine: ComponentBuild
    workers: tuple[ComponentBuild, ...]
    supply_chain: SupplyChainSnapshot
    watchdog_required: bool
    watchdog: WatchdogSnapshot | None
    watchdog_reason: SnapshotReason | None
    windows: WindowsSnapshot
    duts: tuple[DutSnapshot, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.app, ComponentBuild) or self.app.role is not ComponentRole.APP:
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_COMPONENT_ROLE_INVALID", "app build must have app role"
            )
        if (
            not isinstance(self.engine, ComponentBuild)
            or self.engine.role is not ComponentRole.ENGINE
        ):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_COMPONENT_ROLE_INVALID", "engine build must have engine role"
            )
        _typed_nonempty_tuple(self.workers, ComponentBuild, "workers")
        if any(worker.role is not ComponentRole.WORKER for worker in self.workers):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_COMPONENT_ROLE_INVALID",
                "worker builds must have worker role",
            )
        if not isinstance(self.supply_chain, SupplyChainSnapshot):
            raise TypeError("supply_chain must be SupplyChainSnapshot")
        if not isinstance(self.watchdog_required, bool):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_VALUE_INVALID", "watchdog_required must be a boolean"
            )
        if self.watchdog_required:
            if not isinstance(self.watchdog, WatchdogSnapshot) or self.watchdog_reason is not None:
                raise EnvironmentSnapshotError(
                    "ENVIRONMENT_WATCHDOG_INVALID",
                    "required Watchdog needs a complete snapshot and no not-applicable reason",
                )
        elif self.watchdog is not None or not isinstance(self.watchdog_reason, SnapshotReason):
            raise EnvironmentSnapshotError(
                "ENVIRONMENT_WATCHDOG_INVALID",
                "non-required Watchdog needs a structured not-applicable reason only",
            )
        if not isinstance(self.windows, WindowsSnapshot):
            raise TypeError("windows must be WindowsSnapshot")
        _typed_nonempty_tuple(self.duts, DutSnapshot, "duts")


def environment_snapshot_to_payload(snapshot: EnvironmentSnapshot) -> dict[str, object]:
    if not isinstance(snapshot, EnvironmentSnapshot):
        raise TypeError("snapshot must be EnvironmentSnapshot")
    return {
        "app": _component_to_payload(snapshot.app),
        "duts": [_dut_to_payload(dut) for dut in snapshot.duts],
        "engine": _component_to_payload(snapshot.engine),
        "supply_chain": {
            "dictionaries": [_asset_to_payload(v) for v in snapshot.supply_chain.dictionaries],
            "mibs": [_asset_to_payload(v) for v in snapshot.supply_chain.mibs],
            "o02_oracles": [_asset_to_payload(v) for v in snapshot.supply_chain.o02_oracles],
            "vendor_packs": [_asset_to_payload(v) for v in snapshot.supply_chain.vendor_packs],
            "yang_modules": [_asset_to_payload(v) for v in snapshot.supply_chain.yang_modules],
        },
        "watchdog": None if snapshot.watchdog is None else _watchdog_to_payload(snapshot.watchdog),
        "watchdog_reason": (
            None
            if snapshot.watchdog_reason is None
            else _reason_to_payload(snapshot.watchdog_reason)
        ),
        "watchdog_required": snapshot.watchdog_required,
        "windows": _windows_to_payload(snapshot.windows),
        "workers": [_component_to_payload(worker) for worker in snapshot.workers],
    }


def environment_snapshot_from_payload(payload: object) -> EnvironmentSnapshot:
    root = _mapping(
        payload,
        {
            "app",
            "duts",
            "engine",
            "supply_chain",
            "watchdog",
            "watchdog_reason",
            "watchdog_required",
            "windows",
            "workers",
        },
        "environment",
    )
    supply = _mapping(
        root["supply_chain"],
        {"dictionaries", "mibs", "o02_oracles", "vendor_packs", "yang_modules"},
        "supply_chain",
    )
    watchdog_payload = root["watchdog"]
    watchdog_reason_payload = root["watchdog_reason"]
    return EnvironmentSnapshot(
        app=_component_from_payload(root["app"]),
        engine=_component_from_payload(root["engine"]),
        workers=tuple(_component_from_payload(v) for v in _sequence(root["workers"], "workers")),
        supply_chain=SupplyChainSnapshot(
            vendor_packs=_assets_from_payload(supply["vendor_packs"], "vendor_packs"),
            mibs=_assets_from_payload(supply["mibs"], "mibs"),
            yang_modules=_assets_from_payload(supply["yang_modules"], "yang_modules"),
            dictionaries=_assets_from_payload(supply["dictionaries"], "dictionaries"),
            o02_oracles=_assets_from_payload(supply["o02_oracles"], "o02_oracles"),
        ),
        watchdog_required=root["watchdog_required"],
        watchdog=(None if watchdog_payload is None else _watchdog_from_payload(watchdog_payload)),
        watchdog_reason=(
            None
            if watchdog_reason_payload is None
            else _reason_from_payload(watchdog_reason_payload)
        ),
        windows=_windows_from_payload(root["windows"]),
        duts=tuple(_dut_from_payload(v) for v in _sequence(root["duts"], "duts")),
    )


def _component_to_payload(value: ComponentBuild) -> dict[str, object]:
    return {
        "binary_sha256": value.binary_sha256,
        "build_id": value.build_id,
        "commit_sha": value.commit_sha,
        "dependency_sha256": value.dependency_sha256,
        "name": value.name,
        "role": value.role.value,
        "sbom_sha256": value.sbom_sha256,
        "version": value.version,
    }


def _component_from_payload(payload: object) -> ComponentBuild:
    value = _mapping(
        payload,
        {
            "binary_sha256",
            "build_id",
            "commit_sha",
            "dependency_sha256",
            "name",
            "role",
            "sbom_sha256",
            "version",
        },
        "component",
    )
    return ComponentBuild(
        role=_enum(ComponentRole, value["role"], "component.role"),
        name=value["name"],
        version=value["version"],
        build_id=value["build_id"],
        commit_sha=value["commit_sha"],
        binary_sha256=value["binary_sha256"],
        dependency_sha256=value["dependency_sha256"],
        sbom_sha256=value["sbom_sha256"],
    )


def _asset_to_payload(value: VersionedAsset) -> dict[str, object]:
    return {"name": value.name, "sha256": value.sha256, "version": value.version}


def _asset_from_payload(payload: object) -> VersionedAsset:
    value = _mapping(payload, {"name", "sha256", "version"}, "asset")
    return VersionedAsset(name=value["name"], version=value["version"], sha256=value["sha256"])


def _assets_from_payload(payload: object, label: str) -> tuple[VersionedAsset, ...]:
    return tuple(_asset_from_payload(value) for value in _sequence(payload, label))


def _watchdog_to_payload(value: WatchdogSnapshot) -> dict[str, object]:
    return {
        "api_version": value.api_version,
        "arm_schema_sha256": value.arm_schema_sha256,
        "arm_schema_version": value.arm_schema_version,
        "binary_sha256": value.binary_sha256,
        "o08_policy_sha256": value.o08_policy_sha256,
        "o08_policy_version": value.o08_policy_version,
        "sbom_sha256": value.sbom_sha256,
        "signed_arm_receipt_sha256": value.signed_arm_receipt_sha256,
        "version": value.version,
    }


def _watchdog_from_payload(payload: object) -> WatchdogSnapshot:
    value = _mapping(
        payload,
        {
            "api_version",
            "arm_schema_sha256",
            "arm_schema_version",
            "binary_sha256",
            "o08_policy_sha256",
            "o08_policy_version",
            "sbom_sha256",
            "signed_arm_receipt_sha256",
            "version",
        },
        "watchdog",
    )
    return WatchdogSnapshot(**value)


def _reason_to_payload(value: SnapshotReason) -> dict[str, object]:
    return {"code": value.code, "message": value.message}


def _reason_from_payload(payload: object) -> SnapshotReason:
    value = _mapping(payload, {"code", "message"}, "reason")
    return SnapshotReason(code=value["code"], message=value["message"])


def _windows_to_payload(value: WindowsSnapshot) -> dict[str, object]:
    return {
        "build": value.build,
        "cpu_logical_processors": value.cpu_logical_processors,
        "cpu_model": value.cpu_model,
        "edition": value.edition,
        "firewall": {
            "active_profiles": list(value.firewall.active_profiles),
            "policy_sha256": value.firewall.policy_sha256,
            "rule_count": value.firewall.rule_count,
        },
        "gpo": {
            "applied_policy_ids": list(value.gpo.applied_policy_ids),
            "snapshot_sha256": value.gpo.snapshot_sha256,
        },
        "locale": value.locale,
        "nics": [
            {
                "driver_name": nic.driver_name,
                "driver_version": nic.driver_version,
                "interface_index": nic.interface_index,
                "mtu": nic.mtu,
                "name": nic.name,
                "offloads": [{"enabled": item.enabled, "name": item.name} for item in nic.offloads],
            }
            for nic in value.nics
        ],
        "ram_bytes": value.ram_bytes,
        "routes": [
            {
                "destination_prefix": route.destination_prefix,
                "interface_index": route.interface_index,
                "metric": route.metric,
                "next_hop": route.next_hop,
            }
            for route in value.routes
        ],
        "timezone": value.timezone,
    }


def _windows_from_payload(payload: object) -> WindowsSnapshot:
    value = _mapping(
        payload,
        {
            "build",
            "cpu_logical_processors",
            "cpu_model",
            "edition",
            "firewall",
            "gpo",
            "locale",
            "nics",
            "ram_bytes",
            "routes",
            "timezone",
        },
        "windows",
    )
    firewall = _mapping(
        value["firewall"], {"active_profiles", "policy_sha256", "rule_count"}, "firewall"
    )
    gpo = _mapping(value["gpo"], {"applied_policy_ids", "snapshot_sha256"}, "gpo")
    nics = []
    for item in _sequence(value["nics"], "nics"):
        nic = _mapping(
            item,
            {"driver_name", "driver_version", "interface_index", "mtu", "name", "offloads"},
            "nic",
        )
        offloads = []
        for raw in _sequence(nic["offloads"], "nic.offloads"):
            offload = _mapping(raw, {"enabled", "name"}, "offload")
            offloads.append(NicOffload(name=offload["name"], enabled=offload["enabled"]))
        nics.append(
            NicSnapshot(
                name=nic["name"],
                interface_index=nic["interface_index"],
                driver_name=nic["driver_name"],
                driver_version=nic["driver_version"],
                offloads=tuple(offloads),
                mtu=nic["mtu"],
            )
        )
    routes = []
    for item in _sequence(value["routes"], "routes"):
        route = _mapping(
            item, {"destination_prefix", "interface_index", "metric", "next_hop"}, "route"
        )
        routes.append(RouteSnapshot(**route))
    return WindowsSnapshot(
        edition=value["edition"],
        build=value["build"],
        locale=value["locale"],
        timezone=value["timezone"],
        cpu_model=value["cpu_model"],
        cpu_logical_processors=value["cpu_logical_processors"],
        ram_bytes=value["ram_bytes"],
        nics=tuple(nics),
        routes=tuple(routes),
        firewall=FirewallSnapshot(
            active_profiles=tuple(
                _sequence(firewall["active_profiles"], "firewall.active_profiles")
            ),
            rule_count=firewall["rule_count"],
            policy_sha256=firewall["policy_sha256"],
        ),
        gpo=GpoSnapshot(
            applied_policy_ids=tuple(
                _sequence(gpo["applied_policy_ids"], "gpo.applied_policy_ids")
            ),
            snapshot_sha256=gpo["snapshot_sha256"],
        ),
    )


def _outcome_to_payload(value: OperationOutcome) -> dict[str, object]:
    return {
        "evidence_sha256": value.evidence_sha256,
        "reason_code": value.reason_code,
        "reason_message": value.reason_message,
        "status": value.status.value,
    }


def _outcome_from_payload(payload: object) -> OperationOutcome:
    value = _mapping(
        payload, {"evidence_sha256", "reason_code", "reason_message", "status"}, "outcome"
    )
    return OperationOutcome(
        status=_enum(OperationStatus, value["status"], "outcome.status"),
        reason_code=value["reason_code"],
        reason_message=value["reason_message"],
        evidence_sha256=value["evidence_sha256"],
    )


def _dut_to_payload(value: DutSnapshot) -> dict[str, object]:
    return {
        "after_config_sha256": value.after_config_sha256,
        "alias": value.alias,
        "before_config_sha256": value.before_config_sha256,
        "features": list(value.features),
        "oob_result": _outcome_to_payload(value.oob_result),
        "product": value.product,
        "release": value.release,
        "rollback_result": _outcome_to_payload(value.rollback_result),
        "serial_alias": value.serial_alias,
        "vendor": value.vendor,
    }


def _dut_from_payload(payload: object) -> DutSnapshot:
    value = _mapping(
        payload,
        {
            "after_config_sha256",
            "alias",
            "before_config_sha256",
            "features",
            "oob_result",
            "product",
            "release",
            "rollback_result",
            "serial_alias",
            "vendor",
        },
        "dut",
    )
    return DutSnapshot(
        alias=value["alias"],
        vendor=value["vendor"],
        product=value["product"],
        release=value["release"],
        features=tuple(_sequence(value["features"], "features")),
        serial_alias=value["serial_alias"],
        before_config_sha256=value["before_config_sha256"],
        after_config_sha256=value["after_config_sha256"],
        oob_result=_outcome_from_payload(value["oob_result"]),
        rollback_result=_outcome_from_payload(value["rollback_result"]),
    )


def _mapping(payload: object, expected: set[str], label: str) -> Mapping[str, object]:
    if not isinstance(payload, Mapping) or set(payload) != expected:
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_PAYLOAD_INVALID",
            f"{label} fields are incomplete or unknown",
        )
    return payload


def _sequence(payload: object, label: str) -> list[object] | tuple[object, ...]:
    if not isinstance(payload, list | tuple):
        raise EnvironmentSnapshotError("ENVIRONMENT_PAYLOAD_INVALID", f"{label} must be a sequence")
    return payload


def _enum[T: StrEnum](enum_type: type[T], value: object, label: str) -> T:
    try:
        return enum_type(value)
    except (TypeError, ValueError) as cause:
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_VALUE_INVALID", f"{label} is invalid"
        ) from cause


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise EnvironmentSnapshotError("ENVIRONMENT_VALUE_INVALID", f"{label} is required")
    return value


def _sha256(value: object, label: str) -> str:
    text = _required_text(value, label)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_HASH_INVALID", f"{label} must be a lowercase SHA-256"
        )
    return text


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_VALUE_INVALID", f"{label} must be a nonnegative integer"
        )
    return value


def _positive_integer(value: object, label: str) -> int:
    value = _nonnegative_integer(value, label)
    if value == 0:
        raise EnvironmentSnapshotError("ENVIRONMENT_VALUE_INVALID", f"{label} must be positive")
    return value


def _typed_nonempty_tuple(value: object, item_type: type[object], label: str) -> None:
    if (
        not isinstance(value, tuple)
        or not value
        or any(not isinstance(item, item_type) for item in value)
    ):
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_VALUE_INVALID",
            f"{label} must be a non-empty typed tuple",
        )


def _text_tuple(value: object, label: str, *, nonempty: bool) -> None:
    if not isinstance(value, tuple) or (nonempty and not value):
        raise EnvironmentSnapshotError("ENVIRONMENT_VALUE_INVALID", f"{label} must be a tuple")
    for item in value:
        _required_text(item, label)
    if len(set(value)) != len(value):
        raise EnvironmentSnapshotError(
            "ENVIRONMENT_VALUE_INVALID", f"{label} values must be unique"
        )
