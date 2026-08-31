"""Read-only Windows endpoint, firewall, NIC and remote-path preflight."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

_MAX_LEASE_SECONDS = 24 * 60 * 60
_SERVICE_TIMEOUT_SECONDS = 15.0


class AddressFamily(str, Enum):
    IPV4 = "IPV4"
    IPV6 = "IPV6"


class TransportProtocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"


class ListenerScope(str, Enum):
    LOOPBACK = "LOOPBACK"
    LAB_NIC = "LAB_NIC"
    WILDCARD = "WILDCARD"


class LocalReadinessState(str, Enum):
    BOUND = "LOCAL_BOUND"
    BIND_FAILED = "LOCAL_BIND_FAILED"


class FirewallReadinessState(str, Enum):
    SCOPED = "FIREWALL_SCOPED"
    BLOCKED = "FIREWALL_BLOCKED"
    UNVERIFIED = "FIREWALL_UNVERIFIED"


class RemoteProbeState(str, Enum):
    VERIFIED = "REMOTE_PROBE_VERIFIED"
    UNVERIFIED = "REMOTE_PROBE_UNVERIFIED"
    FAILED = "REMOTE_PROBE_FAILED"


class WindowsPreflightError(RuntimeError):
    """Stable host-inspection or preflight failure without host mutation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class WildcardPolicyReceipt:
    policy_id: str
    signer_id: str
    endpoint_set_sha256: str
    issued_at_ns: int
    expires_at_ns: int
    signature_verified: bool

    def __post_init__(self) -> None:
        for label, value in (("policy_id", self.policy_id), ("signer_id", self.signer_id)):
            _required_text(value, label)
        _require_sha256(self.endpoint_set_sha256, "endpoint_set_sha256")
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or self.issued_at_ns < 0
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ValueError("wildcard policy receipt window is invalid")
        if not isinstance(self.signature_verified, bool):
            raise TypeError("signature_verified must be boolean")


@dataclass(frozen=True, slots=True)
class ListenerEndpointPlan:
    endpoint_id: str
    family: AddressFamily
    protocol: TransportProtocol
    address: str
    port: int
    scope: ListenerScope = ListenerScope.LOOPBACK
    dual_stack: bool = False
    selected_interface_index: int | None = None
    remote_cidrs: tuple[str, ...] = ()
    firewall_rule_name: str | None = None
    program_path: str | None = None
    lease_id: str | None = None
    lease_seconds: int | None = None
    allow_dynamic_port: bool = False

    def __post_init__(self) -> None:
        _required_text(self.endpoint_id, "endpoint_id")
        if not isinstance(self.family, AddressFamily):
            raise TypeError("family must be AddressFamily")
        if not isinstance(self.protocol, TransportProtocol):
            raise TypeError("protocol must be TransportProtocol")
        if not isinstance(self.scope, ListenerScope):
            raise TypeError("scope must be ListenerScope")
        address = _ip_address(self.address)
        if (address.version == 4) != (self.family is AddressFamily.IPV4):
            raise ValueError("endpoint address does not match its family")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("endpoint port must be an integer")
        if not 1 <= self.port <= 65535:
            raise ValueError("endpoint port is out of range")
        if self.dual_stack and self.family is not AddressFamily.IPV6:
            raise ValueError("dual_stack is valid only for IPv6")
        if self.scope is ListenerScope.LOOPBACK and not address.is_loopback:
            raise ValueError("loopback listener must use a loopback address")
        if self.scope is ListenerScope.LAB_NIC and (
            address.is_loopback or address.is_unspecified or address.is_multicast
        ):
            raise ValueError("lab NIC listener requires one exact unicast address")
        if self.scope is ListenerScope.WILDCARD and not address.is_unspecified:
            raise ValueError("wildcard listener must use an unspecified address")
        if self.scope is not ListenerScope.WILDCARD and address.is_unspecified:
            raise ValueError("unspecified address requires wildcard scope")
        if self.selected_interface_index is not None and (
            isinstance(self.selected_interface_index, bool)
            or not isinstance(self.selected_interface_index, int)
            or self.selected_interface_index < 1
        ):
            raise ValueError("selected_interface_index must be positive")
        if not isinstance(self.remote_cidrs, tuple):
            raise TypeError("remote_cidrs must be a tuple")
        normalized_cidrs = tuple(
            str(ipaddress.ip_network(value, strict=False)) for value in self.remote_cidrs
        )
        if len(normalized_cidrs) != len(set(normalized_cidrs)):
            raise ValueError("remote CIDRs must be unique")
        if self.firewall_rule_name is not None:
            _required_text(self.firewall_rule_name, "firewall_rule_name")
        if self.program_path is not None:
            _required_text(self.program_path, "program_path")
        if self.lease_id is not None:
            _required_text(self.lease_id, "lease_id")
        if self.lease_seconds is not None and (
            isinstance(self.lease_seconds, bool)
            or not isinstance(self.lease_seconds, int)
            or not 1 <= self.lease_seconds <= _MAX_LEASE_SECONDS
        ):
            raise ValueError("lease_seconds is out of range")
        if not isinstance(self.allow_dynamic_port, bool):
            raise TypeError("allow_dynamic_port must be boolean")


@dataclass(frozen=True, slots=True)
class WindowsPreflightPlan:
    endpoints: tuple[ListenerEndpointPlan, ...]
    safety_classes: frozenset[str]
    require_firewall_scoped: bool = True
    require_remote_probe_verified: bool = False
    wildcard_policy: WildcardPolicyReceipt | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.endpoints, tuple) or not self.endpoints:
            raise ValueError("preflight requires at least one endpoint")
        if any(not isinstance(item, ListenerEndpointPlan) for item in self.endpoints):
            raise TypeError("endpoints must contain ListenerEndpointPlan values")
        endpoint_ids = tuple(item.endpoint_id for item in self.endpoints)
        if len(endpoint_ids) != len(set(endpoint_ids)):
            raise ValueError("endpoint IDs must be unique")
        if not isinstance(self.safety_classes, frozenset) or any(
            not isinstance(value, str) or not value for value in self.safety_classes
        ):
            raise TypeError("safety_classes must be a non-empty-text frozenset")
        if not isinstance(self.require_firewall_scoped, bool) or not isinstance(
            self.require_remote_probe_verified,
            bool,
        ):
            raise TypeError("readiness requirements must be boolean")
        if self.wildcard_policy is not None and not isinstance(
            self.wildcard_policy,
            WildcardPolicyReceipt,
        ):
            raise TypeError("wildcard_policy must be WildcardPolicyReceipt")


@dataclass(frozen=True, slots=True)
class EndpointOwner:
    family: AddressFamily
    protocol: TransportProtocol
    address: str
    port: int
    pid: int
    service_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.family, AddressFamily) or not isinstance(
            self.protocol,
            TransportProtocol,
        ):
            raise TypeError("endpoint owner family/protocol is invalid")
        _ip_address(self.address)
        if not 1 <= self.port <= 65535 or self.pid < 0:
            raise ValueError("endpoint owner port/PID is invalid")
        if not isinstance(self.service_names, tuple):
            raise TypeError("service_names must be a tuple")


@dataclass(frozen=True, slots=True)
class PortRange:
    family: AddressFamily
    protocol: TransportProtocol
    start: int
    end: int
    kind: str

    def __post_init__(self) -> None:
        if not isinstance(self.family, AddressFamily) or not isinstance(
            self.protocol,
            TransportProtocol,
        ):
            raise TypeError("port range family/protocol is invalid")
        if not 1 <= self.start <= self.end <= 65535:
            raise ValueError("port range is invalid")
        if self.kind not in {"DYNAMIC", "EXCLUDED"}:
            raise ValueError("port range kind is invalid")

    def contains(self, port: int) -> bool:
        return self.start <= port <= self.end


@dataclass(frozen=True, slots=True)
class NicRouteObservation:
    address: str
    interface_index: int
    interface_alias: str
    connection_category: str
    address_state: str
    route_present: bool


@dataclass(frozen=True, slots=True)
class FirewallProfileObservation:
    name: str
    enabled: bool
    default_inbound_action: str
    local_policy_merge: bool | None


@dataclass(frozen=True, slots=True)
class FirewallRuleObservation:
    name: str
    enabled: bool
    action: str
    direction: str
    protocol: TransportProtocol
    local_addresses: tuple[str, ...]
    local_ports: tuple[str, ...]
    remote_cidrs: tuple[str, ...]
    profiles: tuple[str, ...]
    program_path: str | None
    policy_store_source_type: str
    owner_tag: str | None


@dataclass(frozen=True, slots=True)
class WindowsHostInspection:
    owners: tuple[EndpointOwner, ...]
    port_ranges: tuple[PortRange, ...]
    nics: tuple[NicRouteObservation, ...]
    firewall_profiles: tuple[FirewallProfileObservation, ...]
    firewall_rules: tuple[FirewallRuleObservation, ...]
    firewall_error_code: str | None = None
    firewall_error_reason: str | None = None


@dataclass(frozen=True, slots=True)
class PreflightIssue:
    code: str
    reason: str
    endpoint_id: str | None = None


@dataclass(frozen=True, slots=True)
class AxisReadiness:
    state: str
    error_code: str | None
    reason: str

    def __post_init__(self) -> None:
        if not self.state or not self.reason:
            raise ValueError("readiness state and reason are required")
        is_success = self.state in {
            LocalReadinessState.BOUND.value,
            FirewallReadinessState.SCOPED.value,
            RemoteProbeState.VERIFIED.value,
        }
        if is_success and self.error_code is not None:
            raise ValueError("successful readiness cannot have an error code")
        if not is_success and not self.error_code:
            raise ValueError("failed or unverified readiness requires an error code")


@dataclass(frozen=True, slots=True)
class RemoteProbeResult:
    state: RemoteProbeState
    error_code: str | None
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.state, RemoteProbeState):
            raise TypeError("remote probe state is invalid")
        AxisReadiness(self.state.value, self.error_code, self.reason)


@dataclass(frozen=True, slots=True)
class WindowsPreflightReport:
    local: AxisReadiness
    firewall: AxisReadiness
    remote: AxisReadiness
    ready: bool
    issues: tuple[PreflightIssue, ...]
    checked_at_ns: int
    endpoint_set_sha256: str


@runtime_checkable
class WindowsPreflightInspector(Protocol):
    def inspect(self, plan: WindowsPreflightPlan) -> WindowsHostInspection: ...


@runtime_checkable
class RemotePathProbe(Protocol):
    def probe(self, plan: WindowsPreflightPlan) -> RemoteProbeResult: ...


@runtime_checkable
class EndpointBinder(Protocol):
    def bind(self, endpoint: ListenerEndpointPlan) -> socket.socket: ...


class ExclusiveSocketBinder:
    """Bind without sharing and retain the socket until the caller starts the listener."""

    def bind(self, endpoint: ListenerEndpointPlan) -> socket.socket:
        family = socket.AF_INET if endpoint.family is AddressFamily.IPV4 else socket.AF_INET6
        kind = (
            socket.SOCK_STREAM if endpoint.protocol is TransportProtocol.TCP else socket.SOCK_DGRAM
        )
        bound = socket.socket(family, kind)
        try:
            bound.set_inheritable(False)
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                bound.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            if endpoint.family is AddressFamily.IPV6:
                bound.setsockopt(
                    socket.IPPROTO_IPV6,
                    socket.IPV6_V6ONLY,
                    0 if endpoint.dual_stack else 1,
                )
            bound.bind((endpoint.address, endpoint.port))
            if endpoint.protocol is TransportProtocol.TCP:
                bound.listen(1)
            return bound
        except Exception:
            bound.close()
            raise


class _UnverifiedRemoteProbe:
    def probe(self, plan: WindowsPreflightPlan) -> RemoteProbeResult:
        return RemoteProbeResult(
            RemoteProbeState.UNVERIFIED,
            "REMOTE_PROBE_NOT_CONFIGURED",
            "no protocol-specific remote path probe was configured",
        )


class WindowsPreflightLease:
    """Own successfully pre-bound sockets until transferred to listener startup."""

    def __init__(
        self,
        report: WindowsPreflightReport,
        sockets: tuple[socket.socket, ...],
    ) -> None:
        self.report = report
        self._sockets = sockets
        self._transferred = False

    @property
    def active(self) -> bool:
        return bool(self._sockets) and not self._transferred

    def take_bound_sockets(self) -> tuple[socket.socket, ...]:
        if not self.report.ready or self._transferred:
            raise WindowsPreflightError(
                "PREFLIGHT_SOCKET_TRANSFER_DENIED",
                "preflight sockets are unavailable",
            )
        self._transferred = True
        sockets = self._sockets
        self._sockets = ()
        return sockets

    def close(self) -> None:
        for bound in self._sockets:
            bound.close()
        self._sockets = ()

    def __enter__(self) -> WindowsPreflightLease:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class WindowsPreflightService:
    def __init__(
        self,
        inspector: WindowsPreflightInspector,
        *,
        remote_probe: RemotePathProbe | None = None,
        binder: EndpointBinder | None = None,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(inspector, WindowsPreflightInspector):
            raise TypeError("inspector must implement WindowsPreflightInspector")
        if remote_probe is not None and not isinstance(remote_probe, RemotePathProbe):
            raise TypeError("remote_probe must implement RemotePathProbe")
        if binder is not None and not isinstance(binder, EndpointBinder):
            raise TypeError("binder must implement EndpointBinder")
        if not callable(clock_ns):
            raise TypeError("clock_ns must be callable")
        self._inspector = inspector
        self._remote_probe = remote_probe or _UnverifiedRemoteProbe()
        self._binder = binder or ExclusiveSocketBinder()
        self._clock_ns = clock_ns

    def preflight(self, plan: WindowsPreflightPlan) -> WindowsPreflightLease:
        if not isinstance(plan, WindowsPreflightPlan):
            raise TypeError("plan must be WindowsPreflightPlan")
        checked_at_ns = self._clock_ns()
        endpoint_hash = endpoint_set_sha256(plan.endpoints)
        try:
            inspection = self._inspector.inspect(plan)
        except Exception as cause:
            code = (
                cause.code
                if isinstance(cause, WindowsPreflightError)
                else "PREFLIGHT_HOST_INSPECTION_FAILED"
            )
            report = WindowsPreflightReport(
                local=AxisReadiness(
                    LocalReadinessState.BIND_FAILED.value,
                    code,
                    "Windows host inspection failed before binding",
                ),
                firewall=AxisReadiness(
                    FirewallReadinessState.UNVERIFIED.value,
                    "FIREWALL_INSPECTION_FAILED",
                    "firewall state could not be inspected",
                ),
                remote=AxisReadiness(
                    RemoteProbeState.UNVERIFIED.value,
                    "REMOTE_PROBE_SKIPPED",
                    "remote probe was skipped because local inspection failed",
                ),
                ready=False,
                issues=(PreflightIssue(code, "Windows host inspection failed"),),
                checked_at_ns=checked_at_ns,
                endpoint_set_sha256=endpoint_hash,
            )
            return WindowsPreflightLease(report, ())

        issues = self._local_policy_issues(plan, inspection, checked_at_ns, endpoint_hash)
        sockets: tuple[socket.socket, ...] = ()
        if issues:
            local = AxisReadiness(
                LocalReadinessState.BIND_FAILED.value,
                issues[0].code,
                issues[0].reason,
            )
        else:
            bound: list[socket.socket] = []
            try:
                for endpoint in plan.endpoints:
                    bound.append(self._binder.bind(endpoint))
            except OSError as cause:
                for item in bound:
                    item.close()
                issue = PreflightIssue(
                    "LOCAL_EXCLUSIVE_BIND_FAILED",
                    f"exclusive bind failed with OS error {cause.errno}",
                    endpoint.endpoint_id,
                )
                issues.append(issue)
                local = AxisReadiness(
                    LocalReadinessState.BIND_FAILED.value,
                    issue.code,
                    issue.reason,
                )
            else:
                sockets = tuple(bound)
                local = AxisReadiness(
                    LocalReadinessState.BOUND.value,
                    None,
                    "all endpoints were bound with exclusive ownership",
                )

        firewall = self._firewall_readiness(plan, inspection)
        try:
            remote_result = self._remote_probe.probe(plan)
            remote = AxisReadiness(
                remote_result.state.value,
                remote_result.error_code,
                remote_result.reason,
            )
        except Exception:
            remote = AxisReadiness(
                RemoteProbeState.FAILED.value,
                "REMOTE_PROBE_EXECUTION_FAILED",
                "protocol-specific remote path probe failed",
            )
        ready = (
            local.state == LocalReadinessState.BOUND.value
            and (
                not plan.require_firewall_scoped
                or firewall.state == FirewallReadinessState.SCOPED.value
            )
            and (
                not plan.require_remote_probe_verified
                or remote.state == RemoteProbeState.VERIFIED.value
            )
        )
        if not ready:
            for bound in sockets:
                bound.close()
            sockets = ()
        report = WindowsPreflightReport(
            local=local,
            firewall=firewall,
            remote=remote,
            ready=ready,
            issues=tuple(issues),
            checked_at_ns=checked_at_ns,
            endpoint_set_sha256=endpoint_hash,
        )
        return WindowsPreflightLease(report, sockets)

    def _local_policy_issues(
        self,
        plan: WindowsPreflightPlan,
        inspection: WindowsHostInspection,
        now_ns: int,
        endpoint_hash: str,
    ) -> list[PreflightIssue]:
        issues: list[PreflightIssue] = []
        external = tuple(
            item for item in plan.endpoints if item.scope is not ListenerScope.LOOPBACK
        )
        if external and not plan.require_firewall_scoped:
            issues.append(
                PreflightIssue(
                    "EXTERNAL_LISTENER_FIREWALL_REQUIRED",
                    "external listener cannot waive exact firewall readiness",
                )
            )
        if external and "EXTERNAL_LISTENER" not in plan.safety_classes:
            issues.append(
                PreflightIssue(
                    "EXTERNAL_LISTENER_SAFETY_CLASS_REQUIRED",
                    "external listener requires the EXTERNAL_LISTENER safety class",
                )
            )
        if any(item.scope is ListenerScope.WILDCARD for item in plan.endpoints):
            receipt = plan.wildcard_policy
            if (
                receipt is None
                or not receipt.signature_verified
                or receipt.endpoint_set_sha256 != endpoint_hash
                or now_ns < receipt.issued_at_ns
                or now_ns >= receipt.expires_at_ns
            ):
                issues.append(
                    PreflightIssue(
                        "WILDCARD_SIGNED_POLICY_REQUIRED",
                        "wildcard listener requires an active verified exact-endpoint policy",
                    )
                )
        for endpoint in external:
            if (
                not endpoint.remote_cidrs
                or endpoint.firewall_rule_name is None
                or endpoint.lease_id is None
                or endpoint.lease_seconds is None
            ):
                issues.append(
                    PreflightIssue(
                        "EXTERNAL_LISTENER_SCOPE_INCOMPLETE",
                        "external listener requires remote CIDR, firewall rule and lease",
                        endpoint.endpoint_id,
                    )
                )
        issues.extend(_planned_endpoint_conflicts(plan.endpoints))
        for endpoint in plan.endpoints:
            for owner in inspection.owners:
                if _owner_conflicts(endpoint, owner):
                    services = ",".join(owner.service_names) or "none"
                    issues.append(
                        PreflightIssue(
                            "ENDPOINT_OWNED_BY_ANOTHER_PROCESS",
                            f"endpoint is owned by PID {owner.pid}; services={services}",
                            endpoint.endpoint_id,
                        )
                    )
                    break
            for port_range in inspection.port_ranges:
                if (
                    port_range.family is endpoint.family
                    and port_range.protocol is endpoint.protocol
                    and port_range.contains(endpoint.port)
                ):
                    if port_range.kind == "EXCLUDED":
                        issues.append(
                            PreflightIssue(
                                "ENDPOINT_PORT_EXCLUDED",
                                "endpoint port is inside an OS excluded range",
                                endpoint.endpoint_id,
                            )
                        )
                    elif not endpoint.allow_dynamic_port:
                        issues.append(
                            PreflightIssue(
                                "ENDPOINT_PORT_DYNAMIC",
                                "endpoint port is inside the dynamic range without opt-in",
                                endpoint.endpoint_id,
                            )
                        )
            if endpoint.scope is ListenerScope.LAB_NIC:
                nic = next(
                    (item for item in inspection.nics if item.address == endpoint.address),
                    None,
                )
                if (
                    nic is None
                    or not nic.route_present
                    or nic.address_state.upper() != "PREFERRED"
                    or (
                        endpoint.selected_interface_index is not None
                        and nic.interface_index != endpoint.selected_interface_index
                    )
                ):
                    issues.append(
                        PreflightIssue(
                            "LAB_NIC_ROUTE_UNVERIFIED",
                            "selected lab NIC address/route is unavailable or does not match",
                            endpoint.endpoint_id,
                        )
                    )
        return issues

    def _firewall_readiness(
        self,
        plan: WindowsPreflightPlan,
        inspection: WindowsHostInspection,
    ) -> AxisReadiness:
        external = tuple(
            item for item in plan.endpoints if item.scope is not ListenerScope.LOOPBACK
        )
        if not external:
            return AxisReadiness(
                FirewallReadinessState.SCOPED.value,
                None,
                "loopback-only endpoints require no inbound firewall exposure",
            )
        if inspection.firewall_error_code:
            return AxisReadiness(
                FirewallReadinessState.UNVERIFIED.value,
                inspection.firewall_error_code,
                inspection.firewall_error_reason or "firewall inspection failed",
            )
        for endpoint in external:
            nic = next(
                (item for item in inspection.nics if item.address == endpoint.address),
                None,
            )
            category = (nic.connection_category if nic else "PUBLIC").upper()
            profile = next(
                (item for item in inspection.firewall_profiles if item.name.upper() == category),
                None,
            )
            rule = next(
                (
                    item
                    for item in inspection.firewall_rules
                    if item.name == endpoint.firewall_rule_name
                ),
                None,
            )
            if profile is None or not profile.enabled:
                return AxisReadiness(
                    FirewallReadinessState.UNVERIFIED.value,
                    "FIREWALL_PROFILE_UNVERIFIED",
                    "active firewall profile could not be verified",
                )
            if rule is None:
                state = (
                    FirewallReadinessState.BLOCKED
                    if profile.default_inbound_action.upper() == "BLOCK"
                    else FirewallReadinessState.UNVERIFIED
                )
                return AxisReadiness(
                    state.value,
                    "FIREWALL_SCOPED_RULE_MISSING",
                    "exact inbound firewall rule is missing",
                )
            if (
                rule.policy_store_source_type.upper() == "LOCAL"
                and profile.local_policy_merge is False
            ):
                return AxisReadiness(
                    FirewallReadinessState.BLOCKED.value,
                    "FIREWALL_GPO_LOCAL_MERGE_BLOCKED",
                    "GPO prevents the required local firewall rule from applying",
                )
            if not _firewall_rule_matches(endpoint, rule, category):
                return AxisReadiness(
                    FirewallReadinessState.BLOCKED.value,
                    "FIREWALL_RULE_SCOPE_MISMATCH",
                    "firewall rule does not match exact endpoint, CIDR, profile and lease",
                )
        return AxisReadiness(
            FirewallReadinessState.SCOPED.value,
            None,
            "all external endpoints have exact active scoped firewall rules",
        )


class PowerShellWindowsPreflightInspector:
    """Read Windows networking policy without changing services, rules or sockets."""

    def __init__(
        self,
        *,
        command_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        if sys.platform != "win32":
            raise WindowsPreflightError(
                "PREFLIGHT_PLATFORM_UNSUPPORTED",
                "Windows preflight requires Windows",
            )
        self._run = command_runner or _run_command

    def inspect(self, plan: WindowsPreflightPlan) -> WindowsHostInspection:
        owners = self._endpoint_owners()
        ranges = tuple(
            item
            for endpoint in plan.endpoints
            for item in self._port_ranges(endpoint.family, endpoint.protocol)
        )
        unique_ranges = tuple(dict.fromkeys(ranges))
        nics = tuple(
            self._nic_route(endpoint.address)
            for endpoint in plan.endpoints
            if endpoint.scope is ListenerScope.LAB_NIC
        )
        profiles: tuple[FirewallProfileObservation, ...] = ()
        rules: tuple[FirewallRuleObservation, ...] = ()
        firewall_code: str | None = None
        firewall_reason: str | None = None
        try:
            profiles = self._firewall_profiles()
            rules = tuple(
                self._firewall_rule(name)
                for name in sorted(
                    {
                        item.firewall_rule_name
                        for item in plan.endpoints
                        if item.firewall_rule_name is not None
                    }
                )
                if self._firewall_rule_exists(name)
            )
        except WindowsPreflightError as cause:
            firewall_code = cause.code
            firewall_reason = str(cause)
        return WindowsHostInspection(
            owners=owners,
            port_ranges=unique_ranges,
            nics=nics,
            firewall_profiles=profiles,
            firewall_rules=rules,
            firewall_error_code=firewall_code,
            firewall_error_reason=firewall_reason,
        )

    def _endpoint_owners(self) -> tuple[EndpointOwner, ...]:
        script = r"""
$services = @{}
Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
  if ($_.ProcessId -gt 0) {
    $key = [string]$_.ProcessId
    if (-not $services.ContainsKey($key)) { $services[$key] = @() }
    $services[$key] += $_.Name
  }
}
$items = @()
Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
  $key = [string]$_.OwningProcess
  $items += [pscustomobject]@{ protocol='TCP'; address=$_.LocalAddress;
    port=$_.LocalPort; pid=$_.OwningProcess; services=@($services[$key]) }
}
Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
  $key = [string]$_.OwningProcess
  $items += [pscustomobject]@{ protocol='UDP'; address=$_.LocalAddress;
    port=$_.LocalPort; pid=$_.OwningProcess; services=@($services[$key]) }
}
@($items) | ConvertTo-Json -Depth 5 -Compress
"""
        try:
            values = _json_list(self._powershell(script))
        except WindowsPreflightError:
            return self._netstat_endpoint_owners()
        owners: list[EndpointOwner] = []
        for value in values:
            address = str(value.get("address", ""))
            parsed = _ip_address(address)
            owners.append(
                EndpointOwner(
                    family=(AddressFamily.IPV4 if parsed.version == 4 else AddressFamily.IPV6),
                    protocol=TransportProtocol(str(value["protocol"]).upper()),
                    address=address,
                    port=int(value["port"]),
                    pid=int(value["pid"]),
                    service_names=tuple(sorted(_string_tuple(value.get("services")))),
                )
            )
        return tuple(owners)

    def _netstat_endpoint_owners(self) -> tuple[EndpointOwner, ...]:
        output = self._run_checked(
            ["netstat.exe", "-ano"],
            "PREFLIGHT_ENDPOINT_OWNER_UNAVAILABLE",
        )
        service_names = self._tasklist_services()
        owners: list[EndpointOwner] = []
        seen: set[tuple[str, str, int, int]] = set()
        for line in output.splitlines():
            fields = line.split()
            if not fields or fields[0].upper() not in {"TCP", "UDP"}:
                continue
            if len(fields) < 4:
                continue
            protocol = TransportProtocol(fields[0].upper())
            local = fields[1]
            try:
                address, port = _split_netstat_endpoint(local)
                pid = int(fields[-1])
                parsed = _ip_address(address)
            except (ValueError, IndexError):
                continue
            identity = (protocol.value, address, port, pid)
            if identity in seen:
                continue
            seen.add(identity)
            owners.append(
                EndpointOwner(
                    family=(AddressFamily.IPV4 if parsed.version == 4 else AddressFamily.IPV6),
                    protocol=protocol,
                    address=address,
                    port=port,
                    pid=pid,
                    service_names=service_names.get(pid, ()),
                )
            )
        return tuple(owners)

    def _tasklist_services(self) -> Mapping[int, tuple[str, ...]]:
        try:
            output = self._run_checked(
                ["tasklist.exe", "/svc", "/fo", "csv", "/nh"],
                "PREFLIGHT_SERVICE_OWNER_UNAVAILABLE",
            )
        except WindowsPreflightError:
            return {}
        services: dict[int, tuple[str, ...]] = {}
        for row in csv.reader(output.splitlines()):
            if len(row) < 3:
                continue
            try:
                pid = int(row[1])
            except ValueError:
                continue
            names = tuple(
                sorted(
                    value.strip()
                    for value in row[2].split(",")
                    if value.strip() and value.strip().upper() != "N/A"
                )
            )
            services[pid] = names
        return services

    def _port_ranges(
        self,
        family: AddressFamily,
        protocol: TransportProtocol,
    ) -> tuple[PortRange, ...]:
        interface = "ipv4" if family is AddressFamily.IPV4 else "ipv6"
        protocol_text = protocol.value.lower()
        excluded = self._run_checked(
            [
                "netsh.exe",
                "interface",
                interface,
                "show",
                "excludedportrange",
                f"protocol={protocol_text}",
            ],
            "PREFLIGHT_PORT_POLICY_UNAVAILABLE",
        )
        ranges = [
            PortRange(family, protocol, int(match.group(1)), int(match.group(2)), "EXCLUDED")
            for line in excluded.splitlines()
            if (match := re.match(r"^\s*(\d+)\s+(\d+)(?:\s+\*)?\s*$", line))
        ]
        dynamic = self._run_checked(
            [
                "netsh.exe",
                "interface",
                interface,
                "show",
                "dynamicportrange",
                protocol_text,
            ],
            "PREFLIGHT_PORT_POLICY_UNAVAILABLE",
        )
        values = [
            int(match.group(1))
            for line in dynamic.splitlines()
            if (match := re.search(r":\s*(\d+)\s*$", line))
        ]
        if len(values) < 2:
            raise WindowsPreflightError(
                "PREFLIGHT_PORT_POLICY_UNAVAILABLE",
                "dynamic port range could not be parsed",
            )
        ranges.append(
            PortRange(
                family,
                protocol,
                values[0],
                values[0] + values[1] - 1,
                "DYNAMIC",
            )
        )
        return tuple(ranges)

    def _nic_route(self, address: str) -> NicRouteObservation:
        script = r"""
param([string]$address)
$ip = Get-NetIPAddress -IPAddress $address -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ip) { 'null'; exit 0 }
$profile = Get-NetConnectionProfile -InterfaceIndex $ip.InterfaceIndex `
  -ErrorAction SilentlyContinue |
  Select-Object -First 1
$route = Get-NetRoute -InterfaceIndex $ip.InterfaceIndex -AddressFamily $ip.AddressFamily `
  -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
[pscustomobject]@{ address=$ip.IPAddress; interface_index=$ip.InterfaceIndex;
  interface_alias=$ip.InterfaceAlias;
  category=if($profile){[string]$profile.NetworkCategory}else{'UNKNOWN'};
  address_state=[string]$ip.AddressState; route_present=($null -ne $route) } |
  ConvertTo-Json -Compress
"""
        value = _json_object(self._powershell(script, address))
        if not value:
            return NicRouteObservation(address, 0, "", "UNKNOWN", "MISSING", False)
        return NicRouteObservation(
            address=str(value["address"]),
            interface_index=int(value["interface_index"]),
            interface_alias=str(value["interface_alias"]),
            connection_category=str(value["category"]),
            address_state=str(value["address_state"]),
            route_present=bool(value["route_present"]),
        )

    def _firewall_profiles(self) -> tuple[FirewallProfileObservation, ...]:
        script = r"""
@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
  [pscustomobject]@{ name=[string]$_.Name; enabled=[bool]$_.Enabled;
    default_inbound=[string]$_.DefaultInboundAction;
    local_merge=if($_.AllowLocalFirewallRules -eq 'NotConfigured'){
      $null
    }else{
      [bool]$_.AllowLocalFirewallRules
    } }
}) | ConvertTo-Json -Depth 4 -Compress
"""
        return tuple(
            FirewallProfileObservation(
                name=str(value["name"]),
                enabled=bool(value["enabled"]),
                default_inbound_action=str(value["default_inbound"]),
                local_policy_merge=(
                    None if value.get("local_merge") is None else bool(value["local_merge"])
                ),
            )
            for value in _json_list(self._powershell(script))
        )

    def _firewall_rule_exists(self, name: str) -> bool:
        script = r"""
param([string]$name)
$rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue |
  Select-Object -First 1
if ($null -eq $rule) { 'false' } else { 'true' }
"""
        return self._powershell(script, name).strip().lower() == "true"

    def _firewall_rule(self, name: str) -> FirewallRuleObservation:
        script = r"""
param([string]$name)
$rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Stop |
  Select-Object -First 1
$port = $rule | Get-NetFirewallPortFilter
$address = $rule | Get-NetFirewallAddressFilter
$app = $rule | Get-NetFirewallApplicationFilter
[pscustomobject]@{ name=$rule.Name; enabled=([string]$rule.Enabled -eq 'True');
  action=[string]$rule.Action; direction=[string]$rule.Direction; protocol=[string]$port.Protocol;
  local_addresses=@($address.LocalAddress); local_ports=@($port.LocalPort);
  remote_addresses=@($address.RemoteAddress); profiles=@($rule.Profile);
  program=if($app.Program -eq 'Any'){$null}else{[string]$app.Program};
  source_type=[string]$rule.PolicyStoreSourceType; description=[string]$rule.Description } |
  ConvertTo-Json -Depth 5 -Compress
"""
        value = _json_object(self._powershell(script, name))
        protocol_text = str(value["protocol"]).upper()
        protocol = TransportProtocol.TCP if protocol_text in {"6", "TCP"} else TransportProtocol.UDP
        description = str(value.get("description") or "")
        owner_match = re.search(r"NetVerifyOwner=([^;\s]+)", description)
        return FirewallRuleObservation(
            name=str(value["name"]),
            enabled=bool(value["enabled"]),
            action=str(value["action"]),
            direction=str(value["direction"]),
            protocol=protocol,
            local_addresses=_string_tuple(value.get("local_addresses")),
            local_ports=_string_tuple(value.get("local_ports")),
            remote_cidrs=_string_tuple(value.get("remote_addresses")),
            profiles=_string_tuple(value.get("profiles")),
            program_path=(None if value.get("program") is None else str(value["program"])),
            policy_store_source_type=str(value["source_type"]),
            owner_tag=(None if owner_match is None else owner_match.group(1)),
        )

    def _powershell(self, script: str, *arguments: str) -> str:
        command = [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); & {" + script + "}",
            *arguments,
        ]
        return self._run_checked(command, "PREFLIGHT_POWERSHELL_FAILED")

    def _run_checked(self, command: Sequence[str], code: str) -> str:
        result = self._run(command)
        if result.returncode != 0:
            raise WindowsPreflightError(code, "Windows network policy inspection failed")
        return result.stdout


def endpoint_set_sha256(endpoints: tuple[ListenerEndpointPlan, ...]) -> str:
    payload = [
        {
            "address": item.address,
            "allow_dynamic_port": item.allow_dynamic_port,
            "dual_stack": item.dual_stack,
            "endpoint_id": item.endpoint_id,
            "family": item.family.value,
            "firewall_rule_name": item.firewall_rule_name,
            "lease_id": item.lease_id,
            "lease_seconds": item.lease_seconds,
            "port": item.port,
            "program_path": item.program_path,
            "protocol": item.protocol.value,
            "remote_cidrs": list(item.remote_cidrs),
            "scope": item.scope.value,
            "selected_interface_index": item.selected_interface_index,
        }
        for item in sorted(endpoints, key=lambda value: value.endpoint_id)
    ]
    return hashlib.sha256(
        json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def _planned_endpoint_conflicts(
    endpoints: tuple[ListenerEndpointPlan, ...],
) -> tuple[PreflightIssue, ...]:
    issues: list[PreflightIssue] = []
    for index, left in enumerate(endpoints):
        for right in endpoints[index + 1 :]:
            if _plans_conflict(left, right):
                issues.append(
                    PreflightIssue(
                        "PLANNED_ENDPOINT_CONFLICT",
                        f"planned endpoint conflicts with {right.endpoint_id}",
                        left.endpoint_id,
                    )
                )
    return tuple(issues)


def _plans_conflict(left: ListenerEndpointPlan, right: ListenerEndpointPlan) -> bool:
    if left.protocol is not right.protocol or left.port != right.port:
        return False
    left_ip = _ip_address(left.address)
    right_ip = _ip_address(right.address)
    if left.family is right.family:
        return left_ip == right_ip or left_ip.is_unspecified or right_ip.is_unspecified
    return (left.family is AddressFamily.IPV6 and left.dual_stack and left_ip.is_unspecified) or (
        right.family is AddressFamily.IPV6 and right.dual_stack and right_ip.is_unspecified
    )


def _owner_conflicts(endpoint: ListenerEndpointPlan, owner: EndpointOwner) -> bool:
    if endpoint.protocol is not owner.protocol or endpoint.port != owner.port:
        return False
    endpoint_ip = _ip_address(endpoint.address)
    owner_ip = _ip_address(owner.address)
    if endpoint.family is owner.family:
        return endpoint_ip == owner_ip or endpoint_ip.is_unspecified or owner_ip.is_unspecified
    return owner_ip.is_unspecified or (
        endpoint.family is AddressFamily.IPV6 and endpoint.dual_stack and endpoint_ip.is_unspecified
    )


def _firewall_rule_matches(
    endpoint: ListenerEndpointPlan,
    rule: FirewallRuleObservation,
    category: str,
) -> bool:
    if (
        not rule.enabled
        or rule.action.upper() != "ALLOW"
        or rule.direction.upper() != "INBOUND"
        or rule.protocol is not endpoint.protocol
        or endpoint.firewall_rule_name != rule.name
        or endpoint.lease_id != rule.owner_tag
    ):
        return False
    addresses = {value.lower() for value in rule.local_addresses}
    ports = {value.lower() for value in rule.local_ports}
    profiles = {value.upper() for value in rule.profiles}
    if endpoint.address.lower() not in addresses or str(endpoint.port) not in ports:
        return False
    if "ANY" not in profiles and category.upper() not in profiles:
        return False
    try:
        expected_cidrs = {
            str(ipaddress.ip_network(value, strict=False)) for value in endpoint.remote_cidrs
        }
        actual_cidrs = {
            str(ipaddress.ip_network(value, strict=False)) for value in rule.remote_cidrs
        }
    except ValueError:
        return False
    if expected_cidrs != actual_cidrs:
        return False
    if endpoint.program_path is not None and (
        rule.program_path is None
        or os.path.normcase(rule.program_path) != os.path.normcase(endpoint.program_path)
    ):
        return False
    return True


def _run_command(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=_SERVICE_TIMEOUT_SECONDS,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _json_list(content: str) -> tuple[Mapping[str, object], ...]:
    try:
        value = json.loads(content or "[]")
    except json.JSONDecodeError as cause:
        raise WindowsPreflightError(
            "PREFLIGHT_INSPECTION_OUTPUT_INVALID",
            "Windows inspection output is invalid",
        ) from cause
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise WindowsPreflightError(
            "PREFLIGHT_INSPECTION_OUTPUT_INVALID",
            "Windows inspection output is invalid",
        )
    return tuple(value)


def _json_object(content: str) -> Mapping[str, object]:
    try:
        value = json.loads(content or "null")
    except json.JSONDecodeError as cause:
        raise WindowsPreflightError(
            "PREFLIGHT_INSPECTION_OUTPUT_INVALID",
            "Windows inspection output is invalid",
        ) from cause
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise WindowsPreflightError(
            "PREFLIGHT_INSPECTION_OUTPUT_INVALID",
            "Windows inspection output is invalid",
        )
    return value


def _string_tuple(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(str(item) for item in value if item is not None)
    return (str(value),)


def _split_netstat_endpoint(value: str) -> tuple[str, int]:
    if value.startswith("["):
        close = value.rfind("]:")
        if close < 0:
            raise ValueError("netstat endpoint is invalid")
        address = value[1:close]
        port_text = value[close + 2 :]
    else:
        address, port_text = value.rsplit(":", 1)
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("netstat endpoint port is invalid")
    return address, port


def _ip_address(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise ValueError("IP address must be text")
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError as cause:
        raise ValueError("IP address is invalid") from cause


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be non-empty text")
    return value


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value
