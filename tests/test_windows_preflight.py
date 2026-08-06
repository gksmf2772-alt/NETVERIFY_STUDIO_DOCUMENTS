from __future__ import annotations

import socket
import unittest

from netverify.windows import (
    AddressFamily,
    EndpointOwner,
    FirewallProfileObservation,
    FirewallReadinessState,
    FirewallRuleObservation,
    ListenerEndpointPlan,
    ListenerScope,
    LocalReadinessState,
    NicRouteObservation,
    PortRange,
    RemoteProbeResult,
    RemoteProbeState,
    TransportProtocol,
    WindowsHostInspection,
    WindowsPreflightPlan,
    WindowsPreflightService,
)

_NOW_NS = 1_721_200_000_000_000_000


class _Inspector:
    def __init__(self, inspection: WindowsHostInspection) -> None:
        self.inspection = inspection
        self.calls = 0

    def inspect(self, plan: WindowsPreflightPlan) -> WindowsHostInspection:
        self.calls += 1
        return self.inspection


class _RemoteProbe:
    def __init__(self, result: RemoteProbeResult) -> None:
        self.result = result

    def probe(self, plan: WindowsPreflightPlan) -> RemoteProbeResult:
        return self.result


class _FakeSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _Binder:
    def __init__(self) -> None:
        self.calls = 0
        self.sockets: list[_FakeSocket] = []

    def bind(self, endpoint: ListenerEndpointPlan) -> socket.socket:
        self.calls += 1
        bound = _FakeSocket()
        self.sockets.append(bound)
        return bound  # type: ignore[return-value]


def _inspection(
    *,
    owners: tuple[EndpointOwner, ...] = (),
    ranges: tuple[PortRange, ...] = (),
    nics: tuple[NicRouteObservation, ...] = (),
    profiles: tuple[FirewallProfileObservation, ...] = (),
    rules: tuple[FirewallRuleObservation, ...] = (),
) -> WindowsHostInspection:
    return WindowsHostInspection(owners, ranges, nics, profiles, rules)


def _verified_remote() -> _RemoteProbe:
    return _RemoteProbe(
        RemoteProbeResult(
            RemoteProbeState.VERIFIED,
            None,
            "protocol-specific remote probe succeeded",
        )
    )


class WindowsPreflightTests(unittest.TestCase):
    def test_readiness_axes_and_fail_closed_host_policy(self) -> None:
        temporary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temporary.bind(("127.0.0.1", 0))
        free_port = int(temporary.getsockname()[1])
        temporary.close()
        loopback = ListenerEndpointPlan(
            endpoint_id="loopback-tcp",
            family=AddressFamily.IPV4,
            protocol=TransportProtocol.TCP,
            address="127.0.0.1",
            port=free_port,
        )
        service = WindowsPreflightService(
            _Inspector(_inspection()),
            remote_probe=_verified_remote(),
            clock_ns=lambda: _NOW_NS,
        )

        lease = service.preflight(
            WindowsPreflightPlan(
                endpoints=(loopback,),
                safety_classes=frozenset(),
                require_remote_probe_verified=True,
            )
        )

        self.assertTrue(lease.report.ready)
        self.assertEqual(lease.report.local.state, LocalReadinessState.BOUND.value)
        self.assertEqual(
            lease.report.firewall.state,
            FirewallReadinessState.SCOPED.value,
        )
        self.assertEqual(lease.report.remote.state, RemoteProbeState.VERIFIED.value)
        bound = lease.take_bound_sockets()
        self.assertEqual(len(bound), 1)
        bound[0].close()

        owner_binder = _Binder()
        owner_service = WindowsPreflightService(
            _Inspector(
                _inspection(
                    owners=(
                        EndpointOwner(
                            AddressFamily.IPV4,
                            TransportProtocol.UDP,
                            "0.0.0.0",
                            123,
                            744,
                            ("W32Time",),
                        ),
                    )
                )
            ),
            remote_probe=_verified_remote(),
            binder=owner_binder,
            clock_ns=lambda: _NOW_NS,
        )
        owner_lease = owner_service.preflight(
            WindowsPreflightPlan(
                endpoints=(
                    ListenerEndpointPlan(
                        endpoint_id="ntp",
                        family=AddressFamily.IPV4,
                        protocol=TransportProtocol.UDP,
                        address="127.0.0.1",
                        port=123,
                    ),
                ),
                safety_classes=frozenset(),
            )
        )
        self.assertFalse(owner_lease.report.ready)
        self.assertEqual(owner_binder.calls, 0)
        self.assertEqual(
            owner_lease.report.local.error_code,
            "ENDPOINT_OWNED_BY_ANOTHER_PROCESS",
        )
        self.assertIn("W32Time", owner_lease.report.local.reason)

        excluded_binder = _Binder()
        excluded_service = WindowsPreflightService(
            _Inspector(
                _inspection(
                    ranges=(
                        PortRange(
                            AddressFamily.IPV4,
                            TransportProtocol.UDP,
                            5500,
                            5600,
                            "EXCLUDED",
                        ),
                    )
                )
            ),
            binder=excluded_binder,
            clock_ns=lambda: _NOW_NS,
        )
        excluded = excluded_service.preflight(
            WindowsPreflightPlan(
                endpoints=(
                    ListenerEndpointPlan(
                        endpoint_id="syslog",
                        family=AddressFamily.IPV4,
                        protocol=TransportProtocol.UDP,
                        address="127.0.0.1",
                        port=5514,
                    ),
                ),
                safety_classes=frozenset(),
            )
        )
        self.assertEqual(excluded.report.local.error_code, "ENDPOINT_PORT_EXCLUDED")
        self.assertEqual(excluded_binder.calls, 0)

        wildcard_binder = _Binder()
        wildcard_service = WindowsPreflightService(
            _Inspector(_inspection()),
            binder=wildcard_binder,
            clock_ns=lambda: _NOW_NS,
        )
        wildcard = wildcard_service.preflight(
            WindowsPreflightPlan(
                endpoints=(
                    ListenerEndpointPlan(
                        endpoint_id="ipv6-wildcard",
                        family=AddressFamily.IPV6,
                        protocol=TransportProtocol.UDP,
                        address="::",
                        port=5514,
                        scope=ListenerScope.WILDCARD,
                        remote_cidrs=("2001:db8::/64",),
                        firewall_rule_name="NetVerify-Wildcard",
                        lease_id="lease-wildcard",
                        lease_seconds=60,
                    ),
                ),
                safety_classes=frozenset({"EXTERNAL_LISTENER"}),
            )
        )
        self.assertEqual(
            wildcard.report.local.error_code,
            "WILDCARD_SIGNED_POLICY_REQUIRED",
        )
        self.assertEqual(wildcard_binder.calls, 0)

        external = ListenerEndpointPlan(
            endpoint_id="lab-syslog",
            family=AddressFamily.IPV4,
            protocol=TransportProtocol.UDP,
            address="192.0.2.10",
            port=5514,
            scope=ListenerScope.LAB_NIC,
            selected_interface_index=7,
            remote_cidrs=("192.0.2.0/24",),
            firewall_rule_name="NetVerify-Syslog",
            lease_id="lease-001",
            lease_seconds=60,
        )
        gpo_binder = _Binder()
        gpo_service = WindowsPreflightService(
            _Inspector(
                _inspection(
                    nics=(
                        NicRouteObservation(
                            "192.0.2.10",
                            7,
                            "Lab NIC",
                            "PUBLIC",
                            "PREFERRED",
                            True,
                        ),
                    ),
                    profiles=(FirewallProfileObservation("PUBLIC", True, "BLOCK", False),),
                    rules=(
                        FirewallRuleObservation(
                            name="NetVerify-Syslog",
                            enabled=True,
                            action="ALLOW",
                            direction="INBOUND",
                            protocol=TransportProtocol.UDP,
                            local_addresses=("192.0.2.10",),
                            local_ports=("5514",),
                            remote_cidrs=("192.0.2.0/24",),
                            profiles=("PUBLIC",),
                            program_path=None,
                            policy_store_source_type="LOCAL",
                            owner_tag="lease-001",
                        ),
                    ),
                )
            ),
            remote_probe=_verified_remote(),
            binder=gpo_binder,
            clock_ns=lambda: _NOW_NS,
        )
        gpo = gpo_service.preflight(
            WindowsPreflightPlan(
                endpoints=(external,),
                safety_classes=frozenset({"EXTERNAL_LISTENER"}),
            )
        )
        self.assertFalse(gpo.report.ready)
        self.assertEqual(
            gpo.report.firewall.state,
            FirewallReadinessState.BLOCKED.value,
        )
        self.assertEqual(
            gpo.report.firewall.error_code,
            "FIREWALL_GPO_LOCAL_MERGE_BLOCKED",
        )
        self.assertTrue(gpo_binder.sockets[0].closed)


if __name__ == "__main__":
    unittest.main()
