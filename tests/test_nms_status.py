from __future__ import annotations

import hashlib
import http.client
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.api import BootstrapTokenAuthority, LocalApiApplication, LocalApiServer
from netverify.engine import (
    CreateProject,
    RegisterDevice,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
)
from netverify.nms import (
    InMemoryNmsStatusStore,
    NmsKpiProfile,
    NmsKpiSourceProfile,
    NmsKpiTarget,
    NmsNormalizationRule,
    NmsPollAttemptStatus,
    NmsPollLease,
    NmsSourceEquivalence,
    NmsSourceRequest,
    NmsSourceSample,
    NmsStatusError,
    NmsStatusPlan,
    NmsStatusPoller,
    NmsStatusState,
)
from netverify.storage import SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        value = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_760_100_000_000 + value, random_bits=value)


class _VirtualClock:
    def __init__(self, wall_ns: int) -> None:
        self.wall_ns = wall_ns
        self.monotonic_ns = 0

    def wall(self) -> int:
        return self.wall_ns

    def monotonic(self) -> int:
        return self.monotonic_ns

    async def sleep(self, seconds: float) -> None:
        advance = round(seconds * 1_000_000_000)
        self.wall_ns += advance
        self.monotonic_ns += advance


class _ScriptedAdapter:
    def __init__(self, source_id: str, behavior: dict[int, tuple[str, str] | str]) -> None:
        self.source_id = source_id
        self.behavior = behavior
        self.calls: list[NmsSourceRequest] = []

    async def poll(self, request: NmsSourceRequest) -> NmsSourceSample:
        self.calls.append(request)
        behavior = self.behavior.get(request.cycle_index, "fail")
        if behavior == "fail":
            raise NmsStatusError("SCRIPTED_SOURCE_FAILURE", "scripted source failure")
        value, unit = behavior
        return NmsSourceSample(
            value=value,
            unit=unit,
            source_sample_id=f"{self.source_id}:{request.cycle_index}",
            observed_at_ns=1_760_100_000_000_000_000 + request.cycle_index,
        )


class NmsStatusTest(unittest.IsolatedAsyncioTestCase):
    async def test_pinned_normalization_equivalent_fallback_new_series_lease_and_api(self) -> None:
        start_ns = 1_760_100_000_000_000_000
        clock = _VirtualClock(start_ns)
        snmp_octets = _ScriptedAdapter(
            "snmp.if-octets",
            {0: ("10", "kilobytes"), 1: "fail"},
        )
        netconf_octets = _ScriptedAdapter(
            "netconf.if-octets",
            {1: ("20000", "bytes")},
        )
        snmp_cpu = _ScriptedAdapter("snmp.cpu", {0: "fail", 1: "fail"})
        ssh_cpu = _ScriptedAdapter("ssh.cpu", {0: ("50", "percent"), 1: ("51", "percent")})
        store = InMemoryNmsStatusStore()
        poller = NmsStatusPoller(
            {
                "snmp.if-octets": snmp_octets,
                "netconf.if-octets": netconf_octets,
                "snmp.cpu": snmp_cpu,
                "ssh.cpu": ssh_cpu,
            },
            store,
            clock_ns=clock.wall,
            monotonic_ns=clock.monotonic,
            sleep=clock.sleep,
        )
        with TemporaryDirectory() as directory:
            repository = SqliteRepository(Path(directory) / "nms-status.sqlite3")
            ids = _IdSequence()
            inventory = RepositoryProjectDeviceService(repository, id_factory=ids)
            runs = RepositoryRunStateService(repository, id_factory=ids)
            project = inventory.create_project(
                CreateProject("Status lab", "operator", "Asia/Seoul")
            )
            device = inventory.register_device(
                RegisterDevice(project.id, "router-01", "router-01.lab")
            )
            bytes_profile = NmsKpiProfile(
                profile_id="interface-input-bytes",
                profile_version=1,
                kpi_id="interface.input.bytes",
                output_unit="bytes",
                sources=(
                    NmsKpiSourceProfile(
                        "snmp.if-octets",
                        "snmp",
                        hashlib.sha256(b"1.3.6.1.2.1.ifInOctets").hexdigest(),
                        NmsNormalizationRule(
                            "snmp-kilobytes-to-bytes", "kilobytes", "bytes", "1000"
                        ),
                    ),
                    NmsKpiSourceProfile(
                        "netconf.if-octets",
                        "netconf",
                        hashlib.sha256(b"ietf-interfaces:in-octets").hexdigest(),
                        NmsNormalizationRule("netconf-bytes", "bytes", "bytes"),
                    ),
                ),
                equivalence_mappings=(
                    NmsSourceEquivalence(
                        "if-octets-equivalent-v1",
                        "snmp.if-octets",
                        "netconf.if-octets",
                        hashlib.sha256(b"interface input octets semantic v1").hexdigest(),
                    ),
                ),
            )
            cpu_profile = NmsKpiProfile(
                profile_id="cpu-percent",
                profile_version=1,
                kpi_id="system.cpu.percent",
                output_unit="percent",
                sources=(
                    NmsKpiSourceProfile(
                        "snmp.cpu",
                        "snmp",
                        hashlib.sha256(b"vendorCpuPercent").hexdigest(),
                        NmsNormalizationRule("snmp-cpu", "percent", "percent"),
                    ),
                    NmsKpiSourceProfile(
                        "ssh.cpu",
                        "ssh",
                        hashlib.sha256(b"show cpu").hexdigest(),
                        NmsNormalizationRule("ssh-cpu", "percent", "percent"),
                    ),
                ),
            )
            lease = NmsPollLease(
                run_id="run-status-001",
                lease_id="lease-status-001",
                issued_at_ns=start_ns - 1,
                expires_at_ns=start_ns + 2_000_000_000,
                interval_ns=1_000_000_000,
                poll_budget_ns=100_000_000,
                stale_after_ns=2_000_000_000,
                max_poll_cycles=10,
            )
            plan = NmsStatusPlan(
                project_id=project.id,
                lease=lease,
                targets=(
                    NmsKpiTarget(device.id, bytes_profile),
                    NmsKpiTarget(device.id, cpu_profile),
                ),
            )
            result = await poller.run(plan)

            self.assertEqual(result.stop_reason, "lease_expired")
            self.assertEqual(result.poll_cycles, 2)
            self.assertEqual(len(snmp_octets.calls), 2)
            self.assertEqual(len(netconf_octets.calls), 1)
            self.assertEqual(len(snmp_cpu.calls), 2)
            self.assertEqual(len(ssh_cpu.calls), 0)
            octet_series = [item for item in result.series if item.kpi_id == bytes_profile.kpi_id]
            self.assertEqual(tuple(item.generation for item in octet_series), (1, 2))
            self.assertTrue(all(item.continuous_from_series_id is None for item in octet_series))
            self.assertNotEqual(octet_series[0].series_id, octet_series[1].series_id)
            self.assertEqual(
                tuple(item.normalized_value for item in result.samples),
                ("10000", "20000"),
            )
            source_change = next(
                item for item in result.audits if item.event_type == "source_changed"
            )
            self.assertEqual(source_change.mapping_id, "if-octets-equivalent-v1")
            self.assertEqual(source_change.previous_series_id, octet_series[0].series_id)
            blocked = [
                item
                for item in result.attempts
                if item.status is NmsPollAttemptStatus.FALLBACK_BLOCKED
            ]
            self.assertEqual(len(blocked), 2)
            self.assertTrue(
                all(item.reason_code == "equivalence_mapping_missing" for item in blocked)
            )
            self.assertTrue(all(item.state is NmsStatusState.STALE for item in result.views))
            self.assertTrue(all(item.stale_reason == "lease_expired" for item in result.views))
            self.assertEqual(store.get_project_status(project.id), result)
            self.assertEqual(len(result.result_sha256), 64)

            with self.assertRaisesRegex(ValueError, "24x7"):
                NmsPollLease(
                    run_id="run-continuous",
                    lease_id="lease-continuous",
                    issued_at_ns=start_ns,
                    expires_at_ns=start_ns + 10_000_000_000,
                    interval_ns=1_000_000_000,
                    poll_budget_ns=100_000_000,
                    stale_after_ns=2_000_000_000,
                    max_poll_cycles=10,
                    continuous_24x7=True,
                )

            auth = BootstrapTokenAuthority(
                clock_ns=clock.wall,
                token_factory=lambda: "nms-status-token-000000000000000001",
            )
            credential = auth.issue(process_id=os.getpid(), ttl_seconds=60)
            server = LocalApiServer(
                LocalApiApplication(
                    auth=auth,
                    inventory=inventory,
                    runs=runs,
                    nms_status=store,
                    cursor_secret=b"nms-status-cursor-secret-32bytes!",
                    clock_ns=clock.wall,
                )
            ).start()
            try:
                status_code, body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/status",
                )
                self.assertEqual(status_code, 200)
                payload = body["status"]
                self.assertEqual(payload["stop_reason"], "lease_expired")
                self.assertEqual(payload["views"][0]["state"], "stale")
                self.assertEqual(payload["series"][1]["continuous_from_series_id"], None)
                self.assertEqual(payload["audits"][-1]["reason_code"], "lease_expired")
                serialized = json.dumps(payload)
                self.assertNotIn('"source_sample_id":', serialized)
                self.assertNotIn("snmp.if-octets:0", serialized)
            finally:
                server.close()
                repository.close()


def _request(
    server: LocalApiServer,
    token: str,
    process_id: int,
    target: str,
) -> tuple[int, dict[str, object]]:
    host, port = server.address
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(
            "GET",
            target,
            headers={
                "Authorization": f"Bearer {token}",
                "X-NetVerify-Process-ID": str(process_id),
            },
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


if __name__ == "__main__":
    unittest.main()
