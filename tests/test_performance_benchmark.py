from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace

from netverify.evidence.counter_profile import (
    CounterChain,
    CounterDirection,
    CounterEpoch,
    CounterEvidenceProfile,
    CounterEvidenceSnapshot,
    CounterFilter,
    CounterInterval,
    CounterProvider,
    CounterReason,
    CounterSample,
    CounterStageProfile,
    CounterStatus,
    CounterUnit,
    StageRequirement,
    counter_profile_to_payload,
)
from netverify.quality import (
    V1_BENCHMARK_PROFILES,
    BenchmarkAxis,
    BenchmarkEnvironment,
    BenchmarkManifest,
    BenchmarkPhase,
    BenchmarkPhaseObservation,
    BenchmarkProcessTopology,
    BenchmarkResourceObservation,
    CounterComparisonPlan,
    GeneratorProvenance,
    PerformanceBenchmarkRunner,
    PerformanceError,
    PerformanceVerdict,
    evaluate_benchmark,
    validate_v1_profile_catalog,
)


def _profile(profile_id: str = "FLOW-DATAGRAM"):
    return next(item for item in V1_BENCHMARK_PROFILES if item.profile_id == profile_id)


def _counter_profile(*, heterogeneous: bool = False) -> CounterEvidenceProfile:
    return CounterEvidenceProfile(
        "performance-counter-v1",
        (
            CounterStageProfile(
                "collector.accepted",
                CounterChain.SEMANTIC,
                CounterUnit.MESSAGE,
                StageRequirement.REQUIRED,
            ),
            CounterStageProfile(
                "generator.sent",
                CounterChain.TRANSPORT if heterogeneous else CounterChain.SEMANTIC,
                CounterUnit.DATAGRAM if heterogeneous else CounterUnit.MESSAGE,
                StageRequirement.REQUIRED,
            ),
            CounterStageProfile(
                "os.optional",
                CounterChain.SEMANTIC,
                CounterUnit.MESSAGE,
                StageRequirement.OPTIONAL,
            ),
        ),
    )


def _snapshot(
    *,
    required_unknown: bool = False,
    heterogeneous: bool = False,
) -> CounterEvidenceSnapshot:
    profile = _counter_profile(heterogeneous=heterogeneous)
    samples = []
    for stage in profile.stages:
        unknown = stage.stage == "os.optional" or (
            required_unknown and stage.stage == "generator.sent"
        )
        samples.append(
            CounterSample(
                stage=stage.stage,
                chain=stage.chain,
                host_id="bench-host",
                measurement_window_id="window-1",
                window_sequence=1,
                provider=CounterProvider.LEDGER,
                version="1",
                privilege="user",
                deployment_conditions=(("included", "yes"),),
                interface="loopback",
                interface_reason=None,
                direction=CounterDirection.INBOUND,
                unit=stage.unit,
                filter=CounterFilter.from_expression("profile=FLOW-DATAGRAM"),
                interval=CounterInterval(1, 11),
                epoch=CounterEpoch("monotonic", "boot-1"),
                value=None if unknown else 100_000,
                status=CounterStatus.UNKNOWN if unknown else CounterStatus.KNOWN,
                reason=(
                    CounterReason("COUNTER_UNAVAILABLE", "counter is unavailable")
                    if unknown
                    else None
                ),
            )
        )
    return CounterEvidenceSnapshot(profile, tuple(samples))


def _counter_profile_hash(profile: CounterEvidenceProfile) -> str:
    payload = json.dumps(
        counter_profile_to_payload(profile),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _manifest(*, heterogeneous: bool = False) -> BenchmarkManifest:
    counter_profile = _counter_profile(heterogeneous=heterogeneous)
    return BenchmarkManifest(
        profile=_profile(),
        environment=BenchmarkEnvironment(
            environment_profile_id="U7-155H-32G-LAB",
            windows_edition="Windows 11 Pro",
            windows_build="26100",
            architecture="x86_64",
            power_mode="best-performance",
            cpu_model="Intel Core Ultra 7 155H",
            ram_bytes=32 * 1024**3,
            storage_model="test-nvme",
            storage_kind="NVMe SSD",
            nic_model="loopback",
            nic_driver_version="1.0",
            nic_mtu=1500,
            nic_offload=(("checksum", "off"),),
            free_disk_bytes=1024**3,
        ),
        generator=GeneratorProvenance(
            implementation_id="independent-flow-generator",
            binary_sha256="a" * 64,
            source_sha256="b" * 64,
            provenance="test fixture",
            shared_code_inventory=("independent.flow.encoder",),
        ),
        topology=BenchmarkProcessTopology(
            collector_host_id="bench-host",
            generator_host_id="bench-host",
            engine_pid=100,
            collector_pid=101,
            generator_pid=102,
            external_generator=False,
        ),
        counter_profile_sha256=_counter_profile_hash(counter_profile),
        comparisons=(CounterComparisonPlan("generator.sent", "collector.accepted"),),
        collector_codec_ids=("netverify.flow.v5",),
        raw_storage_enabled=False,
        packet_capture_enabled=False,
        ui_live_sampling_rows_per_second=200,
        warm_cache=True,
        expected_output_bytes=1024,
        retention_disabled=True,
    )


def _resources() -> BenchmarkResourceObservation:
    return BenchmarkResourceObservation(
        working_set_average_bytes=1024**3,
        working_set_peak_bytes=2 * 1024**3,
        cpu_one_minute_average_peak_percent=30,
        ingest_queue_peak_utilization=0.25,
        api_ack_p95_ms=100,
        first_page_p95_ms=100,
        cancel_ack_p95_ms=500,
        disk_bytes_written=1024,
        worker_crashes=0,
        orphan_resources=0,
    )


def _observations(
    manifest: BenchmarkManifest,
    *,
    required_unknown: bool = False,
    stable_shortfall: bool = False,
    heterogeneous: bool = False,
) -> tuple[BenchmarkPhaseObservation, ...]:
    profile = manifest.profile
    snapshot = _snapshot(
        required_unknown=required_unknown,
        heterogeneous=heterogeneous,
    )
    phases = (
        (
            BenchmarkPhase.SUSTAINED,
            profile.sustained_target,
            profile.sustained_duration_ns,
        ),
        (BenchmarkPhase.BURST, profile.burst_target, profile.burst_duration_ns),
    )
    return tuple(
        BenchmarkPhaseObservation(
            profile_id=profile.profile_id,
            manifest_sha256=manifest.manifest_sha256,
            phase=phase,
            achieved_value=target,
            stable_value=target - 1
            if stable_shortfall and phase is BenchmarkPhase.SUSTAINED
            else target,
            actual_duration_ns=duration,
            generated_units=100_000,
            accepted_units=100_000,
            application_drops=0,
            parser_misclassifications=0,
            unexplained_loss=0,
            socket_queue_drops=0,
            counter_snapshot=snapshot,
            resources=_resources(),
        )
        for phase, target, duration in phases
        if target is not None and duration is not None
    )


class PerformanceBenchmarkTest(unittest.TestCase):
    def test_fixed_v1_catalog_covers_all_independent_axes_and_mixed_vector(self) -> None:
        self.assertEqual(len(V1_BENCHMARK_PROFILES), 17)
        validate_v1_profile_catalog(V1_BENCHMARK_PROFILES)
        axes = {(item.protocol, item.axis) for item in V1_BENCHMARK_PROFILES}
        for protocol in ("NETCONF", "AAA", "TFTP"):
            self.assertTrue(
                {
                    (protocol, BenchmarkAxis.RATE),
                    (protocol, BenchmarkAxis.CONCURRENCY),
                    (protocol, BenchmarkAxis.DURATION),
                }.issubset(axes)
            )
        mixed = _profile("MIXED-SOAK")
        self.assertEqual(mixed.sustained_duration_ns, 7_200_000_000_000)
        self.assertEqual(
            dict(mixed.sustained_subtargets),
            {
                "flow_datagram_per_second": 1_000,
                "flow_record_per_second": 20_000,
                "syslog_udp_message_per_second": 5_000,
            },
        )
        drifted = tuple(
            replace(item, sustained_target=1) if item.profile_id == "FLOW-DATAGRAM" else item
            for item in V1_BENCHMARK_PROFILES
        )
        with self.assertRaisesRegex(PerformanceError, "fixed V1 engineering baseline"):
            validate_v1_profile_catalog(drifted)

    def test_pass_preserves_measurements_and_optional_unknown_warning(self) -> None:
        manifest = _manifest()
        result = evaluate_benchmark(manifest, _observations(manifest))
        self.assertIs(result.verdict, PerformanceVerdict.PASS)
        sustained = result.phase_results[0]
        self.assertEqual(sustained.actual_stable_value, 2_000)
        self.assertEqual(sustained.generated_units, 100_000)
        self.assertEqual(sustained.accepted_units, 100_000)
        self.assertEqual(sustained.resources.disk_bytes_written, 1024)
        self.assertEqual(sustained.warnings, ("optional_counter_unknown:os.optional",))
        self.assertEqual(sustained.counter_checks[0].comparison.delta, 0)

    def test_unknown_required_is_inconclusive_and_shortfall_is_unsupported(self) -> None:
        manifest = _manifest()
        unknown = evaluate_benchmark(
            manifest,
            _observations(manifest, required_unknown=True),
        )
        self.assertIs(unknown.verdict, PerformanceVerdict.INCONCLUSIVE)
        self.assertIn(
            "required_counter_unknown:generator.sent",
            unknown.phase_results[0].causes,
        )
        shortfall = evaluate_benchmark(
            manifest,
            _observations(manifest, stable_shortfall=True),
        )
        self.assertIs(shortfall.verdict, PerformanceVerdict.UNSUPPORTED)
        self.assertIn("stable_target_not_reached", shortfall.phase_results[0].causes)
        self.assertEqual(shortfall.phase_results[0].actual_stable_value, 1_999)

    def test_generator_independence_and_cross_unit_comparison_are_enforced(self) -> None:
        base = _manifest()
        with self.assertRaisesRegex(PerformanceError, "reuses collector codec"):
            replace(
                base,
                generator=replace(
                    base.generator,
                    shared_code_inventory=("netverify.flow.v5",),
                ),
            )
        heterogeneous = _manifest(heterogeneous=True)
        with self.assertRaises(PerformanceError) as raised:
            evaluate_benchmark(
                heterogeneous,
                _observations(heterogeneous, heterogeneous=True),
            )
        self.assertEqual(raised.exception.code, "COUNTER_UNIT_COMPARISON_FORBIDDEN")


class _Adapter:
    def __init__(self, observations: tuple[BenchmarkPhaseObservation, ...]) -> None:
        self._observations = observations

    async def execute(
        self,
        manifest: BenchmarkManifest,
    ) -> tuple[BenchmarkPhaseObservation, ...]:
        return self._observations


class PerformanceBenchmarkRunnerTest(unittest.IsolatedAsyncioTestCase):
    async def test_runner_rejects_an_incomplete_required_v1_suite(self) -> None:
        manifest = _manifest()
        runner = PerformanceBenchmarkRunner()
        partial = await runner.run(
            (manifest,),
            {manifest.profile.profile_id: _Adapter(_observations(manifest))},
        )
        self.assertIs(partial.verdict, PerformanceVerdict.PASS)
        self.assertEqual(len(partial.missing_profile_ids), 16)
        with self.assertRaises(PerformanceError) as raised:
            await runner.run(
                (manifest,),
                {manifest.profile.profile_id: _Adapter(_observations(manifest))},
                require_complete_v1_suite=True,
            )
        self.assertEqual(raised.exception.code, "PERFORMANCE_V1_SUITE_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
