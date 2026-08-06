"""Bounded benchmark plans and evidence-first performance oracle."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from netverify.evidence.counter_profile import (
    CardinalityTransform,
    CounterComparison,
    CounterEvidenceError,
    CounterEvidenceSnapshot,
    CounterSample,
    CounterStatus,
    StageRequirement,
    compare_counter_samples,
    counter_profile_to_payload,
)


class BenchmarkAxis(str, Enum):
    RATE = "rate"
    CONCURRENCY = "concurrency"
    DURATION = "duration"
    DATAGRAM = "datagram"
    RECORD = "record"
    MIXED = "mixed"


class BenchmarkPhase(str, Enum):
    SUSTAINED = "sustained"
    BURST = "burst"


class PerformanceVerdict(str, Enum):
    PASS = "pass"
    UNSUPPORTED = "unsupported"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class BenchmarkProfile:
    profile_id: str
    protocol: str
    axis: BenchmarkAxis
    target_unit: str
    sustained_target: float
    sustained_duration_ns: int
    burst_target: float | None
    burst_duration_ns: int | None
    input_contract: tuple[tuple[str, str], ...]
    sustained_subtargets: tuple[tuple[str, float], ...] = ()
    burst_subtargets: tuple[tuple[str, float], ...] = ()
    burst_target_unit: str | None = None

    def __post_init__(self) -> None:
        for label, value in (
            ("profile_id", self.profile_id),
            ("protocol", self.protocol),
            ("target_unit", self.target_unit),
        ):
            _trimmed(value, label)
        if not isinstance(self.axis, BenchmarkAxis):
            raise TypeError("axis must be BenchmarkAxis")
        _positive_number(self.sustained_target, "sustained_target")
        _positive_integer(self.sustained_duration_ns, "sustained_duration_ns")
        if (self.burst_target is None) != (self.burst_duration_ns is None):
            raise ValueError("burst target and duration must both be present or absent")
        if self.burst_target is not None:
            _positive_number(self.burst_target, "burst_target")
            assert self.burst_duration_ns is not None
            _positive_integer(self.burst_duration_ns, "burst_duration_ns")
        _sorted_pairs(self.input_contract, "input_contract")
        _numeric_pairs(self.sustained_subtargets, "sustained_subtargets")
        _numeric_pairs(self.burst_subtargets, "burst_subtargets")
        if self.burst_target is None and self.burst_subtargets:
            raise ValueError("a profile without a burst cannot have burst subtargets")
        if self.burst_target is None and self.burst_target_unit is not None:
            raise ValueError("a profile without a burst cannot have a burst target unit")
        if self.burst_target_unit is not None:
            _trimmed(self.burst_target_unit, "burst_target_unit")
        if self.burst_target is not None and bool(self.sustained_subtargets) != bool(
            self.burst_subtargets
        ):
            raise ValueError("vector burst profiles require both sustained and burst subtargets")

    @property
    def profile_sha256(self) -> str:
        return hashlib.sha256(_canonical_json(_profile_payload(self))).hexdigest()


@dataclass(frozen=True, slots=True)
class BenchmarkEnvironment:
    environment_profile_id: str
    windows_edition: str
    windows_build: str
    architecture: str
    power_mode: str
    cpu_model: str
    ram_bytes: int
    storage_model: str
    storage_kind: str
    nic_model: str
    nic_driver_version: str
    nic_mtu: int
    nic_offload: tuple[tuple[str, str], ...]
    free_disk_bytes: int

    def __post_init__(self) -> None:
        for label, value in (
            ("environment_profile_id", self.environment_profile_id),
            ("windows_edition", self.windows_edition),
            ("windows_build", self.windows_build),
            ("architecture", self.architecture),
            ("power_mode", self.power_mode),
            ("cpu_model", self.cpu_model),
            ("storage_model", self.storage_model),
            ("storage_kind", self.storage_kind),
            ("nic_model", self.nic_model),
            ("nic_driver_version", self.nic_driver_version),
        ):
            _trimmed(value, label)
        if self.architecture.lower() not in {"amd64", "x86_64"}:
            raise ValueError("performance baseline requires Windows x64")
        _positive_integer(self.ram_bytes, "ram_bytes")
        _positive_integer(self.nic_mtu, "nic_mtu")
        _positive_integer(self.free_disk_bytes, "free_disk_bytes")
        _sorted_pairs(self.nic_offload, "nic_offload")


@dataclass(frozen=True, slots=True)
class GeneratorProvenance:
    implementation_id: str
    binary_sha256: str
    source_sha256: str
    provenance: str
    shared_code_inventory: tuple[str, ...]

    def __post_init__(self) -> None:
        _trimmed(self.implementation_id, "generator implementation_id")
        _sha256(self.binary_sha256, "generator binary_sha256")
        _sha256(self.source_sha256, "generator source_sha256")
        _trimmed(self.provenance, "generator provenance")
        if (
            not isinstance(self.shared_code_inventory, tuple)
            or any(
                not isinstance(value, str) or not value.strip()
                for value in self.shared_code_inventory
            )
            or self.shared_code_inventory != tuple(sorted(set(self.shared_code_inventory)))
        ):
            raise ValueError("shared_code_inventory must be unique sorted strings")


@dataclass(frozen=True, slots=True)
class BenchmarkProcessTopology:
    collector_host_id: str
    generator_host_id: str
    engine_pid: int
    collector_pid: int
    generator_pid: int
    external_generator: bool

    def __post_init__(self) -> None:
        _trimmed(self.collector_host_id, "collector_host_id")
        _trimmed(self.generator_host_id, "generator_host_id")
        for label, value in (
            ("engine_pid", self.engine_pid),
            ("collector_pid", self.collector_pid),
            ("generator_pid", self.generator_pid),
        ):
            _positive_integer(value, label)
        if len({self.engine_pid, self.collector_pid, self.generator_pid}) != 3:
            raise ValueError("engine, collector, and generator must be independent processes")
        if self.external_generator != (self.collector_host_id != self.generator_host_id):
            raise ValueError("external_generator must match generator host separation")


@dataclass(frozen=True, slots=True)
class HostClockBound:
    host_id: str
    wall_offset_ns: int
    uncertainty_ns: int

    def __post_init__(self) -> None:
        _trimmed(self.host_id, "clock host_id")
        _integer(self.wall_offset_ns, "wall_offset_ns")
        _non_negative_integer(self.uncertainty_ns, "uncertainty_ns")


@dataclass(frozen=True, slots=True)
class CrossHostWindowBinding:
    measurement_window_id: str
    window_sequence: int
    signed_phase_marker_sha256: str
    signature_receipt_sha256: str
    signature_verified: bool
    max_clock_uncertainty_ns: int
    clocks: tuple[HostClockBound, ...]

    def __post_init__(self) -> None:
        _trimmed(self.measurement_window_id, "measurement_window_id")
        _positive_integer(self.window_sequence, "window_sequence")
        _sha256(self.signed_phase_marker_sha256, "signed_phase_marker_sha256")
        _sha256(self.signature_receipt_sha256, "signature_receipt_sha256")
        if self.signature_verified is not True:
            raise ValueError("cross-host phase marker signature must be verified")
        _non_negative_integer(self.max_clock_uncertainty_ns, "max_clock_uncertainty_ns")
        if len(self.clocks) < 2 or len({clock.host_id for clock in self.clocks}) != len(
            self.clocks
        ):
            raise ValueError("cross-host binding requires unique clocks for at least two hosts")
        if any(clock.uncertainty_ns > self.max_clock_uncertainty_ns for clock in self.clocks):
            raise ValueError("cross-host clock uncertainty exceeds the O-04 bound")


@dataclass(frozen=True, slots=True)
class CounterComparisonPlan:
    left_stage: str
    right_stage: str
    transform: CardinalityTransform | None = None

    def __post_init__(self) -> None:
        _trimmed(self.left_stage, "left_stage")
        _trimmed(self.right_stage, "right_stage")
        if self.left_stage == self.right_stage:
            raise ValueError("counter comparison stages must be distinct")


@dataclass(frozen=True, slots=True)
class BenchmarkManifest:
    profile: BenchmarkProfile
    environment: BenchmarkEnvironment
    generator: GeneratorProvenance
    topology: BenchmarkProcessTopology
    counter_profile_sha256: str
    comparisons: tuple[CounterComparisonPlan, ...]
    collector_codec_ids: tuple[str, ...]
    raw_storage_enabled: bool
    packet_capture_enabled: bool
    ui_live_sampling_rows_per_second: int
    warm_cache: bool
    expected_output_bytes: int
    retention_disabled: bool
    cross_host_binding: CrossHostWindowBinding | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.profile, BenchmarkProfile):
            raise TypeError("profile must be BenchmarkProfile")
        canonical_profile = next(
            (item for item in V1_BENCHMARK_PROFILES if item.profile_id == self.profile.profile_id),
            None,
        )
        if canonical_profile is None or _profile_payload(self.profile) != _profile_payload(
            canonical_profile
        ):
            raise PerformanceError(
                "PERFORMANCE_PROFILE_NOT_CANONICAL",
                "benchmark manifest must bind an exact fixed V1 profile",
            )
        if not isinstance(self.environment, BenchmarkEnvironment):
            raise TypeError("environment must be BenchmarkEnvironment")
        if not isinstance(self.generator, GeneratorProvenance):
            raise TypeError("generator must be GeneratorProvenance")
        if not isinstance(self.topology, BenchmarkProcessTopology):
            raise TypeError("topology must be BenchmarkProcessTopology")
        _sha256(self.counter_profile_sha256, "counter_profile_sha256")
        if any(not isinstance(item, CounterComparisonPlan) for item in self.comparisons):
            raise TypeError("comparisons must contain CounterComparisonPlan values")
        if not self.comparisons or len(
            {(item.left_stage, item.right_stage) for item in self.comparisons}
        ) != len(self.comparisons):
            raise ValueError("comparisons must be non-empty with unique stage pairs")
        if self.collector_codec_ids != tuple(sorted(set(self.collector_codec_ids))):
            raise ValueError("collector_codec_ids must be unique and sorted")
        shared_code = set(self.generator.shared_code_inventory)
        forbidden = shared_code.intersection(self.collector_codec_ids)
        if forbidden:
            raise PerformanceError(
                "PERFORMANCE_GENERATOR_NOT_INDEPENDENT",
                f"generator reuses collector codec: {sorted(forbidden)[0]}",
            )
        if self.topology.external_generator and self.cross_host_binding is None:
            raise PerformanceError(
                "PERFORMANCE_CROSS_HOST_BINDING_REQUIRED",
                "external generator requires a signed cross-host window binding",
            )
        if not self.topology.external_generator and self.cross_host_binding is not None:
            raise ValueError("same-host benchmark must not attach a cross-host binding")
        if self.cross_host_binding is not None and not {
            self.topology.collector_host_id,
            self.topology.generator_host_id,
        }.issubset({clock.host_id for clock in self.cross_host_binding.clocks}):
            raise PerformanceError(
                "PERFORMANCE_CROSS_HOST_CLOCK_MISSING",
                "cross-host binding must cover the collector and generator hosts",
            )
        if self.environment.environment_profile_id != "U7-155H-32G-LAB":
            raise PerformanceError(
                "PERFORMANCE_ENVIRONMENT_PROFILE_INVALID",
                "V1 benchmark requires the U7-155H-32G-LAB environment profile",
            )
        if not isinstance(self.raw_storage_enabled, bool) or not isinstance(
            self.packet_capture_enabled, bool
        ):
            raise TypeError("raw storage and packet capture flags must be booleans")
        if (
            isinstance(self.ui_live_sampling_rows_per_second, bool)
            or not isinstance(self.ui_live_sampling_rows_per_second, int)
            or not 0 <= self.ui_live_sampling_rows_per_second <= 200
        ):
            raise ValueError("UI live sampling must be between 0 and 200 rows/s")
        if not isinstance(self.warm_cache, bool) or not isinstance(self.retention_disabled, bool):
            raise TypeError("cache and retention flags must be booleans")
        _positive_integer(self.expected_output_bytes, "expected_output_bytes")
        if self.environment.free_disk_bytes < self.expected_output_bytes * 2:
            raise PerformanceError(
                "PERFORMANCE_FREE_DISK_INSUFFICIENT",
                "free disk must cover at least twice the expected benchmark output",
            )
        if not self.retention_disabled:
            raise PerformanceError(
                "PERFORMANCE_RETENTION_MUST_BE_DISABLED",
                "retention must be disabled during a benchmark measurement window",
            )
        if self.profile.profile_id == "MIXED-SOAK" and self.packet_capture_enabled:
            raise PerformanceError(
                "PERFORMANCE_MIXED_CAPTURE_FORBIDDEN",
                "MIXED-SOAK requires raw packet capture off",
            )
        if self.profile.profile_id == "MIXED-SOAK" and self.ui_live_sampling_rows_per_second != 200:
            raise PerformanceError(
                "PERFORMANCE_MIXED_UI_SAMPLING_INVALID",
                "MIXED-SOAK requires UI live sampling at 200 rows/s",
            )

    @property
    def manifest_sha256(self) -> str:
        return hashlib.sha256(_canonical_json(_manifest_payload(self))).hexdigest()


@dataclass(frozen=True, slots=True)
class BenchmarkResourceObservation:
    working_set_average_bytes: int
    working_set_peak_bytes: int
    cpu_one_minute_average_peak_percent: float
    ingest_queue_peak_utilization: float
    api_ack_p95_ms: float
    first_page_p95_ms: float
    cancel_ack_p95_ms: float
    disk_bytes_written: int
    worker_crashes: int
    orphan_resources: int

    def __post_init__(self) -> None:
        for label, value in (
            ("working_set_average_bytes", self.working_set_average_bytes),
            ("working_set_peak_bytes", self.working_set_peak_bytes),
            ("disk_bytes_written", self.disk_bytes_written),
            ("worker_crashes", self.worker_crashes),
            ("orphan_resources", self.orphan_resources),
        ):
            _non_negative_integer(value, label)
        for label, value in (
            ("cpu_one_minute_average_peak_percent", self.cpu_one_minute_average_peak_percent),
            ("ingest_queue_peak_utilization", self.ingest_queue_peak_utilization),
            ("api_ack_p95_ms", self.api_ack_p95_ms),
            ("first_page_p95_ms", self.first_page_p95_ms),
            ("cancel_ack_p95_ms", self.cancel_ack_p95_ms),
        ):
            _non_negative_number(value, label)
        if self.cpu_one_minute_average_peak_percent > 100:
            raise ValueError("CPU percentage cannot exceed 100")
        if self.ingest_queue_peak_utilization > 1:
            raise ValueError("queue utilization cannot exceed 1")


@dataclass(frozen=True, slots=True)
class BenchmarkPhaseObservation:
    profile_id: str
    manifest_sha256: str
    phase: BenchmarkPhase
    achieved_value: float
    stable_value: float
    actual_duration_ns: int
    generated_units: int
    accepted_units: int
    application_drops: int
    parser_misclassifications: int
    unexplained_loss: int
    socket_queue_drops: int
    counter_snapshot: CounterEvidenceSnapshot
    resources: BenchmarkResourceObservation
    achieved_subvalues: tuple[tuple[str, float], ...] = ()
    stable_subvalues: tuple[tuple[str, float], ...] = ()

    def __post_init__(self) -> None:
        _trimmed(self.profile_id, "profile_id")
        _sha256(self.manifest_sha256, "manifest_sha256")
        if not isinstance(self.phase, BenchmarkPhase):
            raise TypeError("phase must be BenchmarkPhase")
        _non_negative_number(self.achieved_value, "achieved_value")
        _non_negative_number(self.stable_value, "stable_value")
        _positive_integer(self.actual_duration_ns, "actual_duration_ns")
        for label, value in (
            ("generated_units", self.generated_units),
            ("accepted_units", self.accepted_units),
            ("application_drops", self.application_drops),
            ("parser_misclassifications", self.parser_misclassifications),
            ("unexplained_loss", self.unexplained_loss),
            ("socket_queue_drops", self.socket_queue_drops),
        ):
            _non_negative_integer(value, label)
        if self.accepted_units > self.generated_units:
            raise ValueError("accepted units cannot exceed generated units")
        if not isinstance(self.counter_snapshot, CounterEvidenceSnapshot):
            raise TypeError("counter_snapshot must be CounterEvidenceSnapshot")
        if not isinstance(self.resources, BenchmarkResourceObservation):
            raise TypeError("resources must be BenchmarkResourceObservation")
        _numeric_pairs(self.achieved_subvalues, "achieved_subvalues")
        _numeric_pairs(self.stable_subvalues, "stable_subvalues")
        if {name for name, _ in self.achieved_subvalues} != {
            name for name, _ in self.stable_subvalues
        }:
            raise ValueError("achieved and stable subvalue keys must match")


@dataclass(frozen=True, slots=True)
class BenchmarkCounterCheck:
    left_stage: str
    right_stage: str
    comparison_scope: str
    comparison: CounterComparison


@dataclass(frozen=True, slots=True)
class BenchmarkPhaseResult:
    profile_id: str
    phase: BenchmarkPhase
    verdict: PerformanceVerdict
    target_value: float
    target_unit: str
    achieved_value: float
    actual_stable_value: float
    target_subvalues: tuple[tuple[str, float], ...]
    achieved_subvalues: tuple[tuple[str, float], ...]
    actual_stable_subvalues: tuple[tuple[str, float], ...]
    actual_duration_ns: int
    generated_units: int
    accepted_units: int
    application_drops: int
    parser_misclassifications: int
    unexplained_loss: int
    socket_queue_drops: int
    resources: BenchmarkResourceObservation
    causes: tuple[str, ...]
    warnings: tuple[str, ...]
    counter_checks: tuple[BenchmarkCounterCheck, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    manifest_sha256: str
    profile_id: str
    verdict: PerformanceVerdict
    phase_results: tuple[BenchmarkPhaseResult, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkSuiteResult:
    verdict: PerformanceVerdict
    results: tuple[BenchmarkResult, ...]
    missing_profile_ids: tuple[str, ...]


class PerformanceError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@runtime_checkable
class BenchmarkExecutionAdapter(Protocol):
    async def execute(
        self,
        manifest: BenchmarkManifest,
    ) -> tuple[BenchmarkPhaseObservation, ...]: ...


class PerformanceBenchmarkRunner:
    def __init__(self, *, max_profiles: int = 32) -> None:
        if isinstance(max_profiles, bool) or not isinstance(max_profiles, int) or max_profiles < 1:
            raise ValueError("max_profiles must be a positive integer")
        self._max_profiles = max_profiles

    async def run(
        self,
        manifests: tuple[BenchmarkManifest, ...],
        adapters: dict[str, BenchmarkExecutionAdapter],
        *,
        require_complete_v1_suite: bool = False,
    ) -> BenchmarkSuiteResult:
        if not manifests or len(manifests) > self._max_profiles:
            raise PerformanceError(
                "PERFORMANCE_PROFILE_COUNT_INVALID",
                "benchmark profile count is empty or exceeds the runner bound",
            )
        profile_ids = tuple(manifest.profile.profile_id for manifest in manifests)
        if len(set(profile_ids)) != len(profile_ids):
            raise PerformanceError(
                "PERFORMANCE_PROFILE_DUPLICATE",
                "benchmark suite profile IDs must be unique",
            )
        missing = tuple(sorted(set(V1_BENCHMARK_PROFILE_IDS).difference(profile_ids)))
        if require_complete_v1_suite and missing:
            raise PerformanceError(
                "PERFORMANCE_V1_SUITE_INCOMPLETE",
                f"V1 benchmark suite is missing {missing[0]}",
            )
        results: list[BenchmarkResult] = []
        for manifest in manifests:
            adapter = adapters.get(manifest.profile.profile_id)
            if adapter is None or not isinstance(adapter, BenchmarkExecutionAdapter):
                raise PerformanceError(
                    "PERFORMANCE_ADAPTER_MISSING",
                    f"benchmark adapter is missing for {manifest.profile.profile_id}",
                )
            observations = await adapter.execute(manifest)
            results.append(evaluate_benchmark(manifest, observations))
        verdict = _aggregate_verdict(tuple(result.verdict for result in results))
        return BenchmarkSuiteResult(verdict, tuple(results), missing)


def evaluate_benchmark(
    manifest: BenchmarkManifest,
    observations: tuple[BenchmarkPhaseObservation, ...],
) -> BenchmarkResult:
    if not isinstance(manifest, BenchmarkManifest):
        raise TypeError("manifest must be BenchmarkManifest")
    expected_phases = (
        (BenchmarkPhase.SUSTAINED, BenchmarkPhase.BURST)
        if manifest.profile.burst_target is not None
        else (BenchmarkPhase.SUSTAINED,)
    )
    if tuple(observation.phase for observation in observations) != expected_phases:
        raise PerformanceError(
            "PERFORMANCE_PHASE_COVERAGE_INVALID",
            "benchmark observations do not cover the exact required phases in order",
        )
    results: list[BenchmarkPhaseResult] = []
    for observation in observations:
        if observation.profile_id != manifest.profile.profile_id:
            raise PerformanceError(
                "PERFORMANCE_PROFILE_BINDING_MISMATCH",
                "benchmark observation belongs to another profile",
            )
        if observation.manifest_sha256 != manifest.manifest_sha256:
            raise PerformanceError(
                "PERFORMANCE_MANIFEST_BINDING_MISMATCH",
                "benchmark observation manifest hash does not match",
            )
        expected_counter_hash = hashlib.sha256(
            _canonical_json(counter_profile_to_payload(observation.counter_snapshot.profile))
        ).hexdigest()
        if expected_counter_hash != manifest.counter_profile_sha256:
            raise PerformanceError(
                "PERFORMANCE_COUNTER_PROFILE_MISMATCH",
                "counter snapshot profile differs from the benchmark manifest",
            )
        observed_hosts = {sample.host_id for sample in observation.counter_snapshot.samples}
        expected_hosts = {
            manifest.topology.collector_host_id,
            manifest.topology.generator_host_id,
        }
        if observed_hosts != expected_hosts:
            raise PerformanceError(
                "PERFORMANCE_COUNTER_HOST_COVERAGE_INVALID",
                "counter snapshot must cover exactly the benchmark topology hosts",
            )
        results.append(_evaluate_phase(manifest, observation))
    phase_results = tuple(results)
    return BenchmarkResult(
        manifest.manifest_sha256,
        manifest.profile.profile_id,
        _aggregate_verdict(tuple(result.verdict for result in phase_results)),
        phase_results,
    )


def validate_v1_profile_catalog(
    profiles: tuple[BenchmarkProfile, ...],
) -> None:
    ids = tuple(profile.profile_id for profile in profiles)
    if set(ids) != set(V1_BENCHMARK_PROFILE_IDS) or len(ids) != len(set(ids)):
        raise PerformanceError(
            "PERFORMANCE_PROFILE_CATALOG_INVALID",
            "benchmark catalog must contain every V1 profile exactly once",
        )
    axes = {(profile.protocol, profile.axis) for profile in profiles}
    for protocol in ("NETCONF", "AAA", "TFTP"):
        required = {
            (protocol, BenchmarkAxis.RATE),
            (protocol, BenchmarkAxis.CONCURRENCY),
            (protocol, BenchmarkAxis.DURATION),
        }
        if not required.issubset(axes):
            raise PerformanceError(
                "PERFORMANCE_AXIS_COVERAGE_INVALID",
                f"{protocol} requires independent rate, concurrency, and duration profiles",
            )
    if not {
        ("FLOW", BenchmarkAxis.DATAGRAM),
        ("FLOW", BenchmarkAxis.RECORD),
    }.issubset(axes):
        raise PerformanceError(
            "PERFORMANCE_FLOW_AXIS_COVERAGE_INVALID",
            "FLOW datagram and record profiles must both exist",
        )
    canonical = {profile.profile_id: _profile_payload(profile) for profile in V1_BENCHMARK_PROFILES}
    if any(_profile_payload(profile) != canonical[profile.profile_id] for profile in profiles):
        raise PerformanceError(
            "PERFORMANCE_PROFILE_CATALOG_DRIFT",
            "benchmark catalog differs from the fixed V1 engineering baseline",
        )


def _evaluate_phase(
    manifest: BenchmarkManifest,
    observation: BenchmarkPhaseObservation,
) -> BenchmarkPhaseResult:
    profile = manifest.profile
    target = (
        profile.sustained_target
        if observation.phase is BenchmarkPhase.SUSTAINED
        else profile.burst_target
    )
    expected_duration = (
        profile.sustained_duration_ns
        if observation.phase is BenchmarkPhase.SUSTAINED
        else profile.burst_duration_ns
    )
    assert target is not None and expected_duration is not None
    causes: list[str] = []
    warnings: list[str] = []
    inconclusive = False
    for stage_profile, sample in zip(
        observation.counter_snapshot.profile.stages,
        observation.counter_snapshot.samples,
        strict=True,
    ):
        if sample.status is CounterStatus.KNOWN:
            continue
        if stage_profile.requirement is StageRequirement.REQUIRED:
            inconclusive = True
            causes.append(f"required_counter_unknown:{sample.stage}")
        elif stage_profile.requirement is StageRequirement.OPTIONAL:
            warnings.append(f"optional_counter_unknown:{sample.stage}")
    checks = _counter_checks(manifest, observation.counter_snapshot)
    for check in checks:
        if check.comparison.delta != 0:
            causes.append(f"counter_delta_nonzero:{check.left_stage}:{check.right_stage}")
    if observation.actual_duration_ns < expected_duration:
        causes.append("duration_below_profile")
    if observation.achieved_value < target:
        causes.append("target_not_reached")
    if observation.stable_value < target:
        causes.append("stable_target_not_reached")
    expected_subtargets = dict(
        profile.sustained_subtargets
        if observation.phase is BenchmarkPhase.SUSTAINED
        else profile.burst_subtargets
    )
    achieved_subvalues = dict(observation.achieved_subvalues)
    stable_subvalues = dict(observation.stable_subvalues)
    if set(achieved_subvalues) != set(expected_subtargets):
        raise PerformanceError(
            "PERFORMANCE_VECTOR_COVERAGE_INVALID",
            "benchmark observation does not cover the exact profile target vector",
        )
    for name, subtarget in expected_subtargets.items():
        if achieved_subvalues[name] < subtarget:
            causes.append(f"subtarget_not_reached:{name}")
        if stable_subvalues[name] < subtarget:
            causes.append(f"stable_subtarget_not_reached:{name}")
    if observation.phase is BenchmarkPhase.SUSTAINED:
        if observation.application_drops:
            causes.append("application_drop_nonzero")
        if observation.parser_misclassifications:
            causes.append("parser_misclassification_nonzero")
        if observation.unexplained_loss:
            causes.append("unexplained_loss_nonzero")
        if observation.socket_queue_drops:
            causes.append("socket_queue_drop_nonzero")
    else:
        if observation.generated_units == 0:
            causes.append("burst_generated_units_zero")
        accounted_loss = (
            observation.application_drops
            + observation.unexplained_loss
            + observation.socket_queue_drops
        )
        loss = max(observation.generated_units - observation.accepted_units, accounted_loss)
        loss_rate = loss / observation.generated_units if observation.generated_units else 0.0
        if loss_rate > 0.001:
            causes.append("burst_loss_above_0.1_percent")
        if observation.parser_misclassifications:
            causes.append("parser_misclassification_nonzero")
    resources = observation.resources
    if resources.worker_crashes:
        causes.append("worker_crash_nonzero")
    if resources.orphan_resources:
        causes.append("orphan_resource_nonzero")
    if resources.cancel_ack_p95_ms > 1_000:
        causes.append("cancel_ack_p95_above_1000ms")
    api_limit = 500 if profile.profile_id == "MIXED-SOAK" else 200
    if resources.api_ack_p95_ms > api_limit or resources.first_page_p95_ms > api_limit:
        causes.append(f"interactive_p95_above_{api_limit}ms")
    if profile.profile_id == "MIXED-SOAK":
        gib = 1024**3
        if resources.working_set_average_bytes > 8 * gib:
            causes.append("working_set_average_above_8GiB")
        if resources.working_set_peak_bytes > 12 * gib:
            causes.append("working_set_peak_above_12GiB")
        if resources.cpu_one_minute_average_peak_percent > 70:
            causes.append("cpu_one_minute_average_above_70_percent")
        if resources.ingest_queue_peak_utilization > 0.8:
            causes.append("ingest_queue_above_80_percent")
    verdict = (
        PerformanceVerdict.INCONCLUSIVE
        if inconclusive
        else PerformanceVerdict.UNSUPPORTED
        if causes
        else PerformanceVerdict.PASS
    )
    return BenchmarkPhaseResult(
        profile.profile_id,
        observation.phase,
        verdict,
        target,
        (
            profile.target_unit
            if observation.phase is BenchmarkPhase.SUSTAINED
            else profile.burst_target_unit or profile.target_unit
        ),
        observation.achieved_value,
        observation.stable_value,
        tuple(sorted(expected_subtargets.items())),
        observation.achieved_subvalues,
        observation.stable_subvalues,
        observation.actual_duration_ns,
        observation.generated_units,
        observation.accepted_units,
        observation.application_drops,
        observation.parser_misclassifications,
        observation.unexplained_loss,
        observation.socket_queue_drops,
        observation.resources,
        tuple(causes),
        tuple(warnings),
        checks,
    )


def _counter_checks(
    manifest: BenchmarkManifest,
    snapshot: CounterEvidenceSnapshot,
) -> tuple[BenchmarkCounterCheck, ...]:
    by_stage = {sample.stage: sample for sample in snapshot.samples}
    checks: list[BenchmarkCounterCheck] = []
    for plan in manifest.comparisons:
        try:
            left = by_stage[plan.left_stage]
            right = by_stage[plan.right_stage]
        except KeyError as cause:
            raise PerformanceError(
                "PERFORMANCE_COUNTER_STAGE_MISSING",
                "counter comparison references an absent stage",
            ) from cause
        if left.status is not CounterStatus.KNOWN or right.status is not CounterStatus.KNOWN:
            continue
        if left.host_id == right.host_id:
            try:
                comparison = compare_counter_samples(left, right, transform=plan.transform)
            except CounterEvidenceError as cause:
                raise PerformanceError(cause.code, str(cause)) from cause
            scope = "same_host_monotonic"
        else:
            comparison = _compare_cross_host(manifest, left, right, plan.transform)
            scope = "cross_host_signed_window"
        checks.append(BenchmarkCounterCheck(plan.left_stage, plan.right_stage, scope, comparison))
    return tuple(checks)


def _compare_cross_host(
    manifest: BenchmarkManifest,
    left: CounterSample,
    right: CounterSample,
    transform: CardinalityTransform | None,
) -> CounterComparison:
    binding = manifest.cross_host_binding
    if binding is None:
        raise PerformanceError(
            "PERFORMANCE_CROSS_HOST_BINDING_REQUIRED",
            "cross-host counters cannot be compared without a signed window binding",
        )
    if (
        left.measurement_window_id != binding.measurement_window_id
        or right.measurement_window_id != binding.measurement_window_id
        or left.window_sequence != binding.window_sequence
        or right.window_sequence != binding.window_sequence
        or left.filter != right.filter
    ):
        raise PerformanceError(
            "PERFORMANCE_CROSS_HOST_SCOPE_MISMATCH",
            "cross-host counters do not share the signed measurement window and filter",
        )
    hosts = {clock.host_id for clock in binding.clocks}
    if left.host_id not in hosts or right.host_id not in hosts:
        raise PerformanceError(
            "PERFORMANCE_CROSS_HOST_CLOCK_MISSING",
            "cross-host counter host is absent from the clock binding",
        )
    assert left.value is not None and right.value is not None
    if left.chain is right.chain and left.unit is right.unit:
        if transform is not None:
            raise PerformanceError(
                "COUNTER_TRANSFORM_UNNECESSARY",
                "same-unit cross-host counters must not apply a transform",
            )
        normalized = left.value
        transform_id = None
    else:
        if transform is None:
            raise PerformanceError(
                "COUNTER_UNIT_COMPARISON_FORBIDDEN",
                "different cross-host chains or units require an approved transform",
            )
        if (
            transform.source_chain is not left.chain
            or transform.source_unit is not left.unit
            or transform.target_chain is not right.chain
            or transform.target_unit is not right.unit
        ):
            raise PerformanceError(
                "COUNTER_TRANSFORM_MISMATCH",
                "cross-host transform does not bind both chain/unit inputs",
            )
        normalized = left.value * transform.numerator / transform.denominator
        transform_id = transform.transform_id
    return CounterComparison(
        left_value=left.value,
        right_value=right.value,
        normalized_left_value=normalized,
        delta=right.value - normalized,
        transform_id=transform_id,
    )


def _aggregate_verdict(verdicts: tuple[PerformanceVerdict, ...]) -> PerformanceVerdict:
    if PerformanceVerdict.INCONCLUSIVE in verdicts:
        return PerformanceVerdict.INCONCLUSIVE
    if PerformanceVerdict.UNSUPPORTED in verdicts:
        return PerformanceVerdict.UNSUPPORTED
    return PerformanceVerdict.PASS


def _profile(
    profile_id: str,
    protocol: str,
    axis: BenchmarkAxis,
    unit: str,
    sustained_target: float,
    sustained_seconds: int,
    burst_target: float | None,
    burst_seconds: int | None,
    sustained_subtargets: tuple[tuple[str, float], ...] = (),
    burst_subtargets: tuple[tuple[str, float], ...] = (),
    burst_target_unit: str | None = None,
    **inputs: str,
) -> BenchmarkProfile:
    return BenchmarkProfile(
        profile_id,
        protocol,
        axis,
        unit,
        sustained_target,
        sustained_seconds * 1_000_000_000,
        burst_target,
        None if burst_seconds is None else burst_seconds * 1_000_000_000,
        tuple(sorted(inputs.items())),
        sustained_subtargets,
        burst_subtargets,
        burst_target_unit,
    )


def _profile_payload(profile: BenchmarkProfile) -> dict[str, object]:
    return {
        "axis": profile.axis.value,
        "burst_duration_ns": profile.burst_duration_ns,
        "burst_target": profile.burst_target,
        "burst_target_unit": profile.burst_target_unit,
        "burst_subtargets": dict(profile.burst_subtargets),
        "input_contract": dict(profile.input_contract),
        "profile_id": profile.profile_id,
        "protocol": profile.protocol,
        "sustained_duration_ns": profile.sustained_duration_ns,
        "sustained_target": profile.sustained_target,
        "sustained_subtargets": dict(profile.sustained_subtargets),
        "target_unit": profile.target_unit,
    }


def _manifest_payload(manifest: BenchmarkManifest) -> dict[str, object]:
    return {
        "collector_codec_ids": list(manifest.collector_codec_ids),
        "comparisons": [
            {
                "left_stage": item.left_stage,
                "right_stage": item.right_stage,
                "transform": (
                    None
                    if item.transform is None
                    else {
                        "denominator": item.transform.denominator,
                        "numerator": item.transform.numerator,
                        "profile_id": item.transform.profile_id,
                        "source_chain": item.transform.source_chain.value,
                        "source_unit": item.transform.source_unit.value,
                        "target_chain": item.transform.target_chain.value,
                        "target_unit": item.transform.target_unit.value,
                        "transform_id": item.transform.transform_id,
                    }
                ),
            }
            for item in manifest.comparisons
        ],
        "counter_profile_sha256": manifest.counter_profile_sha256,
        "cross_host_binding": (
            None
            if manifest.cross_host_binding is None
            else {
                "clocks": [
                    {
                        "host_id": clock.host_id,
                        "uncertainty_ns": clock.uncertainty_ns,
                        "wall_offset_ns": clock.wall_offset_ns,
                    }
                    for clock in manifest.cross_host_binding.clocks
                ],
                "max_clock_uncertainty_ns": manifest.cross_host_binding.max_clock_uncertainty_ns,
                "measurement_window_id": manifest.cross_host_binding.measurement_window_id,
                "signature_receipt_sha256": manifest.cross_host_binding.signature_receipt_sha256,
                "signature_verified": manifest.cross_host_binding.signature_verified,
                "signed_phase_marker_sha256": (
                    manifest.cross_host_binding.signed_phase_marker_sha256
                ),
                "window_sequence": manifest.cross_host_binding.window_sequence,
            }
        ),
        "environment": {
            "architecture": manifest.environment.architecture,
            "cpu_model": manifest.environment.cpu_model,
            "environment_profile_id": manifest.environment.environment_profile_id,
            "free_disk_bytes": manifest.environment.free_disk_bytes,
            "nic_driver_version": manifest.environment.nic_driver_version,
            "nic_model": manifest.environment.nic_model,
            "nic_mtu": manifest.environment.nic_mtu,
            "nic_offload": dict(manifest.environment.nic_offload),
            "power_mode": manifest.environment.power_mode,
            "ram_bytes": manifest.environment.ram_bytes,
            "storage_kind": manifest.environment.storage_kind,
            "storage_model": manifest.environment.storage_model,
            "windows_build": manifest.environment.windows_build,
            "windows_edition": manifest.environment.windows_edition,
        },
        "expected_output_bytes": manifest.expected_output_bytes,
        "generator": {
            "binary_sha256": manifest.generator.binary_sha256,
            "implementation_id": manifest.generator.implementation_id,
            "provenance": manifest.generator.provenance,
            "shared_code_inventory": list(manifest.generator.shared_code_inventory),
            "source_sha256": manifest.generator.source_sha256,
        },
        "packet_capture_enabled": manifest.packet_capture_enabled,
        "profile": _profile_payload(manifest.profile),
        "raw_storage_enabled": manifest.raw_storage_enabled,
        "retention_disabled": manifest.retention_disabled,
        "topology": {
            "collector_host_id": manifest.topology.collector_host_id,
            "collector_pid": manifest.topology.collector_pid,
            "engine_pid": manifest.topology.engine_pid,
            "external_generator": manifest.topology.external_generator,
            "generator_host_id": manifest.topology.generator_host_id,
            "generator_pid": manifest.topology.generator_pid,
        },
        "ui_live_sampling_rows_per_second": manifest.ui_live_sampling_rows_per_second,
        "warm_cache": manifest.warm_cache,
    }


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _trimmed(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty trimmed string")


def _sha256(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")


def _integer(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")


def _positive_integer(value: object, label: str) -> None:
    _integer(value, label)
    if value < 1:
        raise ValueError(f"{label} must be positive")


def _non_negative_integer(value: object, label: str) -> None:
    _integer(value, label)
    if value < 0:
        raise ValueError(f"{label} must be non-negative")


def _positive_number(value: object, label: str) -> None:
    _non_negative_number(value, label)
    if value <= 0:
        raise ValueError(f"{label} must be positive")


def _non_negative_number(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ValueError(f"{label} must be a finite number")
    if value < 0:
        raise ValueError(f"{label} must be non-negative")


def _sorted_pairs(value: object, label: str) -> None:
    if (
        not isinstance(value, tuple)
        or not value
        or any(
            not isinstance(item, tuple)
            or len(item) != 2
            or any(not isinstance(part, str) or not part for part in item)
            for item in value
        )
        or value != tuple(sorted(value))
        or len({name for name, _ in value}) != len(value)
    ):
        raise ValueError(f"{label} must be non-empty unique sorted string pairs")


def _numeric_pairs(value: object, label: str) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{label} must be a tuple")
    if (
        any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not isinstance(item[0], str)
            or not item[0]
            for item in value
        )
        or value != tuple(sorted(value))
        or len({name for name, _ in value}) != len(value)
    ):
        raise ValueError(f"{label} must be unique sorted name/value pairs")
    for name, number in value:
        _positive_number(number, f"{label}.{name}")


V1_BENCHMARK_PROFILES = (
    _profile(
        "FLOW-DATAGRAM",
        "FLOW",
        BenchmarkAxis.DATAGRAM,
        "datagram_per_second",
        2_000,
        1_800,
        5_000,
        10,
        average_records_per_datagram="20",
        protocol_mix="v5/v9/IPFIX",
        templates_per_exporter="20",
    ),
    _profile(
        "FLOW-RECORD",
        "FLOW",
        BenchmarkAxis.RECORD,
        "record_per_second",
        40_000,
        1_800,
        100_000,
        10,
        normalized_row_average_bytes="96",
        options_percent="5",
        variable_ie_percent="20",
    ),
    _profile(
        "SYSLOG-UDP",
        "SYSLOG",
        BenchmarkAxis.RATE,
        "message_per_second",
        10_000,
        1_800,
        25_000,
        10,
        average_message_bytes="256",
        format_mix="RFC3164/RFC5424 50:50",
        transport="UDP",
    ),
    _profile(
        "SYSLOG-TCP",
        "SYSLOG",
        BenchmarkAxis.RATE,
        "message_per_second",
        5_000,
        1_800,
        10_000,
        10,
        average_message_bytes="256",
        connections="4",
        framing_mix="octet/non-transparent 50:50",
        transport="TCP",
    ),
    _profile(
        "SYSLOG-TLS",
        "SYSLOG",
        BenchmarkAxis.RATE,
        "message_per_second",
        2_000,
        1_800,
        5_000,
        10,
        average_message_bytes="256",
        connections="4",
        tls_profile="fixed",
        transport="TLS",
    ),
    _profile(
        "SNMP-v3",
        "SNMP",
        BenchmarkAxis.RATE,
        "request_response_per_second",
        300,
        600,
        600,
        10,
        auth_priv="SHA-2/AES",
        oids_per_request="10",
        version="v3",
    ),
    _profile(
        "NETCONF-RATE",
        "NETCONF",
        BenchmarkAxis.RATE,
        "rpc_per_second",
        50,
        600,
        100,
        10,
        rpc_kind="read",
        xml_average_bytes="16384",
    ),
    _profile(
        "NETCONF-CONCURRENCY",
        "NETCONF",
        BenchmarkAxis.CONCURRENCY,
        "session",
        16,
        600,
        32,
        10,
        rpc_rate_per_session="1/s",
    ),
    _profile(
        "NETCONF-DURATION",
        "NETCONF",
        BenchmarkAxis.DURATION,
        "session",
        8,
        7_200,
        None,
        None,
        observations="reconnect/notification/memory-handle-slope",
    ),
    _profile(
        "AAA-RATE",
        "AAA",
        BenchmarkAxis.RATE,
        "workload_vector",
        1,
        600,
        2,
        10,
        sustained_subtargets=(
            ("radius_txn_per_second", 200),
            ("tacacs_txn_per_second", 50),
        ),
        burst_subtargets=(
            ("radius_txn_per_second", 400),
            ("tacacs_txn_per_second", 100),
        ),
        mix="policy/challenge/duplicate",
    ),
    _profile(
        "AAA-CONCURRENCY",
        "AAA",
        BenchmarkAxis.CONCURRENCY,
        "workload_vector",
        1,
        600,
        2,
        10,
        sustained_subtargets=(
            ("radius_logical_request", 32),
            ("tacacs_session", 16),
        ),
        burst_subtargets=(
            ("radius_logical_request", 64),
            ("tacacs_session", 32),
        ),
        mix="state",
    ),
    _profile(
        "AAA-DURATION",
        "AAA",
        BenchmarkAxis.DURATION,
        "percent_of_sustained",
        25,
        7_200,
        None,
        None,
        observations="accounting/duplicate/failover/state-leak",
    ),
    _profile(
        "FTP",
        "FTP",
        BenchmarkAxis.RATE,
        "megabit_per_second",
        300,
        600,
        2,
        10,
        burst_target_unit="stream",
        file_bytes="1073741824",
        hash="required",
        mode="passive-binary",
    ),
    _profile(
        "TFTP-RATE",
        "TFTP",
        BenchmarkAxis.RATE,
        "megabit_per_second",
        20,
        600,
        40,
        10,
        blksize="1468",
        file_bytes="104857600",
        loss_percent="0",
    ),
    _profile(
        "TFTP-CONCURRENCY",
        "TFTP",
        BenchmarkAxis.CONCURRENCY,
        "transfer",
        8,
        600,
        16,
        10,
        operation_mix="RRQ/WRQ 50:50",
    ),
    _profile(
        "TFTP-DURATION",
        "TFTP",
        BenchmarkAxis.DURATION,
        "transfer",
        4,
        7_200,
        None,
        None,
        observations="retry/handle-slope",
    ),
    _profile(
        "MIXED-SOAK",
        "MIXED",
        BenchmarkAxis.MIXED,
        "workload_vector",
        1,
        7_200,
        2,
        10,
        sustained_subtargets=(
            ("flow_datagram_per_second", 1_000),
            ("flow_record_per_second", 20_000),
            ("syslog_udp_message_per_second", 5_000),
        ),
        burst_subtargets=(
            ("flow_datagram_per_second", 2_000),
            ("flow_record_per_second", 40_000),
            ("syslog_udp_message_per_second", 10_000),
        ),
        raw_packet_capture="off",
        ui_live_sampling_rows_per_second="200",
    ),
)

V1_BENCHMARK_PROFILE_IDS = tuple(profile.profile_id for profile in V1_BENCHMARK_PROFILES)

validate_v1_profile_catalog(V1_BENCHMARK_PROFILES)
