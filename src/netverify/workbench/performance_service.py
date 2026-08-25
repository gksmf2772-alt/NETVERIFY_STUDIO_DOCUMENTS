"""Product-facing fixed-profile performance evidence evaluator."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict
from enum import Enum
from typing import Any

from netverify.evidence import (
    CardinalityTransform,
    CounterChain,
    CounterUnit,
    counter_profile_to_payload,
    counter_snapshot_from_payload,
)
from netverify.quality import (
    V1_BENCHMARK_PROFILES,
    BenchmarkEnvironment,
    BenchmarkManifest,
    BenchmarkPhase,
    BenchmarkPhaseObservation,
    BenchmarkProcessTopology,
    BenchmarkProfile,
    BenchmarkResourceObservation,
    CounterComparisonPlan,
    CrossHostWindowBinding,
    GeneratorProvenance,
    HostClockBound,
    PerformanceError,
    evaluate_benchmark,
)

from .netconf_service import WorkbenchServiceError

_PLAN_SCHEMA = "netverify-performance-plan/v1"
_EVALUATION_SCHEMA = "netverify-performance-evaluation/v1"


class PerformanceWorkbenchService:
    """Expose the V1 profile catalog and evaluate independently collected evidence."""

    def catalog(self) -> list[dict[str, object]]:
        return [_profile_payload(profile) for profile in V1_BENCHMARK_PROFILES]

    def template(self, profile_id: str) -> dict[str, object]:
        profile = self._profile(profile_id)
        phases = [BenchmarkPhase.SUSTAINED]
        if profile.burst_target is not None:
            phases.append(BenchmarkPhase.BURST)
        return {
            "schema_version": "netverify-performance-evaluation-template/v1",
            "template_only": True,
            "instructions": (
                "빈 문자열, 0, null을 실제 독립 generator·환경·counter 측정값으로 교체한 뒤 "
                "판정을 실행하십시오. 이 템플릿 자체는 측정 증거가 아닙니다."
            ),
            "plan": {
                "schema_version": _PLAN_SCHEMA,
                "profile_id": profile.profile_id,
                "environment": {
                    "environment_profile_id": "U7-155H-32G-LAB",
                    "windows_edition": "",
                    "windows_build": "",
                    "architecture": "x86_64",
                    "power_mode": "",
                    "cpu_model": "",
                    "ram_bytes": 0,
                    "storage_model": "",
                    "storage_kind": "",
                    "nic_model": "",
                    "nic_driver_version": "",
                    "nic_mtu": 0,
                    "nic_offload": {},
                    "free_disk_bytes": 0,
                },
                "generator": {
                    "implementation_id": "",
                    "binary_sha256": "",
                    "source_sha256": "",
                    "provenance": "",
                    "shared_code_inventory": [],
                },
                "topology": {
                    "collector_host_id": "",
                    "generator_host_id": "",
                    "engine_pid": 0,
                    "collector_pid": 0,
                    "generator_pid": 0,
                    "external_generator": False,
                },
                "comparisons": [],
                "collector_codec_ids": [],
                "raw_storage_enabled": False,
                "packet_capture_enabled": False,
                "ui_live_sampling_rows_per_second": 0,
                "warm_cache": False,
                "expected_output_bytes": 0,
                "retention_disabled": True,
                "cross_host_binding": None,
            },
            "observations": [
                {
                    "phase": phase.value,
                    "achieved_value": None,
                    "stable_value": None,
                    "actual_duration_ns": None,
                    "generated_units": None,
                    "accepted_units": None,
                    "application_drops": None,
                    "parser_misclassifications": None,
                    "unexplained_loss": None,
                    "socket_queue_drops": None,
                    "counter_snapshot": None,
                    "resources": {
                        "working_set_average_bytes": None,
                        "working_set_peak_bytes": None,
                        "cpu_one_minute_average_peak_percent": None,
                        "ingest_queue_peak_utilization": None,
                        "api_ack_p95_ms": None,
                        "first_page_p95_ms": None,
                        "cancel_ack_p95_ms": None,
                        "disk_bytes_written": None,
                        "worker_crashes": None,
                        "orphan_resources": None,
                    },
                    "achieved_subvalues": {},
                    "stable_subvalues": {},
                }
                for phase in phases
            ],
        }

    def evaluate(self, payload: Mapping[str, Any]) -> dict[str, object]:
        try:
            root = _mapping(payload, "performance evaluation")
            plan_payload = _mapping(root.get("plan"), "plan")
            raw_observations = root.get("observations")
            if (
                not isinstance(raw_observations, list)
                or not raw_observations
                or len(raw_observations) > 2
            ):
                raise ValueError("observations must contain one or two phase measurements")
            parsed = [self._observation_input(item) for item in raw_observations]
            counter_hashes = {
                _counter_profile_hash(item["counter_snapshot"].profile) for item in parsed
            }
            if len(counter_hashes) != 1:
                raise PerformanceError(
                    "PERFORMANCE_COUNTER_PROFILE_MISMATCH",
                    "all phase observations must use the same counter profile",
                )
            manifest = self._manifest(plan_payload, counter_hashes.pop())
            observations = tuple(
                BenchmarkPhaseObservation(
                    profile_id=manifest.profile.profile_id,
                    manifest_sha256=manifest.manifest_sha256,
                    phase=item["phase"],
                    achieved_value=item["achieved_value"],
                    stable_value=item["stable_value"],
                    actual_duration_ns=item["actual_duration_ns"],
                    generated_units=item["generated_units"],
                    accepted_units=item["accepted_units"],
                    application_drops=item["application_drops"],
                    parser_misclassifications=item["parser_misclassifications"],
                    unexplained_loss=item["unexplained_loss"],
                    socket_queue_drops=item["socket_queue_drops"],
                    counter_snapshot=item["counter_snapshot"],
                    resources=item["resources"],
                    achieved_subvalues=item["achieved_subvalues"],
                    stable_subvalues=item["stable_subvalues"],
                )
                for item in parsed
            )
            result = evaluate_benchmark(manifest, observations)
        except WorkbenchServiceError:
            raise
        except PerformanceError as cause:
            raise WorkbenchServiceError(cause.code, str(cause)) from cause
        except Exception as cause:
            raise WorkbenchServiceError(
                "PERFORMANCE_EVIDENCE_INVALID",
                str(cause) or "성능 계획 또는 측정 증거 형식이 올바르지 않습니다.",
            ) from cause
        return _result_payload(result)

    def _profile(self, profile_id: str) -> BenchmarkProfile:
        if not isinstance(profile_id, str) or not profile_id.strip():
            raise WorkbenchServiceError(
                "PERFORMANCE_PROFILE_ID_INVALID",
                "성능 프로필 ID가 필요합니다.",
            )
        profile = next(
            (item for item in V1_BENCHMARK_PROFILES if item.profile_id == profile_id),
            None,
        )
        if profile is None:
            raise WorkbenchServiceError(
                "PERFORMANCE_PROFILE_UNKNOWN",
                "고정 V1 카탈로그에 없는 성능 프로필입니다.",
                status=404,
            )
        return profile

    def _manifest(
        self,
        payload: Mapping[str, Any],
        counter_profile_sha256: str,
    ) -> BenchmarkManifest:
        if payload.get("schema_version") != _PLAN_SCHEMA:
            raise ValueError("plan schema_version is unsupported")
        profile = self._profile(_text(payload.get("profile_id"), "profile_id"))
        environment = _mapping(payload.get("environment"), "environment")
        generator = _mapping(payload.get("generator"), "generator")
        topology = _mapping(payload.get("topology"), "topology")
        raw_comparisons = payload.get("comparisons")
        if not isinstance(raw_comparisons, list):
            raise ValueError("comparisons must be a list")
        raw_codecs = payload.get("collector_codec_ids")
        if not isinstance(raw_codecs, list) or any(
            not isinstance(item, str) or not item for item in raw_codecs
        ):
            raise ValueError("collector_codec_ids must be a string list")
        return BenchmarkManifest(
            profile=profile,
            environment=BenchmarkEnvironment(
                environment_profile_id=environment.get("environment_profile_id"),
                windows_edition=environment.get("windows_edition"),
                windows_build=environment.get("windows_build"),
                architecture=environment.get("architecture"),
                power_mode=environment.get("power_mode"),
                cpu_model=environment.get("cpu_model"),
                ram_bytes=environment.get("ram_bytes"),
                storage_model=environment.get("storage_model"),
                storage_kind=environment.get("storage_kind"),
                nic_model=environment.get("nic_model"),
                nic_driver_version=environment.get("nic_driver_version"),
                nic_mtu=environment.get("nic_mtu"),
                nic_offload=_string_pairs(environment.get("nic_offload"), "nic_offload"),
                free_disk_bytes=environment.get("free_disk_bytes"),
            ),
            generator=GeneratorProvenance(
                implementation_id=generator.get("implementation_id"),
                binary_sha256=generator.get("binary_sha256"),
                source_sha256=generator.get("source_sha256"),
                provenance=generator.get("provenance"),
                shared_code_inventory=_sorted_strings(
                    generator.get("shared_code_inventory"), "shared_code_inventory"
                ),
            ),
            topology=BenchmarkProcessTopology(
                collector_host_id=topology.get("collector_host_id"),
                generator_host_id=topology.get("generator_host_id"),
                engine_pid=topology.get("engine_pid"),
                collector_pid=topology.get("collector_pid"),
                generator_pid=topology.get("generator_pid"),
                external_generator=topology.get("external_generator"),
            ),
            counter_profile_sha256=counter_profile_sha256,
            comparisons=tuple(self._comparison(item) for item in raw_comparisons),
            collector_codec_ids=tuple(sorted(set(raw_codecs))),
            raw_storage_enabled=_boolean(
                payload.get("raw_storage_enabled"), "raw_storage_enabled"
            ),
            packet_capture_enabled=_boolean(
                payload.get("packet_capture_enabled"), "packet_capture_enabled"
            ),
            ui_live_sampling_rows_per_second=payload.get(
                "ui_live_sampling_rows_per_second"
            ),
            warm_cache=_boolean(payload.get("warm_cache"), "warm_cache"),
            expected_output_bytes=payload.get("expected_output_bytes"),
            retention_disabled=_boolean(
                payload.get("retention_disabled"), "retention_disabled"
            ),
            cross_host_binding=self._cross_host_binding(
                payload.get("cross_host_binding")
            ),
        )

    def _observation_input(self, payload: object) -> dict[str, Any]:
        value = _mapping(payload, "observation")
        resources = _mapping(value.get("resources"), "resources")
        return {
            "phase": BenchmarkPhase(value.get("phase")),
            "achieved_value": value.get("achieved_value"),
            "stable_value": value.get("stable_value"),
            "actual_duration_ns": value.get("actual_duration_ns"),
            "generated_units": value.get("generated_units"),
            "accepted_units": value.get("accepted_units"),
            "application_drops": value.get("application_drops"),
            "parser_misclassifications": value.get("parser_misclassifications"),
            "unexplained_loss": value.get("unexplained_loss"),
            "socket_queue_drops": value.get("socket_queue_drops"),
            "counter_snapshot": counter_snapshot_from_payload(
                value.get("counter_snapshot")
            ),
            "resources": BenchmarkResourceObservation(
                working_set_average_bytes=resources.get("working_set_average_bytes"),
                working_set_peak_bytes=resources.get("working_set_peak_bytes"),
                cpu_one_minute_average_peak_percent=resources.get(
                    "cpu_one_minute_average_peak_percent"
                ),
                ingest_queue_peak_utilization=resources.get(
                    "ingest_queue_peak_utilization"
                ),
                api_ack_p95_ms=resources.get("api_ack_p95_ms"),
                first_page_p95_ms=resources.get("first_page_p95_ms"),
                cancel_ack_p95_ms=resources.get("cancel_ack_p95_ms"),
                disk_bytes_written=resources.get("disk_bytes_written"),
                worker_crashes=resources.get("worker_crashes"),
                orphan_resources=resources.get("orphan_resources"),
            ),
            "achieved_subvalues": _numeric_pairs(
                value.get("achieved_subvalues", {}), "achieved_subvalues"
            ),
            "stable_subvalues": _numeric_pairs(
                value.get("stable_subvalues", {}), "stable_subvalues"
            ),
        }

    def _comparison(self, payload: object) -> CounterComparisonPlan:
        value = _mapping(payload, "counter comparison")
        transform_payload = value.get("transform")
        transform = None
        if transform_payload is not None:
            item = _mapping(transform_payload, "cardinality transform")
            transform = CardinalityTransform(
                transform_id=item.get("transform_id"),
                profile_id=item.get("profile_id"),
                source_chain=CounterChain(item.get("source_chain")),
                source_unit=CounterUnit(item.get("source_unit")),
                target_chain=CounterChain(item.get("target_chain")),
                target_unit=CounterUnit(item.get("target_unit")),
                numerator=item.get("numerator"),
                denominator=item.get("denominator"),
            )
        return CounterComparisonPlan(
            left_stage=value.get("left_stage"),
            right_stage=value.get("right_stage"),
            transform=transform,
        )

    def _cross_host_binding(self, payload: object) -> CrossHostWindowBinding | None:
        if payload is None:
            return None
        value = _mapping(payload, "cross_host_binding")
        raw_clocks = value.get("clocks")
        if not isinstance(raw_clocks, list):
            raise ValueError("cross_host_binding clocks must be a list")
        return CrossHostWindowBinding(
            measurement_window_id=value.get("measurement_window_id"),
            window_sequence=value.get("window_sequence"),
            signed_phase_marker_sha256=value.get("signed_phase_marker_sha256"),
            signature_receipt_sha256=value.get("signature_receipt_sha256"),
            signature_verified=value.get("signature_verified"),
            max_clock_uncertainty_ns=value.get("max_clock_uncertainty_ns"),
            clocks=tuple(
                HostClockBound(
                    host_id=_mapping(item, "clock").get("host_id"),
                    wall_offset_ns=_mapping(item, "clock").get("wall_offset_ns"),
                    uncertainty_ns=_mapping(item, "clock").get("uncertainty_ns"),
                )
                for item in raw_clocks
            ),
        )


def _profile_payload(profile: BenchmarkProfile) -> dict[str, object]:
    return {
        "profile_id": profile.profile_id,
        "profile_sha256": profile.profile_sha256,
        "protocol": profile.protocol,
        "axis": profile.axis.value,
        "target_unit": profile.target_unit,
        "sustained_target": profile.sustained_target,
        "sustained_duration_ns": profile.sustained_duration_ns,
        "burst_target": profile.burst_target,
        "burst_duration_ns": profile.burst_duration_ns,
        "burst_target_unit": profile.burst_target_unit,
        "input_contract": dict(profile.input_contract),
        "sustained_subtargets": dict(profile.sustained_subtargets),
        "burst_subtargets": dict(profile.burst_subtargets),
    }


def _result_payload(result: object) -> dict[str, object]:
    phase_results = []
    for phase in result.phase_results:
        phase_results.append(
            {
                "profile_id": phase.profile_id,
                "phase": phase.phase.value,
                "verdict": phase.verdict.value,
                "target_value": phase.target_value,
                "target_unit": phase.target_unit,
                "achieved_value": phase.achieved_value,
                "actual_stable_value": phase.actual_stable_value,
                "target_subvalues": dict(phase.target_subvalues),
                "achieved_subvalues": dict(phase.achieved_subvalues),
                "actual_stable_subvalues": dict(phase.actual_stable_subvalues),
                "actual_duration_ns": phase.actual_duration_ns,
                "generated_units": phase.generated_units,
                "accepted_units": phase.accepted_units,
                "application_drops": phase.application_drops,
                "parser_misclassifications": phase.parser_misclassifications,
                "unexplained_loss": phase.unexplained_loss,
                "socket_queue_drops": phase.socket_queue_drops,
                "resources": _json_value(asdict(phase.resources)),
                "causes": list(phase.causes),
                "warnings": list(phase.warnings),
                "counter_checks": [
                    {
                        "left_stage": check.left_stage,
                        "right_stage": check.right_stage,
                        "comparison_scope": check.comparison_scope,
                        "left_value": check.comparison.left_value,
                        "right_value": check.comparison.right_value,
                        "normalized_left_value": check.comparison.normalized_left_value,
                        "delta": check.comparison.delta,
                        "transform_id": check.comparison.transform_id,
                    }
                    for check in phase.counter_checks
                ],
            }
        )
    return {
        "schema_version": _EVALUATION_SCHEMA,
        "manifest_sha256": result.manifest_sha256,
        "profile_id": result.profile_id,
        "verdict": result.verdict.value,
        "phase_results": phase_results,
        "measurement_executed_by_workbench": False,
        "evaluator_note": (
            "Workbench는 제공된 독립 측정 증거를 고정 V1 판정기로 검증했으며 "
            "generator 또는 collector 부하를 대신 실행하지 않았습니다."
        ),
    }


def _counter_profile_hash(profile: object) -> str:
    payload = json.dumps(
        counter_profile_to_payload(profile),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be a boolean")
    return value


def _string_pairs(value: object, label: str) -> tuple[tuple[str, str], ...]:
    mapping = _mapping(value, label)
    if any(not isinstance(key, str) or not isinstance(item, str) for key, item in mapping.items()):
        raise ValueError(f"{label} must contain string keys and values")
    return tuple(sorted(mapping.items()))


def _numeric_pairs(value: object, label: str) -> tuple[tuple[str, float], ...]:
    mapping = _mapping(value, label)
    if any(
        not isinstance(key, str)
        or isinstance(item, bool)
        or not isinstance(item, int | float)
        for key, item in mapping.items()
    ):
        raise ValueError(f"{label} must contain numeric values")
    return tuple(sorted(mapping.items()))


def _sorted_strings(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item for item in value
    ):
        raise ValueError(f"{label} must be a string list")
    return tuple(sorted(set(value)))


def _json_value(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_json_value(item) for item in value]
    return value
