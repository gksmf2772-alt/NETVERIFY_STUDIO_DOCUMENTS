from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.evidence import (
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
    counter_snapshot_to_payload,
)
from netverify.quality import BenchmarkPhase, V1_BENCHMARK_PROFILES
from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


class WorkbenchPerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def test_api_exposes_fixed_catalog_and_three_evidence_verdicts(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = self._runtime(directory)
            client = runtime.client()
            try:
                catalog = client.request("GET", "/v1/performance/profiles")
                self.assertEqual(catalog.status, 200, catalog.body)
                self.assertEqual(len(catalog.body["items"]), 17)

                for expected, payload in (
                    ("pass", _evaluation_payload()),
                    ("unsupported", _evaluation_payload(stable_shortfall=True)),
                    ("inconclusive", _evaluation_payload(required_unknown=True)),
                ):
                    response = client.request(
                        "POST",
                        "/v1/performance/evaluations",
                        payload=payload,
                        mutation=True,
                    )
                    self.assertEqual(response.status, 200, response.body)
                    evaluation = response.body["evaluation"]
                    self.assertEqual(evaluation["verdict"], expected)
                    self.assertFalse(evaluation["measurement_executed_by_workbench"])
                    self.assertEqual(len(evaluation["manifest_sha256"]), 64)
            finally:
                runtime.close()

    def test_gui_loads_catalog_and_renders_pass_evidence(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = self._runtime(directory)
            window = build_workbench_window(runtime, close_runtime=False)
            try:
                window.show()
                self._wait_for_tasks(window)
                window.syslog_live_timer.stop()
                window._select_page(17)
                self._wait_for_tasks(window)
                self.assertEqual(window.performance_profile_table.rowCount(), 17)
                window._load_performance_template()
                self._wait_for_tasks(window)
                template_plan = json.loads(window.performance_plan_editor.toPlainText())
                template_observations = json.loads(
                    window.performance_observations_editor.toPlainText()
                )
                self.assertEqual(template_plan["schema_version"], "netverify-performance-plan/v1")
                self.assertEqual(template_plan["environment"]["windows_edition"], "")
                self.assertEqual(len(template_observations), 2)
                self.assertIn("측정 증거가 아닙니다", window.performance_result_summary.text())
                payload = _evaluation_payload()
                window.performance_plan_editor.setPlainText(
                    json.dumps(payload["plan"], ensure_ascii=False)
                )
                window.performance_observations_editor.setPlainText(
                    json.dumps(payload["observations"], ensure_ascii=False)
                )
                window._evaluate_performance()
                self._wait_for_tasks(window)

                self.assertIn("PASS", window.performance_result_summary.text())
                self.assertEqual(window.performance_result_tree.topLevelItemCount(), 2)
                self.assertEqual(
                    window.performance_result_tree.topLevelItem(0).text(1), "PASS"
                )
                self.assertEqual(len(window.performance_manifest_hash.text()), 64)
                self.assertTrue(window.performance_save_button.isEnabled())
            finally:
                window.syslog_live_timer.stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    @staticmethod
    def _runtime(directory: str) -> WorkbenchRuntime:
        return WorkbenchRuntime(
            WorkbenchRuntimeConfig(
                Path(directory),
                Path("docs/requirements/build-capability-manifest.json").resolve(),
            )
        )

    def _wait_for_tasks(self, window: object, *, timeout: float = 15) -> None:
        deadline = time.monotonic() + timeout
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")


def _evaluation_payload(
    *,
    stable_shortfall: bool = False,
    required_unknown: bool = False,
) -> dict[str, object]:
    profile = next(
        item for item in V1_BENCHMARK_PROFILES if item.profile_id == "FLOW-DATAGRAM"
    )
    plan = {
        "schema_version": "netverify-performance-plan/v1",
        "profile_id": profile.profile_id,
        "environment": {
            "environment_profile_id": "U7-155H-32G-LAB",
            "windows_edition": "Windows 11 Pro",
            "windows_build": "26100",
            "architecture": "x86_64",
            "power_mode": "best-performance",
            "cpu_model": "Intel Core Ultra 7 155H",
            "ram_bytes": 32 * 1024**3,
            "storage_model": "test-nvme",
            "storage_kind": "NVMe SSD",
            "nic_model": "loopback",
            "nic_driver_version": "1.0",
            "nic_mtu": 1500,
            "nic_offload": {"checksum": "off"},
            "free_disk_bytes": 1024**3,
        },
        "generator": {
            "implementation_id": "independent-flow-generator",
            "binary_sha256": "a" * 64,
            "source_sha256": "b" * 64,
            "provenance": "deterministic test fixture",
            "shared_code_inventory": ["independent.flow.encoder"],
        },
        "topology": {
            "collector_host_id": "bench-host",
            "generator_host_id": "bench-host",
            "engine_pid": 100,
            "collector_pid": 101,
            "generator_pid": 102,
            "external_generator": False,
        },
        "comparisons": [
            {
                "left_stage": "generator.sent",
                "right_stage": "collector.accepted",
                "transform": None,
            }
        ],
        "collector_codec_ids": ["netverify.flow.v5"],
        "raw_storage_enabled": False,
        "packet_capture_enabled": False,
        "ui_live_sampling_rows_per_second": 200,
        "warm_cache": True,
        "expected_output_bytes": 1024,
        "retention_disabled": True,
        "cross_host_binding": None,
    }
    phases = (
        (BenchmarkPhase.SUSTAINED, profile.sustained_target, profile.sustained_duration_ns),
        (BenchmarkPhase.BURST, profile.burst_target, profile.burst_duration_ns),
    )
    observations = []
    for phase, target, duration in phases:
        if target is None or duration is None:
            continue
        observations.append(
            {
                "phase": phase.value,
                "achieved_value": target,
                "stable_value": (
                    target - 1
                    if stable_shortfall and phase is BenchmarkPhase.SUSTAINED
                    else target
                ),
                "actual_duration_ns": duration,
                "generated_units": 100_000,
                "accepted_units": 100_000,
                "application_drops": 0,
                "parser_misclassifications": 0,
                "unexplained_loss": 0,
                "socket_queue_drops": 0,
                "counter_snapshot": counter_snapshot_to_payload(
                    _counter_snapshot(required_unknown=required_unknown)
                ),
                "resources": {
                    "working_set_average_bytes": 1024**3,
                    "working_set_peak_bytes": 2 * 1024**3,
                    "cpu_one_minute_average_peak_percent": 30,
                    "ingest_queue_peak_utilization": 0.25,
                    "api_ack_p95_ms": 100,
                    "first_page_p95_ms": 100,
                    "cancel_ack_p95_ms": 500,
                    "disk_bytes_written": 1024,
                    "worker_crashes": 0,
                    "orphan_resources": 0,
                },
                "achieved_subvalues": dict(
                    profile.sustained_subtargets
                    if phase is BenchmarkPhase.SUSTAINED
                    else profile.burst_subtargets
                ),
                "stable_subvalues": dict(
                    profile.sustained_subtargets
                    if phase is BenchmarkPhase.SUSTAINED
                    else profile.burst_subtargets
                ),
            }
        )
    return {"plan": plan, "observations": observations}


def _counter_snapshot(*, required_unknown: bool) -> CounterEvidenceSnapshot:
    profile = CounterEvidenceProfile(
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
                CounterChain.SEMANTIC,
                CounterUnit.MESSAGE,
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


if __name__ == "__main__":
    unittest.main()
