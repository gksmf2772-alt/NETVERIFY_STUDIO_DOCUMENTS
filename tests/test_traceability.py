from __future__ import annotations

import copy
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from tools.traceability import (
    DEFAULT_LEDGER,
    load_ledger,
    validate_ledger,
    write_ledger,
)

_ZERO_HASH = "0" * 64
_ROOT = Path(__file__).resolve().parents[1]
_FEATURE_PROGRESS = _ROOT / "docs/FEATURE_PROGRESS.md"


class TraceabilityLedgerTests(unittest.TestCase):
    def test_committed_ledger_has_exact_source_parity(self) -> None:
        ledger = load_ledger()

        validation = validate_ledger(ledger)

        self.assertEqual(validation.errors, ())
        self.assertEqual(len(validation.uncovered_edges), 171)
        self.assertFalse(validation.release_gate_ready)
        self.assertFalse(ledger["release_gate_ready"])
        self.assertEqual(ledger["ledger_status"], "bootstrap")

    def test_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            generated_path = Path(temp_dir) / "traceability.yaml"
            shutil.copyfile(DEFAULT_LEDGER, generated_path)

            write_ledger(generated_path)

            self.assertEqual(generated_path.read_bytes(), DEFAULT_LEDGER.read_bytes())

    def test_protocol_baseline_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-PROTOCOL-BASELINE-O02-GATE"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "tools/protocol_baseline.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/protocol-baseline-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_protocol_baseline_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-TRC-002"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_typed_redaction_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-SECURITY-TYPED-REDACTION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/security/redaction.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/security-typed-redaction-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_redaction_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-SEC-001"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_protection_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-SECURITY-EVIDENCE-PROTECTION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/security/evidence_protection.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/security-evidence-protection-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_protection_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-SEC-005", "FR-SEC-006", "FR-SEC-007"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_interactive_vault_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-SECURITY-INTERACTIVE-VAULT"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/security/interactive_vault.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/security-interactive-vault-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_interactive_vault_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-SEC-002"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_worker_process_isolation_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-WORKER-PROCESS-ISOLATION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/engine/worker_isolation.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/worker-process-isolation-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/bounded_worker.py").read_bytes()
        ).hexdigest()

        self.assertEqual(
            case["verifies"],
            ["FR-ISO-001", "FR-ISO-002", "FR-ISO-004", "FR-ISO-005"],
        )
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_worker_supervision_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-WORKER-SUPERVISION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/engine/worker_supervision.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/worker-supervision-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/supervised_worker.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-ISO-003"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_codec_cases_bind_current_source_profile_and_fixtures(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["case_id"].startswith("CASE-NETCONF-CODEC-")
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/codec.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-codec-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(
            set(cases),
            {
                "CASE-NETCONF-CODEC-FRAMING",
                "CASE-NETCONF-CODEC-XML-BOUNDS",
            },
        )
        for case in cases.values():
            self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
            self.assertEqual(case["profile_hash"], profile_hash)
            self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_session_case_binds_current_source_profile_and_fixtures(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-SESSION-CORRELATION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/session.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-session-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-004"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_loopback_case_binds_current_source_profile_and_fixtures(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-ASYNCSSH-LOOPBACK"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/asyncssh_transport.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-asyncssh-loopback-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-001"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_read_request_case_binds_current_source_profile_and_fixtures(
        self,
    ) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-READ-REQUESTS"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/read_requests.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-read-request-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-003"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_notification_case_binds_current_source_profile_and_fixtures(
        self,
    ) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-RFC5277-SUBSCRIPTION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/notifications.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-notification-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-007"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_mock_server_case_binds_current_source_profile_and_fixtures(
        self,
    ) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-MOCK-SERVER-STATEFUL"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/mock_server.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-mock-server-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-015"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_storage_repository_case_binds_current_source_profile_and_tests(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-STORAGE-REPOSITORY-BOUNDARY"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/storage/repository.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/storage-repository-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_storage_repository.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-DAT-001"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_local_api_case_binds_current_source_profile_and_tests(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-LOCAL-API-CONTROL-CONTRACT"
        )
        source_hash = hashlib.sha256((_ROOT / "src/netverify/api/app.py").read_bytes()).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/local-api-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_local_api_control.py").read_bytes()
        ).hexdigest()

        self.assertEqual(
            case["verifies"],
            ["FR-API-001", "FR-API-002", "FR-API-003", "FR-API-004"],
        )
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_scenario_cases_bind_current_sources_profiles_and_tests(self) -> None:
        ledger = load_ledger()
        cases = {case["case_id"]: case for case in ledger["executable_cases"]}
        expectations = {
            "CASE-SCENARIO-DSL-SAFE": (
                ["FR-SCN-001", "FR-SCN-002"],
                "src/netverify/scenario/parser.py",
                "tests/cases/scenario-dsl-safe-profile.json",
                "tests/test_scenario_parser.py",
            ),
            "CASE-SCENARIO-RUNNER-CORE": (
                ["FR-SCN-005", "FR-SCN-007"],
                "src/netverify/scenario/runner.py",
                "tests/cases/scenario-runner-core-profile.json",
                "tests/test_scenario_runner.py",
            ),
            "CASE-SCENARIO-SAFETY-COMPOSITION": (
                ["FR-SCN-003", "FR-SCN-004"],
                "src/netverify/scenario/safety.py",
                "tests/cases/scenario-safety-gate-profile.json",
                "tests/test_scenario_safety.py",
            ),
            "CASE-SCENARIO-EXECUTION-BOUNDS": (
                ["FR-SCN-006", "FR-SCN-010"],
                "src/netverify/scenario/bounded_regex.py",
                "tests/cases/scenario-execution-bounds-profile.json",
                "tests/test_scenario_bounds.py",
            ),
            "CASE-SCENARIO-EVENT-MATCHER": (
                ["FR-SCN-009"],
                "src/netverify/scenario/event_matcher.py",
                "tests/cases/scenario-event-matcher-profile.json",
                "tests/test_scenario_event_matcher.py",
            ),
            "CASE-SCENARIO-VERSION-SNAPSHOT": (
                ["FR-SCN-011"],
                "src/netverify/scenario/version_snapshot.py",
                "tests/cases/scenario-version-snapshot-profile.json",
                "tests/test_scenario_version_snapshot.py",
            ),
            "CASE-SCENARIO-RECOVERY-PROCESS-KILL": (
                ["FR-SCN-008"],
                "src/netverify/engine/process_supervisor.py",
                "tests/cases/scenario-recovery-local-profile.json",
                "tests/test_scenario_process_recovery.py",
            ),
            "CASE-SCENARIO-CAPABILITY-GATE": (
                ["FR-SCN-012"],
                "src/netverify/scenario/runner.py",
                "tests/cases/scenario-capability-gate-profile.json",
                "tests/test_scenario_runner.py",
            ),
        }
        for case_id, (verifies, source, profile, fixture) in expectations.items():
            with self.subTest(case_id=case_id):
                case = cases[case_id]
                source_hash = hashlib.sha256((_ROOT / source).read_bytes()).hexdigest()
                profile_hash = hashlib.sha256((_ROOT / profile).read_bytes()).hexdigest()
                fixture_hash = hashlib.sha256((_ROOT / fixture).read_bytes()).hexdigest()
                self.assertEqual(case["verifies"], verifies)
                self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
                self.assertEqual(case["profile_hash"], profile_hash)
                self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_export_cases_bind_current_source_profile_and_tests(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["case_id"].startswith("CASE-EVIDENCE-EXPORT-")
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/bundle.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-export-bundle-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_bundle.py").read_bytes()
        ).hexdigest()

        self.assertEqual(
            {case_id: case["verifies"] for case_id, case in cases.items()},
            {
                "CASE-EVIDENCE-EXPORT-BUNDLE": ["FR-EVD-008"],
                "CASE-EVIDENCE-EXPORT-SECRET": ["FR-EVD-009"],
            },
        )
        for case in cases.values():
            self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
            self.assertEqual(case["profile_hash"], profile_hash)
            self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_artifact_index_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-EVIDENCE-ARTIFACT-INDEX"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/artifact_index.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-artifact-index-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_artifact_index.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-EVD-007"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_runtime_clock_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-EVIDENCE-RUNTIME-CLOCK"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/runtime_clock.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-runtime-clock-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_runtime_clock.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-EVD-004"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_counter_cases_bind_current_evidence(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["capability_id"] == "CAP.EVIDENCE.COUNTER.PROFILE"
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/counter_profile.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-counter-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_counter_profile.py").read_bytes()
        ).hexdigest()

        self.assertEqual(
            {case_id: case["acceptance_id"] for case_id, case in cases.items()},
            {
                "CASE-EVIDENCE-COUNTER-PROFILE": "AC-EVD-001",
                "CASE-PERFORMANCE-COUNTER-CHAIN": "AC-PERF-001",
            },
        )
        for case in cases.values():
            self.assertEqual(case["verifies"], ["FR-EVD-005"])
            self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
            self.assertEqual(case["profile_hash"], profile_hash)
            self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_environment_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-EVIDENCE-ENVIRONMENT-SNAPSHOT"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/environment_snapshot.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-environment-snapshot-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_environment_snapshot.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-EVD-002", "FR-EVD-003", "FR-EVD-006"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_completeness_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-EVIDENCE-COMPLETENESS-VERDICT"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/completeness.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-completeness-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_completeness.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-EVD-012"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_evidence_run_record_cases_bind_current_evidence(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["capability_id"] == "CAP.EVIDENCE.RUN.RECORD"
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/evidence/run_manifest.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/evidence-run-manifest-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_evidence_run_record_acceptance.py").read_bytes()
        ).hexdigest()
        expected = {
            "CASE-EVIDENCE-RUN-RECORD-VERTICAL": ("AC-EVD-001", ["FR-EVD-001"]),
            "CASE-EVIDENCE-RUN-TERMINAL-STATES": ("AC-SCN-002", ["FR-EVD-010"]),
            "CASE-EVIDENCE-STEP-TERMINAL-STATES": ("AC-SCN-001", ["FR-EVD-011"]),
        }

        self.assertEqual(set(cases), set(expected))
        for case_id, (acceptance_id, verifies) in expected.items():
            with self.subTest(case_id=case_id):
                case = cases[case_id]
                self.assertEqual(case["acceptance_id"], acceptance_id)
                self.assertEqual(case["verifies"], verifies)
                self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
                self.assertEqual(case["profile_hash"], profile_hash)
                self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_project_model_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-PROJECT-MODEL-ROUNDTRIP"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/engine/project_device_service.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/project-model-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_project_model_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-COM-001", "FR-COM-002"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_endpoint_profile_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-ENDPOINT-PROFILE-ISOLATION"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/engine/project_device_service.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/endpoint-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_endpoint_profile_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-COM-003"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_inventory_import_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-INVENTORY-IMPORT-ATOMIC"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/engine/inventory_import_service.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/inventory-import-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_inventory_import_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-COM-004"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_command_cli_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-COMMAND-CLI-PARITY"
        )
        source_hash = hashlib.sha256((_ROOT / "src/netverify/cli/app.py").read_bytes()).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/command-cli-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_command_cli_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-API-005"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_traceability_case_binds_current_evidence(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-CORE-TRACEABILITY-MANIFEST-GATE"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "tools/capability_manifest.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/traceability-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_traceability_acceptance.py").read_bytes()
        ).hexdigest()

        self.assertEqual(case["acceptance_id"], "AC-TRC-001")
        self.assertEqual(case["capability_id"], "CAP.CORE.TRACEABILITY")
        self.assertEqual(case["action_profile_id"], "default")
        self.assertEqual(case["verifies"], ["FR-TRC-001"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_syslog_udp_case_binds_current_source_profile_and_tests(self) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-SYSLOG-UDP-LOOPBACK-BASE"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/syslog/parser.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/syslog-udp-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256((_ROOT / "tests/test_syslog_udp.py").read_bytes()).hexdigest()

        self.assertEqual(case["verifies"], ["FR-SYS-001", "FR-SYS-002", "FR-SYS-004"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_syslog_extended_cases_bind_current_sources_profiles_and_tests(self) -> None:
        ledger = load_ledger()
        cases = {case["case_id"]: case for case in ledger["executable_cases"]}
        expected = {
            "CASE-SYSLOG-UDP-EDGE-REORDER": (
                ["FR-SYS-003"],
                "src/netverify/syslog/ingest.py",
                "tests/cases/syslog-edge-profile.json",
                "tests/test_syslog_edge.py",
            ),
            "CASE-SYSLOG-TCP-FRAMING-LOOPBACK": (
                ["FR-SYS-005", "FR-SYS-006", "FR-SYS-007"],
                "src/netverify/syslog/framing.py",
                "tests/cases/syslog-tcp-profile.json",
                "tests/test_syslog_tcp.py",
            ),
            "CASE-SYSLOG-TLS-MTLS-LOOPBACK": (
                ["FR-SYS-008", "FR-SYS-009"],
                "src/netverify/syslog/tls.py",
                "tests/cases/syslog-tls-profile.json",
                "tests/test_syslog_tls.py",
            ),
            "CASE-SYSLOG-GENERATOR-REPLAY-LOOPBACK": (
                ["FR-SYS-010", "FR-SYS-011", "FR-SYS-012"],
                "src/netverify/syslog/generator.py",
                "tests/cases/syslog-generator-profile.json",
                "tests/test_syslog_generator.py",
            ),
        }

        for case_id, (verifies, source_path, profile_path, fixture_path) in expected.items():
            with self.subTest(case_id=case_id):
                case = cases[case_id]
                source_hash = hashlib.sha256((_ROOT / source_path).read_bytes()).hexdigest()
                profile_hash = hashlib.sha256((_ROOT / profile_path).read_bytes()).hexdigest()
                fixture_hash = hashlib.sha256((_ROOT / fixture_path).read_bytes()).hexdigest()

                self.assertEqual(case["verifies"], verifies)
                self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
                self.assertEqual(case["profile_hash"], profile_hash)
                self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_yang_library_case_binds_current_source_profile_and_fixtures(
        self,
    ) -> None:
        ledger = load_ledger()
        case = next(
            case
            for case in ledger["executable_cases"]
            if case["case_id"] == "CASE-NETCONF-YANG-LIBRARY-INVENTORY"
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/yang_library.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-yang-library-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(case["verifies"], ["FR-NCF-006"])
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_netconf_write_cases_bind_current_source_profile_and_fixtures(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["case_id"].startswith("CASE-NETCONF-WRITE-")
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/netconf/write_executor.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/netconf-write-executor-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/fixtures/netconf/manifest.yaml").read_bytes()
        ).hexdigest()

        self.assertEqual(
            set(cases),
            {
                "CASE-NETCONF-WRITE-ADMISSION",
                "CASE-NETCONF-WRITE-CLEANUP-ROLLBACK",
                "CASE-NETCONF-WRITE-SAFETY",
            },
        )
        self.assertEqual(
            cases["CASE-NETCONF-WRITE-SAFETY"]["verifies"],
            ["FR-NCF-008"],
        )
        self.assertEqual(
            cases["CASE-NETCONF-WRITE-ADMISSION"]["verifies"],
            ["FR-NCF-008", "FR-NCF-012"],
        )
        self.assertEqual(
            cases["CASE-NETCONF-WRITE-CLEANUP-ROLLBACK"]["verifies"],
            ["FR-NCF-009", "FR-NCF-010", "FR-NCF-011"],
        )
        for case in cases.values():
            self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
            self.assertEqual(case["profile_hash"], profile_hash)
            self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_snmp_notification_cases_bind_current_source_profiles_and_tests(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["case_id"].startswith("CASE-SNMP-NOTIFICATION-")
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/snmp/notification.py").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256(
            (_ROOT / "tests/test_snmp_notification.py").read_bytes()
        ).hexdigest()
        expected = {
            "CASE-SNMP-NOTIFICATION-RECEIVER-SAFETY": (
                ["FR-SNM-011"],
                "tests/cases/snmp-notification-receiver-profile.json",
            ),
            "CASE-SNMP-NOTIFICATION-RECEIVER-PARSE": (
                ["FR-SNM-011", "FR-SNM-013", "FR-SNM-014"],
                "tests/cases/snmp-notification-receiver-profile.json",
            ),
            "CASE-SNMP-NOTIFICATION-RECEIVER-INFORM": (
                ["FR-SNM-012"],
                "tests/cases/snmp-notification-receiver-profile.json",
            ),
            "CASE-SNMP-NOTIFICATION-ORIGINATOR-SAFETY": (
                ["FR-SNM-015"],
                "tests/cases/snmp-notification-originator-profile.json",
            ),
            "CASE-SNMP-NOTIFICATION-ORIGINATOR-INFORM": (
                ["FR-SNM-015", "FR-SNM-016"],
                "tests/cases/snmp-notification-originator-profile.json",
            ),
        }

        self.assertEqual(set(cases), set(expected))
        for case_id, (verifies, profile_path) in expected.items():
            with self.subTest(case_id=case_id):
                case = cases[case_id]
                profile_hash = hashlib.sha256((_ROOT / profile_path).read_bytes()).hexdigest()
                self.assertEqual(case["verifies"], verifies)
                self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
                self.assertEqual(case["profile_hash"], profile_hash)
                self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_snmp_agent_cases_bind_current_source_profile_and_tests(self) -> None:
        ledger = load_ledger()
        cases = {
            case["case_id"]: case
            for case in ledger["executable_cases"]
            if case["case_id"].startswith("CASE-SNMP-AGENT-V1V2-")
        }
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/snmp/agent.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(
            (_ROOT / "tests/cases/snmp-agent-v1v2-profile.json").read_bytes()
        ).hexdigest()
        fixture_hash = hashlib.sha256((_ROOT / "tests/test_snmp_agent.py").read_bytes()).hexdigest()

        self.assertEqual(
            {case_id: case["verifies"] for case_id, case in cases.items()},
            {
                "CASE-SNMP-AGENT-V1V2-SAFETY": ["FR-SNM-017"],
                "CASE-SNMP-AGENT-V1V2-FIXTURES": [
                    "FR-SNM-017",
                    "FR-SNM-018",
                    "FR-SNM-019",
                    "FR-SNM-020",
                ],
            },
        )
        for case in cases.values():
            self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
            self.assertEqual(case["profile_hash"], profile_hash)
            self.assertEqual(case["fixture_hash"], fixture_hash)

    def test_feature_progress_snapshot_matches_executable_ledger_coverage(self) -> None:
        ledger = load_ledger()
        expected_edges = {
            (requirement["id"], acceptance_id, requirement["capability_id"])
            for requirement in ledger["requirements"]
            for acceptance_id in requirement["acceptance_ids"]
        }
        covered_edges = {
            (requirement_id, case["acceptance_id"], case["capability_id"])
            for case in ledger["executable_cases"]
            if case["executable"]
            for requirement_id in case["verifies"]
        }
        capability_ids = {capability["id"] for capability in ledger["capabilities"]}
        locally_covered_capabilities = {
            capability_id
            for capability_id in capability_ids
            if {edge for edge in expected_edges if edge[2] == capability_id}.issubset(covered_edges)
        }
        progress = _FEATURE_PROGRESS.read_text(encoding="utf-8")

        self.assertEqual(len(expected_edges), 270)
        self.assertEqual(len(covered_edges), 99)
        self.assertEqual(len(capability_ids), 95)
        self.assertEqual(
            locally_covered_capabilities,
            {
                "CAP.NETCONF.CLIENT.READ",
                "CAP.CORE.PROJECT.MODEL",
                "CAP.CORE.ENDPOINT.PROFILE",
                "CAP.CORE.COMMAND.CLI",
                "CAP.CORE.PROTOCOL.BASELINE",
                "CAP.CORE.TRACEABILITY",
                "CAP.CORE.INVENTORY.IMPORT",
                "CAP.CORE.LOCAL.API",
                "CAP.EVIDENCE.ARTIFACT.INDEX",
                "CAP.EVIDENCE.COUNTER.PROFILE",
                "CAP.EVIDENCE.COMPLETENESS.VERDICT",
                "CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT",
                "CAP.EVIDENCE.EXPORT.BUNDLE",
                "CAP.EVIDENCE.RUN.RECORD",
                "CAP.EVIDENCE.RUNTIME.CLOCK",
                "CAP.NETCONF.MOCK.SERVER",
                "CAP.NETCONF.NOTIFICATION.RFC5277",
                "CAP.NETCONF.WRITE.CANDIDATE",
                "CAP.SCENARIO.CAPABILITY.GATE",
                "CAP.SCENARIO.DSL.SAFE",
                "CAP.SCENARIO.EXECUTION.BOUNDS",
                "CAP.SCENARIO.EVENT.MATCHER",
                "CAP.SCENARIO.RECOVERY.CLEANUP",
                "CAP.SCENARIO.VERSION.SNAPSHOT",
                "CAP.SCENARIO.RUNNER.CORE",
                "CAP.SCENARIO.SAFETY.GATE",
                "CAP.SECURITY.REDACTION.TYPED",
                "CAP.SECURITY.EVIDENCE.PROTECTION",
                "CAP.SECURITY.VAULT.INTERACTIVE",
                "CAP.WORKER.PROCESS.ISOLATION",
                "CAP.WORKER.SUPERVISION",
                "CAP.SNMP.AGENT.V1V2",
                "CAP.SNMP.NOTIFY.ORIGINATOR",
                "CAP.SNMP.NOTIFY.RECEIVER",
                "CAP.STORE.REPOSITORY.ABSTRACTION",
                "CAP.STORE.INGEST.SEGMENT",
                "CAP.STORE.BACKUP.CLOSED",
                "CAP.STORE.QUERY.DUCKDB",
                "CAP.STORE.RETENTION.SWEEP",
                "CAP.STORE.WORKSPACE.LOCAL",
                "CAP.SYSLOG.COLLECTOR.TCP",
                "CAP.SYSLOG.COLLECTOR.TLS",
                "CAP.SYSLOG.COLLECTOR.UDP.BASE",
                "CAP.SYSLOG.COLLECTOR.UDP.EDGE",
                "CAP.SYSLOG.GENERATOR",
            },
        )
        self.assertIn("| Acceptance executable edge | 99 / 270 | **36.7%**", progress)
        self.assertIn("| Release-ready capability | 0 / 95 | **0.0%**", progress)

    def test_matrix_edge_removal_is_rejected(self) -> None:
        ledger = copy.deepcopy(load_ledger())
        ledger["capabilities"][0]["fr_ids"].clear()

        validation = validate_ledger(ledger)

        self.assertTrue(
            any(
                "CAP.CORE.TRACEABILITY differs from the normative source" in error
                for error in validation.errors
            )
        )

    def test_case_cannot_verify_another_capability_requirement(self) -> None:
        ledger = copy.deepcopy(load_ledger())
        ledger["executable_cases"] = [
            {
                "case_id": "CASE-TRC-WRONG-OWNER",
                "acceptance_id": "AC-TRC-001",
                "capability_id": "CAP.CORE.PROJECT.MODEL",
                "action_profile_id": "default",
                "verifies": ["FR-TRC-001"],
                "executable": True,
                "profile_hash": _ZERO_HASH,
                "build_id": "test-build",
                "fixture_hash": _ZERO_HASH,
                "precondition": "A structurally valid ledger exists.",
                "stimulus": "Run the traceability validator.",
                "oracle": "The ownership edge is checked.",
                "evidence": "Validator diagnostics.",
                "cleanup": "No state is mutated.",
            }
        ]
        ledger["counts"]["executable_cases"] = 1

        validation = validate_ledger(ledger)

        self.assertTrue(
            any(
                "FR-TRC-001 belongs to CAP.CORE.TRACEABILITY" in error
                for error in validation.errors
            )
        )

    def test_release_gate_rejects_uncovered_edges(self) -> None:
        validation = validate_ledger(
            load_ledger(),
            require_case_coverage=True,
        )

        self.assertTrue(
            any("release case coverage is missing 171" in error for error in validation.errors)
        )


if __name__ == "__main__":
    unittest.main()
