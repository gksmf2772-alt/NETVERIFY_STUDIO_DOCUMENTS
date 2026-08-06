from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_PROFILES = (
    "traceability-profile.json",
    "protocol-baseline-profile.json",
    "security-typed-redaction-profile.json",
    "security-evidence-protection-profile.json",
    "security-interactive-vault-profile.json",
    "worker-process-isolation-profile.json",
    "worker-supervision-profile.json",
    "command-cli-profile.json",
    "project-model-profile.json",
    "endpoint-profile.json",
    "inventory-import-profile.json",
    "scenario-dsl-safe-profile.json",
    "scenario-runner-core-profile.json",
    "scenario-safety-gate-profile.json",
    "scenario-execution-bounds-profile.json",
    "scenario-event-matcher-profile.json",
    "scenario-version-snapshot-profile.json",
    "scenario-capability-gate-profile.json",
    "scenario-recovery-local-profile.json",
    "evidence-run-manifest-profile.json",
    "evidence-export-bundle-profile.json",
    "evidence-artifact-index-profile.json",
    "evidence-runtime-clock-profile.json",
    "evidence-counter-profile.json",
    "evidence-environment-snapshot-profile.json",
    "evidence-completeness-profile.json",
)


class ScenarioProfileTests(unittest.TestCase):
    def test_profiles_bind_the_exact_implementation_and_test_sources(self) -> None:
        for name in _PROFILES:
            with self.subTest(profile=name):
                path = _ROOT / "tests" / "cases" / name
                profile = json.loads(path.read_text(encoding="utf-8"))
                for binding in profile["source_bindings"]:
                    actual = hashlib.sha256((_ROOT / binding["path"]).read_bytes()).hexdigest()
                    self.assertEqual(binding["sha256"], actual)

    def test_release_claims_do_not_overstate_incomplete_evidence_scope(self) -> None:
        traceability = json.loads(
            (_ROOT / "tests/cases/traceability-profile.json").read_text(encoding="utf-8")
        )
        protocol_baseline = json.loads(
            (_ROOT / "tests/cases/protocol-baseline-profile.json").read_text(encoding="utf-8")
        )
        typed_redaction = json.loads(
            (_ROOT / "tests/cases/security-typed-redaction-profile.json").read_text(
                encoding="utf-8"
            )
        )
        evidence_protection = json.loads(
            (_ROOT / "tests/cases/security-evidence-protection-profile.json").read_text(
                encoding="utf-8"
            )
        )
        interactive_vault = json.loads(
            (_ROOT / "tests/cases/security-interactive-vault-profile.json").read_text(
                encoding="utf-8"
            )
        )
        worker_isolation = json.loads(
            (_ROOT / "tests/cases/worker-process-isolation-profile.json").read_text(
                encoding="utf-8"
            )
        )
        worker_supervision = json.loads(
            (_ROOT / "tests/cases/worker-supervision-profile.json").read_text(encoding="utf-8")
        )
        command_cli = json.loads(
            (_ROOT / "tests/cases/command-cli-profile.json").read_text(encoding="utf-8")
        )
        project_model = json.loads(
            (_ROOT / "tests/cases/project-model-profile.json").read_text(encoding="utf-8")
        )
        endpoint_profile = json.loads(
            (_ROOT / "tests/cases/endpoint-profile.json").read_text(encoding="utf-8")
        )
        inventory_import = json.loads(
            (_ROOT / "tests/cases/inventory-import-profile.json").read_text(encoding="utf-8")
        )
        evidence = json.loads(
            (_ROOT / "tests/cases/evidence-run-manifest-profile.json").read_text(encoding="utf-8")
        )
        evidence_export = json.loads(
            (_ROOT / "tests/cases/evidence-export-bundle-profile.json").read_text(encoding="utf-8")
        )
        evidence_artifact = json.loads(
            (_ROOT / "tests/cases/evidence-artifact-index-profile.json").read_text(encoding="utf-8")
        )
        evidence_runtime_clock = json.loads(
            (_ROOT / "tests/cases/evidence-runtime-clock-profile.json").read_text(encoding="utf-8")
        )
        evidence_counter = json.loads(
            (_ROOT / "tests/cases/evidence-counter-profile.json").read_text(encoding="utf-8")
        )
        evidence_environment = json.loads(
            (_ROOT / "tests/cases/evidence-environment-snapshot-profile.json").read_text(
                encoding="utf-8"
            )
        )
        evidence_completeness = json.loads(
            (_ROOT / "tests/cases/evidence-completeness-profile.json").read_text(encoding="utf-8")
        )
        safety = json.loads(
            (_ROOT / "tests/cases/scenario-safety-gate-profile.json").read_text(encoding="utf-8")
        )
        recovery = json.loads(
            (_ROOT / "tests/cases/scenario-recovery-local-profile.json").read_text(encoding="utf-8")
        )
        bounds = json.loads(
            (_ROOT / "tests/cases/scenario-execution-bounds-profile.json").read_text(
                encoding="utf-8"
            )
        )
        event_matcher = json.loads(
            (_ROOT / "tests/cases/scenario-event-matcher-profile.json").read_text(encoding="utf-8")
        )
        version_snapshot = json.loads(
            (_ROOT / "tests/cases/scenario-version-snapshot-profile.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(traceability["verifies"], ["FR-TRC-001"])
        self.assertIn("release gate remains intentionally closed", traceability["release_claim"])
        self.assertEqual(protocol_baseline["verifies"], ["FR-TRC-002"])
        self.assertIn("pending/unsupported", protocol_baseline["release_claim"])
        self.assertEqual(typed_redaction["verifies"], ["FR-SEC-001"])
        self.assertIn("does not claim", typed_redaction["release_claim"])
        self.assertEqual(
            evidence_protection["verifies"],
            ["FR-SEC-005", "FR-SEC-006", "FR-SEC-007"],
        )
        self.assertIn("does not claim", evidence_protection["release_claim"])
        self.assertEqual(interactive_vault["verifies"], ["FR-SEC-002"])
        self.assertIn("does not claim", interactive_vault["release_claim"])
        self.assertEqual(
            worker_isolation["verifies"],
            ["FR-ISO-001", "FR-ISO-002", "FR-ISO-004", "FR-ISO-005"],
        )
        self.assertIn("CAP.WORKER.SUPERVISION", worker_isolation["release_claim"])
        self.assertEqual(worker_supervision["verifies"], ["FR-ISO-003"])
        self.assertIn("mixed-load p95", worker_supervision["release_claim"])
        self.assertEqual(command_cli["verifies"], ["FR-API-005"])
        self.assertIn("API-only command surface", command_cli["release_claim"])
        self.assertEqual(project_model["verifies"], ["FR-COM-001", "FR-COM-002"])
        self.assertIn("create-close-reopen-API", project_model["release_claim"])
        self.assertEqual(endpoint_profile["verifies"], ["FR-COM-003"])
        self.assertIn("field-by-field independent", endpoint_profile["release_claim"])
        self.assertEqual(inventory_import["verifies"], ["FR-COM-004"])
        self.assertIn("mid-transaction rollback", inventory_import["release_claim"])
        self.assertEqual(
            evidence["verifies"],
            ["FR-EVD-001", "FR-EVD-010", "FR-EVD-011"],
        )
        self.assertIn("Run/Step record", evidence["release_claim"])
        self.assertEqual(evidence_export["verifies"], ["FR-EVD-008", "FR-EVD-009"])
        self.assertIn("ciphertext-only", evidence_export["release_claim"])
        self.assertEqual(evidence_artifact["verifies"], ["FR-EVD-007"])
        self.assertIn("orphan", evidence_artifact["release_claim"])
        self.assertEqual(evidence_runtime_clock["verifies"], ["FR-EVD-004"])
        self.assertIn("cross-epoch", evidence_runtime_clock["release_claim"])
        self.assertEqual(evidence_counter["verifies"], ["FR-EVD-005"])
        self.assertIn("JSON-SQLite-Manifest", evidence_counter["release_claim"])
        self.assertEqual(
            evidence_environment["verifies"],
            ["FR-EVD-002", "FR-EVD-003", "FR-EVD-006"],
        )
        self.assertIn("conditional Watchdog", evidence_environment["release_claim"])
        self.assertEqual(evidence_completeness["verifies"], ["FR-EVD-012"])
        self.assertIn("false-PASS prevention", evidence_completeness["release_claim"])
        self.assertEqual(safety["verifies"], ["FR-SCN-003", "FR-SCN-004"])
        self.assertIn("FR-SCN-004", safety["release_claim"])
        self.assertEqual(bounds["verifies"], ["FR-SCN-006", "FR-SCN-010"])
        self.assertEqual(event_matcher["verifies"], ["FR-SCN-009"])
        self.assertEqual(version_snapshot["verifies"], ["FR-SCN-011"])
        self.assertEqual(recovery["verifies"], ["FR-SCN-008"])
        self.assertIn("process-kill", recovery["release_claim"])


if __name__ == "__main__":
    unittest.main()
