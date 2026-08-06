from __future__ import annotations

import copy
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.capability_manifest import (
    DEFAULT_MANIFEST,
    load_manifest,
    validate_manifest,
    write_manifest,
)
from tools.traceability import DEFAULT_LEDGER, load_ledger, validate_ledger

_ROOT = Path(__file__).resolve().parents[1]


class TraceabilityAcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_ledger()
        self.manifest = load_manifest()

    def _manifest_errors(self, manifest: dict[str, object]) -> tuple[str, ...]:
        return validate_manifest(manifest, self.ledger).errors

    def _profile(self, capability_id: str, action_profile_id: str = "default") -> dict:
        return next(
            profile
            for profile in self.manifest["capability_profiles"]
            if profile["capability_id"] == capability_id
            and profile["action_profile_id"] == action_profile_id
        )

    def test_committed_ledger_and_build_manifest_have_exact_bidirectional_parity(self) -> None:
        ledger_validation = validate_ledger(self.ledger)
        manifest_validation = validate_manifest(self.manifest, self.ledger)

        self.assertEqual(ledger_validation.errors, ())
        self.assertEqual(manifest_validation.errors, ())
        self.assertEqual(len(self.manifest["capability_profiles"]), 95)
        self.assertEqual(
            {
                (profile["capability_id"], profile["action_profile_id"])
                for profile in self.manifest["capability_profiles"]
            },
            {
                (capability["id"], action_profile_id)
                for capability in self.ledger["capabilities"]
                for action_profile_id in capability["action_profiles"]
            },
        )
        traceability = self._profile("CAP.CORE.TRACEABILITY")
        self.assertEqual(traceability["support_verdict"], "implemented")
        self.assertIsNotNone(traceability["evidence_profile"])
        self.assertTrue(traceability["code_bindings"])
        self.assertTrue(traceability["test_bindings"])
        self.assertTrue(traceability["doc_bindings"])
        self.assertEqual(traceability["ui_commands"], [])

    def test_manifest_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            generated = Path(temp_dir) / "build-capability-manifest.json"
            write_manifest(generated)

            self.assertEqual(generated.read_bytes(), DEFAULT_MANIFEST.read_bytes())

    def test_role_target_profile_and_result_key_drift_are_rejected(self) -> None:
        mutations = []

        role = copy.deepcopy(self.manifest)
        role["capability_profiles"][0]["role"] = "wrong_role"
        mutations.append((role, "role differs from the normative ledger"))

        target = copy.deepcopy(self.manifest)
        target["capability_profiles"][0]["target_release"] = "V1.0"
        mutations.append((target, "target_release differs from the normative ledger"))

        duplicate = copy.deepcopy(self.manifest)
        duplicate["capability_profiles"].insert(
            1, copy.deepcopy(duplicate["capability_profiles"][0])
        )
        mutations.append((duplicate, "duplicate capability/action-profile keys"))

        merged_result = copy.deepcopy(self.manifest)
        traceability = next(
            profile
            for profile in merged_result["capability_profiles"]
            if profile["capability_id"] == "CAP.CORE.TRACEABILITY"
        )
        cli_result = next(
            profile
            for profile in merged_result["capability_profiles"]
            if profile["capability_id"] == "CAP.CORE.COMMAND.CLI"
        )["result_keys"][0]
        traceability["result_keys"].append(copy.deepcopy(cli_result))
        mutations.append((merged_result, "result keys differ from executable cases"))

        for mutated, expected in mutations:
            with self.subTest(expected=expected):
                self.assertTrue(any(expected in error for error in self._manifest_errors(mutated)))

    def test_verdict_binding_and_ui_visibility_mutations_fail_closed(self) -> None:
        hidden = copy.deepcopy(self.manifest)
        planned = next(
            profile
            for profile in hidden["capability_profiles"]
            if profile["support_verdict"] == "planned"
        )
        planned["ui_commands"] = ["unsupported.action"]
        self.assertTrue(
            any(
                "unimplemented capability cannot expose UI commands" in error
                for error in self._manifest_errors(hidden)
            )
        )

        missing_test = copy.deepcopy(self.manifest)
        traceability = next(
            profile
            for profile in missing_test["capability_profiles"]
            if profile["capability_id"] == "CAP.CORE.TRACEABILITY"
        )
        traceability["test_bindings"] = []
        self.assertTrue(
            any(
                "implemented verdict requires test_bindings" in error
                for error in self._manifest_errors(missing_test)
            )
        )

        hash_drift = copy.deepcopy(self.manifest)
        traceability = next(
            profile
            for profile in hash_drift["capability_profiles"]
            if profile["capability_id"] == "CAP.CORE.TRACEABILITY"
        )
        traceability["code_bindings"][0]["sha256"] = "0" * 64
        self.assertTrue(
            any("hash mismatch" in error for error in self._manifest_errors(hash_drift))
        )

        unsupported = copy.deepcopy(self.manifest)
        unsupported_profile = next(
            profile
            for profile in unsupported["capability_profiles"]
            if profile["capability_id"] == "CAP.WORKER.PRIVILEGE.BOUNDARY"
        )
        unsupported_profile["support_verdict"] = "planned"
        self.assertTrue(
            any(
                "unsupported(v1) policy must remain unsupported" in error
                for error in self._manifest_errors(unsupported)
            )
        )

    def test_experimental_and_implemented_verdicts_cannot_borrow_sibling_evidence(self) -> None:
        experimental = copy.deepcopy(self.manifest)
        profile = next(
            item
            for item in experimental["capability_profiles"]
            if item["support_verdict"] == "planned"
        )
        profile["support_verdict"] = "experimental"
        self.assertTrue(
            any(
                "experimental verdict requires lab opt-in and warning" in error
                for error in self._manifest_errors(experimental)
            )
        )

        borrowed = copy.deepcopy(self.manifest)
        project = next(
            item
            for item in borrowed["capability_profiles"]
            if item["capability_id"] == "CAP.CORE.PROJECT.MODEL"
        )
        project["support_verdict"] = "implemented"
        traceability = self._profile("CAP.CORE.TRACEABILITY")
        project["code_bindings"] = copy.deepcopy(traceability["code_bindings"])
        project["test_bindings"] = copy.deepcopy(traceability["test_bindings"])
        project["doc_bindings"] = copy.deepcopy(traceability["doc_bindings"])
        project["evidence_profile"] = copy.deepcopy(traceability["evidence_profile"])
        project["result_keys"] = copy.deepcopy(traceability["result_keys"])
        errors = self._manifest_errors(borrowed)
        self.assertTrue(
            any("result keys differ from executable cases" in error for error in errors)
        )
        self.assertTrue(any("evidence profile capability_id mismatch" in error for error in errors))

    def test_removing_traceability_verifies_edge_revokes_implemented_verdict(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        trace_case = next(
            case
            for case in ledger["executable_cases"]
            if case["capability_id"] == "CAP.CORE.TRACEABILITY"
        )
        trace_case["verifies"] = []

        ledger_validation = validate_ledger(ledger)
        manifest_validation = validate_manifest(self.manifest, ledger)

        self.assertTrue(
            any("verifies must be a non-empty list" in error for error in ledger_validation.errors)
        )
        self.assertTrue(
            any(
                "implemented verdict is missing 1 owned edges" in error
                for error in manifest_validation.errors
            )
        )

    def test_release_gate_reports_edge_and_v1_must_implementation_gaps(self) -> None:
        validation = validate_manifest(self.manifest, self.ledger, require_release=True)

        self.assertTrue(any("release case coverage is missing 171" in e for e in validation.errors))
        self.assertTrue(
            any("V1 MUST capability is not implemented" in e for e in validation.errors)
        )

    def test_cli_checks_manifest_and_release_gate_without_mutating_sources(self) -> None:
        environment = os.environ.copy()
        environment["PYTHONUTF8"] = "1"
        structure = subprocess.run(
            [sys.executable, "-m", "tools.traceability", "check"],
            cwd=_ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        release = subprocess.run(
            [sys.executable, "-m", "tools.traceability", "check", "--release-gate"],
            cwd=_ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )

        self.assertEqual(structure.returncode, 0, structure.stderr)
        self.assertIn("95 independent profile verdicts", structure.stdout)
        self.assertEqual(structure.stderr, "")
        self.assertEqual(release.returncode, 1)
        self.assertEqual(release.stdout, "")
        self.assertIn("release case coverage is missing 171", release.stderr)
        self.assertEqual(DEFAULT_LEDGER, _ROOT / "docs/requirements/traceability.yaml")
        self.assertEqual(
            DEFAULT_MANIFEST,
            _ROOT / "docs/requirements/build-capability-manifest.json",
        )


if __name__ == "__main__":
    unittest.main()
