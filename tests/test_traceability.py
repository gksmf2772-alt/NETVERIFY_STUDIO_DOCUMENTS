from __future__ import annotations

import copy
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


class TraceabilityLedgerTests(unittest.TestCase):
    def test_committed_ledger_has_exact_source_parity(self) -> None:
        ledger = load_ledger()

        validation = validate_ledger(ledger)

        self.assertEqual(validation.errors, ())
        self.assertEqual(len(validation.uncovered_edges), 270)
        self.assertFalse(validation.release_gate_ready)
        self.assertFalse(ledger["release_gate_ready"])
        self.assertEqual(ledger["ledger_status"], "bootstrap")

    def test_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            generated_path = Path(temp_dir) / "traceability.yaml"

            write_ledger(generated_path)

            self.assertEqual(generated_path.read_bytes(), DEFAULT_LEDGER.read_bytes())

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
            any("release case coverage is missing 270" in error for error in validation.errors)
        )


if __name__ == "__main__":
    unittest.main()
