from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from tools.traceability import load_ledger

_ROOT = Path(__file__).resolve().parents[1]
_PROFILE = _ROOT / "tests" / "cases" / "storage-segment-ingest-profile.json"
_CASE_ID = "CASE-STORAGE-SEGMENTED-INGEST-PARQUET"


class SegmentIngestAcceptanceEvidenceTests(unittest.TestCase):
    def test_profile_binds_every_declared_source_to_its_exact_hash(self) -> None:
        profile = json.loads(_PROFILE.read_text(encoding="utf-8"))

        self.assertEqual(profile["capability_id"], "CAP.STORE.INGEST.SEGMENT")
        self.assertEqual(profile["action_profile_id"], "default")
        self.assertEqual(
            profile["verifies"],
            [
                "FR-DAT-002",
                "FR-DAT-003",
                "FR-DAT-005",
                "FR-DAT-006",
                "FR-DAT-007",
                "FR-DAT-008",
                "FR-DAT-009",
                "FR-DAT-014",
            ],
        )
        for binding in profile["source_bindings"]:
            actual = hashlib.sha256((_ROOT / binding["path"]).read_bytes()).hexdigest()
            self.assertEqual(binding["sha256"], actual, binding["path"])

    def test_executable_case_binds_current_backend_profile_and_acceptance_test(self) -> None:
        case = next(
            case for case in load_ledger()["executable_cases"] if case["case_id"] == _CASE_ID
        )
        source_hash = hashlib.sha256(
            (_ROOT / "src/netverify/storage/parquet_codec.py").read_bytes()
        ).hexdigest()
        profile_hash = hashlib.sha256(_PROFILE.read_bytes()).hexdigest()
        fixture_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

        self.assertEqual(case["acceptance_id"], "AC-DAT-001")
        self.assertEqual(case["capability_id"], "CAP.STORE.INGEST.SEGMENT")
        self.assertEqual(case["action_profile_id"], "default")
        self.assertEqual(case["verifies"], profile := json.loads(_PROFILE.read_text())["verifies"])
        self.assertEqual(len(profile), 8)
        self.assertEqual(case["build_id"], f"source-sha256:{source_hash}")
        self.assertEqual(case["profile_hash"], profile_hash)
        self.assertEqual(case["fixture_hash"], fixture_hash)


if __name__ == "__main__":
    unittest.main()
