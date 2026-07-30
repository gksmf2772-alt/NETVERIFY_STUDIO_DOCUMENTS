from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.protocol_baseline import (
    PROTOCOL_BASELINE_SCHEMA,
    calculate_record_approval_hash,
    load_baseline,
    validate_baseline,
)


class ProtocolBaselineTests(unittest.TestCase):
    def test_protocol_baseline_schema_is_strict_json(self) -> None:
        schema = json.loads(PROTOCOL_BASELINE_SCHEMA.read_text(encoding="utf-8"))

        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_pending_netconf_records_are_structurally_valid_and_unsupported(self) -> None:
        baseline = load_baseline()

        validation = validate_baseline(baseline)

        self.assertEqual(validation.errors, ())
        self.assertEqual(
            validation.pending_records,
            ("O-02-NETCONF-CLIENT", "O-02-NETCONF-MOCK-SERVER"),
        )
        self.assertFalse(validation.all_approved)
        self.assertTrue(
            all(record["support_marker"] == "unsupported" for record in baseline["records"])
        )

    def test_missing_snapshot_hash_is_rejected(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        del baseline["document_snapshots"][0]["content"]["sha256"]

        validation = validate_baseline(baseline)

        self.assertTrue(
            any("RFC5277.content: missing fields: sha256" in error for error in validation.errors)
        )

    def test_pending_record_cannot_claim_implementation(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        baseline["records"][0]["support_marker"] = "implemented"

        validation = validate_baseline(baseline)

        self.assertTrue(
            any(
                "incomplete O-02 record must remain unsupported" in error
                for error in validation.errors
            )
        )

    def test_approval_hash_binds_documents_clauses_fixtures_and_oracles(self) -> None:
        baseline = load_baseline()
        original = calculate_record_approval_hash(baseline, baseline["records"][0])
        changed_clause = copy.deepcopy(baseline)
        changed_clause["records"][0]["applicability"][0]["included_sections"].append(
            "unexpected clause"
        )
        changed_document = copy.deepcopy(baseline)
        changed_document["document_snapshots"][0]["content"]["sha256"] = "f" * 64

        self.assertNotEqual(
            original,
            calculate_record_approval_hash(
                changed_clause,
                changed_clause["records"][0],
            ),
        )
        self.assertNotEqual(
            original,
            calculate_record_approval_hash(
                changed_document,
                changed_document["records"][0],
            ),
        )

    def test_every_netconf_capability_requires_one_o02_owner(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        baseline["records"][0]["capability_ids"].remove("CAP.NETCONF.WRITE.CANDIDATE")

        validation = validate_baseline(baseline)

        self.assertTrue(
            any("NETCONF O-02 capability coverage mismatch" in error for error in validation.errors)
        )

    def test_release_gate_rejects_pending_owner_fixture_and_oracle(self) -> None:
        validation = validate_baseline(
            load_baseline(),
            require_approved=True,
        )

        self.assertEqual(
            sum("O-02 approval is still pending" in error for error in validation.errors),
            2,
        )

    def test_fixture_and_oracle_sources_are_pinned_without_claiming_interop(self) -> None:
        baseline = load_baseline()

        for record in baseline["records"]:
            fixture_set = record["golden_fixtures"]
            oracle_set = record["independent_oracles"]
            fixture = fixture_set["items"][0]

            self.assertEqual(fixture_set["status"], "pending")
            self.assertEqual(fixture["status"], "locally-validated")
            self.assertEqual(fixture["fixture_count"], 12)
            self.assertEqual(fixture["external_oracle_status"], "pending")
            self.assertEqual(set(fixture["roles"]), set(fixture_set["required_roles"]))
            self.assertEqual(oracle_set["status"], "pending")
            self.assertEqual(
                {role for oracle in oracle_set["items"] for role in oracle["roles"]},
                set(oracle_set["required_roles"]),
            )
            self.assertTrue(
                all(
                    oracle["status"] == "source-selected"
                    and oracle["usage"] == "verification-only"
                    and oracle["image_digest"] is None
                    for oracle in oracle_set["items"]
                )
            )

    def test_fixture_manifest_hash_tampering_is_rejected(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        baseline["records"][0]["golden_fixtures"]["items"][0]["manifest_sha256"] = "f" * 64

        validation = validate_baseline(baseline)

        self.assertTrue(
            any("fixture manifest SHA-256 does not match" in error for error in validation.errors)
        )

    def test_source_selected_oracle_cannot_claim_runtime_image(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        baseline["records"][0]["independent_oracles"]["items"][0]["image_digest"] = (
            "sha256:" + "f" * 64
        )

        validation = validate_baseline(baseline)

        self.assertTrue(
            any(
                "source-selected oracle must not claim a runtime image" in error
                for error in validation.errors
            )
        )

    def test_optional_oracle_source_cache_is_rehashed(self) -> None:
        baseline = copy.deepcopy(load_baseline())
        source_bytes = {
            "netopeer2": b"netopeer2 source fixture",
            "libnetconf2": b"libnetconf2 source fixture",
            "ncclient": b"ncclient source fixture",
        }
        with tempfile.TemporaryDirectory() as directory:
            source_dir = Path(directory)
            for record in baseline["records"]:
                for oracle in record["independent_oracles"]["items"]:
                    content = source_bytes[oracle["id"]]
                    archive = oracle["source_archive"]
                    archive["bytes"] = len(content)
                    archive["sha256"] = hashlib.sha256(content).hexdigest()
                    (source_dir / f"{oracle['id']}-{oracle['version']}.tar.gz").write_bytes(content)

            validation = validate_baseline(baseline, oracle_source_dir=source_dir)
            target = source_dir / "netopeer2-v2.8.7.tar.gz"
            target.write_bytes(target.read_bytes() + b"x")
            tampered = validate_baseline(baseline, oracle_source_dir=source_dir)

        self.assertEqual(validation.errors, ())
        self.assertTrue(
            any(
                "cached oracle source byte count does not match" in error
                for error in tampered.errors
            )
        )
        self.assertTrue(
            any("cached oracle source SHA-256 does not match" in error for error in tampered.errors)
        )


if __name__ == "__main__":
    unittest.main()
