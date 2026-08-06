from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

from tools.capability_manifest import build_manifest, load_manifest, validate_manifest
from tools.protocol_baseline import (
    calculate_record_approval_hash,
    load_baseline,
    validate_baseline,
)
from tools.traceability import load_ledger

_ROOT = Path(__file__).resolve().parents[1]


def _delete_path(value: dict[str, Any], path: tuple[str | int, ...]) -> None:
    current: Any = value
    for part in path[:-1]:
        current = current[part]
    del current[path[-1]]


def _approved_baseline() -> dict[str, Any]:
    baseline = copy.deepcopy(load_baseline())
    for record in baseline["records"]:
        record["status"] = "approved"
        record["golden_fixtures"]["status"] = "approved"
        for fixture in record["golden_fixtures"]["items"]:
            fixture["status"] = "oracle-validated"
            fixture["external_oracle_status"] = "verified"
        record["independent_oracles"]["status"] = "approved"
        for oracle in record["independent_oracles"]["items"]:
            oracle["status"] = "interop-verified"
            oracle["image_digest"] = "sha256:" + "a" * 64
        record["owner_approval"] = {
            "status": "approved",
            "required_owner_role": "project_owner",
            "owner": "o02-test-owner",
            "approved_at": "2026-08-03T00:00:00Z",
            "approval_hash": None,
        }
        record["support_marker"] = "interop-verified"
        record["blocking_reasons"] = []
        record["owner_approval"]["approval_hash"] = calculate_record_approval_hash(baseline, record)
    return baseline


class ProtocolBaselineAcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.baseline = load_baseline()
        self.ledger = load_ledger()
        self.manifest = load_manifest()

    def test_every_required_o02_shape_field_is_mutation_sensitive(self) -> None:
        paths: tuple[tuple[str | int, ...], ...] = (
            ("schema_version",),
            ("serialization",),
            ("schema",),
            ("baseline_id",),
            ("document_snapshots",),
            ("records",),
            ("document_snapshots", 0, "id"),
            ("document_snapshots", 0, "title"),
            ("document_snapshots", 0, "publication_date"),
            ("document_snapshots", 0, "information_url"),
            ("document_snapshots", 0, "content"),
            ("document_snapshots", 0, "errata"),
            ("document_snapshots", 0, "errata_policy"),
            ("document_snapshots", 0, "content", "url"),
            ("document_snapshots", 0, "content", "retrieved_at"),
            ("document_snapshots", 0, "content", "bytes"),
            ("document_snapshots", 0, "content", "sha256"),
            ("document_snapshots", 0, "content", "cache_filename"),
            ("document_snapshots", 0, "errata", "url"),
            ("document_snapshots", 0, "errata", "retrieved_at"),
            ("document_snapshots", 0, "errata", "bytes"),
            ("document_snapshots", 0, "errata", "sha256"),
            ("document_snapshots", 0, "errata", "cache_filename"),
            ("document_snapshots", 0, "errata", "records"),
            ("document_snapshots", 0, "errata", "records", 0, "id"),
            ("document_snapshots", 0, "errata", "records", 0, "status"),
            ("document_snapshots", 0, "errata", "records", 0, "type"),
            ("records", 0, "id"),
            ("records", 0, "protocol"),
            ("records", 0, "role"),
            ("records", 0, "status"),
            ("records", 0, "capability_ids"),
            ("records", 0, "normative_document_ids"),
            ("records", 0, "applicability"),
            ("records", 0, "vendor_deviation_policy"),
            ("records", 0, "vendor_deviations"),
            ("records", 0, "golden_fixtures"),
            ("records", 0, "independent_oracles"),
            ("records", 0, "owner_approval"),
            ("records", 0, "support_marker"),
            ("records", 0, "blocking_reasons"),
            ("records", 0, "applicability", 0, "document_id"),
            ("records", 0, "applicability", 0, "included_sections"),
            ("records", 0, "applicability", 0, "excluded_sections"),
            ("records", 0, "golden_fixtures", "status"),
            ("records", 0, "golden_fixtures", "required_roles"),
            ("records", 0, "golden_fixtures", "items"),
            ("records", 0, "golden_fixtures", "items", 0, "kind"),
            ("records", 0, "golden_fixtures", "items", 0, "id"),
            ("records", 0, "golden_fixtures", "items", 0, "status"),
            ("records", 0, "golden_fixtures", "items", 0, "roles"),
            ("records", 0, "golden_fixtures", "items", 0, "manifest_path"),
            ("records", 0, "golden_fixtures", "items", 0, "manifest_sha256"),
            ("records", 0, "golden_fixtures", "items", 0, "fixture_count"),
            ("records", 0, "golden_fixtures", "items", 0, "external_oracle_status"),
            ("records", 0, "independent_oracles", "status"),
            ("records", 0, "independent_oracles", "required_roles"),
            ("records", 0, "independent_oracles", "items"),
            ("records", 0, "independent_oracles", "items", 0, "kind"),
            ("records", 0, "independent_oracles", "items", 0, "id"),
            ("records", 0, "independent_oracles", "items", 0, "status"),
            ("records", 0, "independent_oracles", "items", 0, "roles"),
            ("records", 0, "independent_oracles", "items", 0, "usage"),
            ("records", 0, "independent_oracles", "items", 0, "repository_url"),
            ("records", 0, "independent_oracles", "items", 0, "version"),
            ("records", 0, "independent_oracles", "items", 0, "commit_sha"),
            ("records", 0, "independent_oracles", "items", 0, "source_archive"),
            ("records", 0, "independent_oracles", "items", 0, "license"),
            ("records", 0, "independent_oracles", "items", 0, "runtime"),
            ("records", 0, "independent_oracles", "items", 0, "image_digest"),
            ("records", 0, "independent_oracles", "items", 0, "source_archive", "url"),
            (
                "records",
                0,
                "independent_oracles",
                "items",
                0,
                "source_archive",
                "retrieved_at",
            ),
            ("records", 0, "independent_oracles", "items", 0, "source_archive", "bytes"),
            ("records", 0, "independent_oracles", "items", 0, "source_archive", "sha256"),
            ("records", 0, "owner_approval", "status"),
            ("records", 0, "owner_approval", "required_owner_role"),
            ("records", 0, "owner_approval", "owner"),
            ("records", 0, "owner_approval", "approved_at"),
            ("records", 0, "owner_approval", "approval_hash"),
        )

        for path in paths:
            with self.subTest(path=path):
                mutated = copy.deepcopy(self.baseline)
                _delete_path(mutated, path)
                self.assertTrue(validate_baseline(mutated).errors)

    def test_pending_o02_forces_every_connected_build_profile_unsupported(self) -> None:
        blocked_capabilities = {
            capability_id
            for record in self.baseline["records"]
            for capability_id in record["capability_ids"]
        }
        profiles = {
            profile["capability_id"]: profile
            for profile in self.manifest["capability_profiles"]
            if profile["capability_id"] in blocked_capabilities
        }

        self.assertEqual(set(profiles), blocked_capabilities)
        self.assertTrue(
            all(profile["support_verdict"] == "unsupported" for profile in profiles.values())
        )
        self.assertTrue(all(profile["ui_commands"] == [] for profile in profiles.values()))

        mutated = copy.deepcopy(self.manifest)
        target = next(
            profile
            for profile in mutated["capability_profiles"]
            if profile["capability_id"] == "CAP.NETCONF.CLIENT.READ"
        )
        target["support_verdict"] = "implemented"
        errors = validate_manifest(mutated, self.ledger).errors
        self.assertTrue(
            any("unapproved O-02 capability must remain unsupported" in error for error in errors)
        )

        missing_records = copy.deepcopy(self.baseline)
        del missing_records["records"]
        with self.assertRaisesRegex(ValueError, "invalid protocol baseline"):
            build_manifest(self.ledger, {"schema_version": "1.0", "profiles": []}, missing_records)

    def test_complete_owner_fixture_oracle_chain_is_the_only_approval_path(self) -> None:
        approved = _approved_baseline()

        validation = validate_baseline(approved, require_approved=True)

        self.assertEqual(validation.errors, ())
        self.assertEqual(validation.pending_records, ())
        self.assertTrue(validation.all_approved)

        mutations = (
            ("owner", lambda record: record["owner_approval"].update(owner=None)),
            (
                "fixture",
                lambda record: record["golden_fixtures"]["items"][0].update(
                    external_oracle_status="pending"
                ),
            ),
            (
                "oracle",
                lambda record: record["independent_oracles"]["items"][0].update(image_digest=None),
            ),
            ("marker", lambda record: record.update(support_marker="implemented")),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                broken = copy.deepcopy(approved)
                mutate(broken["records"][0])
                self.assertTrue(validate_baseline(broken, require_approved=True).errors)

    def test_cli_distinguishes_valid_pending_baseline_from_release_approval(self) -> None:
        environment = os.environ.copy()
        environment["PYTHONUTF8"] = "1"
        structure = subprocess.run(
            [sys.executable, "-m", "tools.protocol_baseline"],
            cwd=_ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        release = subprocess.run(
            [sys.executable, "-m", "tools.protocol_baseline", "--require-approved"],
            cwd=_ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )

        self.assertEqual(structure.returncode, 0, structure.stderr)
        self.assertIn("2 pending/unsupported", structure.stdout)
        self.assertEqual(structure.stderr, "")
        self.assertEqual(release.returncode, 1)
        self.assertEqual(release.stdout, "")
        self.assertEqual(release.stderr.count("O-02 approval is still pending"), 2)

    def test_baseline_is_strict_json_and_approval_hash_binds_all_decision_inputs(self) -> None:
        serialized = json.loads((_ROOT / "docs/protocol-baseline.yaml").read_text(encoding="utf-8"))
        record = serialized["records"][0]
        original = calculate_record_approval_hash(serialized, record)
        mutations = (
            lambda value: value["document_snapshots"][0]["content"].update(sha256="f" * 64),
            lambda value: value["records"][0]["applicability"][0]["included_sections"].append(
                "mutated clause"
            ),
            lambda value: value["records"][0]["golden_fixtures"]["items"][0].update(
                manifest_sha256="f" * 64
            ),
            lambda value: value["records"][0]["independent_oracles"]["items"][0].update(
                commit_sha="f" * 40
            ),
        )
        for mutate in mutations:
            changed = copy.deepcopy(serialized)
            mutate(changed)
            self.assertNotEqual(
                original,
                calculate_record_approval_hash(changed, changed["records"][0]),
            )


if __name__ == "__main__":
    unittest.main()
