"""Validate O-02 protocol baseline structure, gating, and cached snapshots."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from tools.traceability import DEFAULT_LEDGER, load_ledger, sha256_file
except ModuleNotFoundError:  # pragma: no cover - direct script invocation
    from traceability import DEFAULT_LEDGER, load_ledger, sha256_file

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "docs" / "protocol-baseline.yaml"
PROTOCOL_BASELINE_SCHEMA = ROOT / "schemas" / "protocol-baseline.schema.json"

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RFC_ID = re.compile(r"^RFC(?P<number>\d+)$")
_STATUS_VALUES = {"Reported", "Verified", "Rejected", "Held for Document Update"}
_TYPE_VALUES = {"Editorial", "Technical"}
_SUPPORT_MARKERS = {
    "unsupported",
    "planned",
    "implemented",
    "interop-verified",
    "experimental",
}
_ROOT_FIELDS = {
    "schema_version",
    "serialization",
    "schema",
    "baseline_id",
    "document_snapshots",
    "records",
}
_DOCUMENT_FIELDS = {
    "id",
    "title",
    "publication_date",
    "information_url",
    "content",
    "errata",
    "errata_policy",
}
_SNAPSHOT_FIELDS = {"url", "retrieved_at", "bytes", "sha256", "cache_filename"}
_ERRATA_SNAPSHOT_FIELDS = _SNAPSHOT_FIELDS | {"records"}
_ERRATUM_FIELDS = {"id", "status", "type"}
_RECORD_FIELDS = {
    "id",
    "protocol",
    "role",
    "status",
    "capability_ids",
    "normative_document_ids",
    "applicability",
    "vendor_deviation_policy",
    "vendor_deviations",
    "golden_fixtures",
    "independent_oracles",
    "owner_approval",
    "support_marker",
    "blocking_reasons",
}
_APPROVAL_FIELDS = {
    "status",
    "required_owner_role",
    "owner",
    "approved_at",
    "approval_hash",
}
_ARTIFACT_SET_FIELDS = {"status", "required_roles", "items"}
_FIXTURE_CORPUS_FIELDS = {
    "kind",
    "id",
    "status",
    "roles",
    "manifest_path",
    "manifest_sha256",
    "fixture_count",
    "external_oracle_status",
}
_ORACLE_SOURCE_FIELDS = {
    "kind",
    "id",
    "status",
    "roles",
    "usage",
    "repository_url",
    "version",
    "commit_sha",
    "source_archive",
    "license",
    "runtime",
    "image_digest",
}
_SOURCE_ARCHIVE_FIELDS = {"url", "retrieved_at", "bytes", "sha256"}
_APPLICABILITY_FIELDS = {"document_id", "included_sections", "excluded_sections"}
_APPROVAL_BOUND_RECORD_FIELDS = (
    "id",
    "protocol",
    "role",
    "capability_ids",
    "normative_document_ids",
    "applicability",
    "vendor_deviation_policy",
    "vendor_deviations",
    "golden_fixtures",
    "independent_oracles",
)


@dataclass(frozen=True, slots=True)
class BaselineValidation:
    """Structural errors and records still blocked by O-02."""

    errors: tuple[str, ...]
    pending_records: tuple[str, ...]

    @property
    def all_approved(self) -> bool:
        return not self.errors and not self.pending_records


def load_baseline(path: Path = DEFAULT_BASELINE) -> dict[str, Any]:
    """Load the JSON-compatible YAML O-02 document."""

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("protocol baseline root must be an object")
    return data


def calculate_record_approval_hash(
    baseline: dict[str, Any],
    record: dict[str, Any],
) -> str:
    """Bind approval to exact documents, clauses, fixtures, and oracles."""

    documents = {
        item["id"]: item
        for item in baseline.get("document_snapshots", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    normative_ids = record.get("normative_document_ids", [])
    bound_documents = [
        documents[document_id] for document_id in normative_ids if document_id in documents
    ]
    payload = {
        "baseline_id": baseline.get("baseline_id"),
        "schema_version": baseline.get("schema_version"),
        "record": {field: record.get(field) for field in _APPROVAL_BOUND_RECORD_FIELDS},
        "document_snapshots": bound_documents,
    }
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _field_errors(
    value: Any,
    expected_fields: set[str],
    *,
    prefix: str,
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{prefix}: expected an object"]
    missing = sorted(expected_fields - set(value))
    extra = sorted(set(value) - expected_fields)
    errors: list[str] = []
    if missing:
        errors.append(f"{prefix}: missing fields: {', '.join(missing)}")
    if extra:
        errors.append(f"{prefix}: unexpected fields: {', '.join(extra)}")
    return errors


def _duplicates(values: list[Any]) -> list[str]:
    return sorted(str(value) for value, count in Counter(values).items() if count > 1)


def _is_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.utcoffset() is not None


def _validate_snapshot(
    snapshot: Any,
    *,
    prefix: str,
    expected_fields: set[str],
    expected_url: str,
    expected_filename: str,
    snapshot_dir: Path | None,
) -> list[str]:
    errors = _field_errors(snapshot, expected_fields, prefix=prefix)
    if not isinstance(snapshot, dict):
        return errors
    if snapshot.get("url") != expected_url:
        errors.append(f"{prefix}: URL must be {expected_url}")
    if snapshot.get("cache_filename") != expected_filename:
        errors.append(f"{prefix}: cache_filename must be {expected_filename}")
    if not _is_utc_timestamp(snapshot.get("retrieved_at")):
        errors.append(f"{prefix}: retrieved_at must be an ISO-8601 UTC timestamp")
    byte_count = snapshot.get("bytes")
    if not isinstance(byte_count, int) or isinstance(byte_count, bool) or byte_count < 1:
        errors.append(f"{prefix}: bytes must be a positive integer")
    digest = snapshot.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        errors.append(f"{prefix}: sha256 must be a lowercase SHA-256")

    if snapshot_dir is not None and isinstance(snapshot.get("cache_filename"), str):
        path = snapshot_dir / snapshot["cache_filename"]
        if not path.is_file():
            errors.append(f"{prefix}: cached snapshot is missing: {path}")
        else:
            if path.stat().st_size != byte_count:
                errors.append(f"{prefix}: cached byte count does not match")
            if sha256_file(path) != digest:
                errors.append(f"{prefix}: cached SHA-256 does not match")
    return errors


def _validate_documents(
    documents: Any,
    *,
    snapshot_dir: Path | None,
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    if not isinstance(documents, list):
        return ["document_snapshots: expected a list"], {}

    errors: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    identifiers: list[str] = []
    for index, document in enumerate(documents):
        prefix = f"document_snapshots[{index}]"
        errors.extend(_field_errors(document, _DOCUMENT_FIELDS, prefix=prefix))
        if not isinstance(document, dict):
            continue
        identifier = document.get("id")
        match = _RFC_ID.fullmatch(identifier) if isinstance(identifier, str) else None
        if match is None:
            errors.append(f"{prefix}: id must use RFC<number>")
            continue
        identifiers.append(identifier)
        by_id[identifier] = document
        number = match["number"]
        expected_info_urls = {
            f"https://www.rfc-editor.org/info/rfc{number}",
            f"https://www.rfc-editor.org/info/rfc{number}/",
        }
        if document.get("information_url") not in expected_info_urls:
            errors.append(f"{identifier}: information_url is not the RFC Editor info page")
        if not isinstance(document.get("title"), str) or not document["title"].strip():
            errors.append(f"{identifier}: title must be a non-empty string")
        publication_date = document.get("publication_date")
        if not isinstance(publication_date, str) or not re.fullmatch(
            r"\d{4}-(?:0[1-9]|1[0-2])",
            publication_date,
        ):
            errors.append(f"{identifier}: publication_date must be YYYY-MM")

        errors.extend(
            _validate_snapshot(
                document.get("content"),
                prefix=f"{identifier}.content",
                expected_fields=_SNAPSHOT_FIELDS,
                expected_url=f"https://www.rfc-editor.org/rfc/rfc{number}.txt",
                expected_filename=f"rfc{number}.txt",
                snapshot_dir=snapshot_dir,
            )
        )
        errata = document.get("errata")
        errors.extend(
            _validate_snapshot(
                errata,
                prefix=f"{identifier}.errata",
                expected_fields=_ERRATA_SNAPSHOT_FIELDS,
                expected_url=f"https://www.rfc-editor.org/errata/rfc{number}",
                expected_filename=f"errata-rfc{number}.html",
                snapshot_dir=snapshot_dir,
            )
        )
        if isinstance(errata, dict):
            records = errata.get("records")
            if not isinstance(records, list):
                errors.append(f"{identifier}.errata.records: expected a list")
            else:
                errata_ids: list[int] = []
                for errata_index, erratum in enumerate(records):
                    errata_prefix = f"{identifier}.errata.records[{errata_index}]"
                    errors.extend(_field_errors(erratum, _ERRATUM_FIELDS, prefix=errata_prefix))
                    if not isinstance(erratum, dict):
                        continue
                    erratum_id = erratum.get("id")
                    if (
                        not isinstance(erratum_id, int)
                        or isinstance(erratum_id, bool)
                        or erratum_id < 1
                    ):
                        errors.append(f"{errata_prefix}: id must be a positive integer")
                    else:
                        errata_ids.append(erratum_id)
                    if erratum.get("status") not in _STATUS_VALUES:
                        errors.append(f"{errata_prefix}: invalid status")
                    if erratum.get("type") not in _TYPE_VALUES:
                        errors.append(f"{errata_prefix}: invalid type")
                duplicates = _duplicates(errata_ids)
                if duplicates:
                    errors.append(
                        f"{identifier}.errata.records: duplicate IDs: {', '.join(duplicates)}"
                    )
        if document.get("errata_policy") != "verified-apply; held-review; rejected-provenance-only":
            errors.append(f"{identifier}: invalid errata_policy")

    duplicates = _duplicates(identifiers)
    if duplicates:
        errors.append(f"document_snapshots: duplicate IDs: {', '.join(duplicates)}")
    return errors, by_id


def _validate_roles(
    value: Any,
    *,
    allowed_roles: set[str],
    prefix: str,
) -> tuple[list[str], set[str]]:
    errors: list[str] = []
    if not isinstance(value, list) or not value:
        return [f"{prefix}: roles must be a non-empty list"], set()
    if any(not isinstance(role, str) or not role.strip() for role in value):
        errors.append(f"{prefix}: roles must contain non-empty strings")
    if len(value) != len(set(value)):
        errors.append(f"{prefix}: roles contains duplicates")
    roles = {role for role in value if isinstance(role, str)}
    unknown = sorted(roles - allowed_roles)
    if unknown:
        errors.append(f"{prefix}: roles are not required by this record: {unknown}")
    return errors, roles


def _validate_fixture_corpus_item(
    item: dict[str, Any],
    *,
    allowed_roles: set[str],
    prefix: str,
) -> tuple[list[str], set[str]]:
    errors = _field_errors(item, _FIXTURE_CORPUS_FIELDS, prefix=prefix)
    if item.get("kind") != "fixture-corpus":
        errors.append(f"{prefix}: kind must be fixture-corpus")
    identifier = item.get("id")
    if not isinstance(identifier, str) or not re.fullmatch(
        r"[a-z0-9]+(?:[._-][a-z0-9]+)*",
        identifier,
    ):
        errors.append(f"{prefix}: invalid artifact id")
    status = item.get("status")
    if status not in {"locally-validated", "oracle-validated"}:
        errors.append(f"{prefix}: invalid fixture corpus status")
    role_errors, roles = _validate_roles(
        item.get("roles"),
        allowed_roles=allowed_roles,
        prefix=prefix,
    )
    errors.extend(role_errors)

    manifest_path = item.get("manifest_path")
    manifest: dict[str, Any] | None = None
    if not isinstance(manifest_path, str):
        errors.append(f"{prefix}: manifest_path must be a string")
    else:
        pure_path = PurePosixPath(manifest_path)
        if pure_path.is_absolute() or ".." in pure_path.parts:
            errors.append(f"{prefix}: manifest_path must remain inside the repository")
        else:
            path = ROOT.joinpath(*pure_path.parts)
            if not path.is_file():
                errors.append(f"{prefix}: fixture manifest is missing: {manifest_path}")
            else:
                digest = item.get("manifest_sha256")
                if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                    errors.append(f"{prefix}: manifest_sha256 must be a lowercase SHA-256")
                elif sha256_file(path) != digest:
                    errors.append(f"{prefix}: fixture manifest SHA-256 does not match")
                try:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                    errors.append(f"{prefix}: cannot read fixture manifest: {error}")
                else:
                    if isinstance(loaded, dict):
                        manifest = loaded
                    else:
                        errors.append(f"{prefix}: fixture manifest root must be an object")

    fixture_count = item.get("fixture_count")
    if not isinstance(fixture_count, int) or fixture_count < 1:
        errors.append(f"{prefix}: fixture_count must be a positive integer")
    if manifest is not None:
        fixtures = manifest.get("fixtures")
        if not isinstance(fixtures, list):
            errors.append(f"{prefix}: fixture manifest must contain a fixtures list")
        else:
            if fixture_count != len(fixtures):
                errors.append(f"{prefix}: fixture_count does not match the manifest")
            manifest_roles = {
                role
                for fixture in fixtures
                if isinstance(fixture, dict)
                for role in fixture.get("roles", [])
                if isinstance(role, str)
            }
            missing_roles = sorted(roles - manifest_roles)
            if missing_roles:
                errors.append(
                    f"{prefix}: roles are absent from the fixture manifest: {missing_roles}"
                )

    external_status = item.get("external_oracle_status")
    if external_status not in {"pending", "verified"}:
        errors.append(f"{prefix}: invalid external_oracle_status")
    if status == "oracle-validated" and external_status != "verified":
        errors.append(f"{prefix}: oracle-validated corpus requires external verification")
    return errors, roles


def _validate_oracle_source_item(
    item: dict[str, Any],
    *,
    allowed_roles: set[str],
    oracle_source_dir: Path | None,
    prefix: str,
) -> tuple[list[str], set[str]]:
    errors = _field_errors(item, _ORACLE_SOURCE_FIELDS, prefix=prefix)
    if item.get("kind") != "oracle-source":
        errors.append(f"{prefix}: kind must be oracle-source")
    identifier = item.get("id")
    if not isinstance(identifier, str) or not re.fullmatch(
        r"[a-z0-9]+(?:[._-][a-z0-9]+)*",
        identifier,
    ):
        errors.append(f"{prefix}: invalid artifact id")
    status = item.get("status")
    if status not in {"source-selected", "interop-verified"}:
        errors.append(f"{prefix}: invalid oracle source status")
    role_errors, roles = _validate_roles(
        item.get("roles"),
        allowed_roles=allowed_roles,
        prefix=prefix,
    )
    errors.extend(role_errors)
    if item.get("usage") != "verification-only":
        errors.append(f"{prefix}: oracle usage must be verification-only")
    for field in ("repository_url", "runtime"):
        value = item.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{prefix}: {field} must be a non-empty string")
    if isinstance(item.get("repository_url"), str) and not item["repository_url"].startswith(
        "https://github.com/"
    ):
        errors.append(f"{prefix}: repository_url must identify an official GitHub source")
    if not isinstance(item.get("version"), str) or not re.fullmatch(
        r"v\d+\.\d+\.\d+",
        item["version"],
    ):
        errors.append(f"{prefix}: version must be an exact vMAJOR.MINOR.PATCH tag")
    if not isinstance(item.get("commit_sha"), str) or not re.fullmatch(
        r"[0-9a-f]{40}",
        item["commit_sha"],
    ):
        errors.append(f"{prefix}: commit_sha must be a lowercase 40-character hash")
    if not isinstance(item.get("license"), str) or not item["license"].strip():
        errors.append(f"{prefix}: license must be a non-empty string")

    archive = item.get("source_archive")
    errors.extend(_field_errors(archive, _SOURCE_ARCHIVE_FIELDS, prefix=f"{prefix}.source_archive"))
    if isinstance(archive, dict):
        url = archive.get("url")
        if not isinstance(url, str) or not url.startswith("https://github.com/"):
            errors.append(f"{prefix}.source_archive: url must use the official GitHub source")
        if not _is_utc_timestamp(archive.get("retrieved_at")):
            errors.append(
                f"{prefix}.source_archive: retrieved_at must be an ISO-8601 UTC timestamp"
            )
        if not isinstance(archive.get("bytes"), int) or archive["bytes"] < 1:
            errors.append(f"{prefix}.source_archive: bytes must be a positive integer")
        digest = archive.get("sha256")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            errors.append(f"{prefix}.source_archive: sha256 must be a lowercase SHA-256")
        if (
            oracle_source_dir is not None
            and isinstance(identifier, str)
            and isinstance(item.get("version"), str)
        ):
            cache_path = oracle_source_dir / f"{identifier}-{item['version']}.tar.gz"
            if not cache_path.is_file():
                errors.append(f"{prefix}: cached oracle source is missing: {cache_path}")
            else:
                content = cache_path.read_bytes()
                if archive.get("bytes") != len(content):
                    errors.append(f"{prefix}: cached oracle source byte count does not match")
                if archive.get("sha256") != hashlib.sha256(content).hexdigest():
                    errors.append(f"{prefix}: cached oracle source SHA-256 does not match")

    image_digest = item.get("image_digest")
    if image_digest is not None and (
        not isinstance(image_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest)
    ):
        errors.append(f"{prefix}: image_digest must be null or an OCI SHA-256 digest")
    if status == "source-selected" and image_digest is not None:
        errors.append(f"{prefix}: source-selected oracle must not claim a runtime image")
    if status == "interop-verified" and image_digest is None:
        errors.append(f"{prefix}: interop-verified oracle requires a runtime image digest")
    return errors, roles


def _validate_artifact_set(
    value: Any,
    *,
    prefix: str,
    expected_kind: str,
    oracle_source_dir: Path | None = None,
) -> list[str]:
    errors = _field_errors(value, _ARTIFACT_SET_FIELDS, prefix=prefix)
    if not isinstance(value, dict):
        return errors
    if value.get("status") not in {"pending", "approved"}:
        errors.append(f"{prefix}: status must be pending or approved")
    roles = value.get("required_roles")
    if not isinstance(roles, list) or not roles:
        errors.append(f"{prefix}: required_roles must be a non-empty list")
    elif any(not isinstance(role, str) or not role.strip() for role in roles):
        errors.append(f"{prefix}: required_roles must contain non-empty strings")
    elif len(roles) != len(set(roles)):
        errors.append(f"{prefix}: required_roles contains duplicates")
    items = value.get("items")
    if not isinstance(items, list):
        errors.append(f"{prefix}: items must be a list")
        return errors
    if value.get("status") == "approved" and not items:
        errors.append(f"{prefix}: approved status requires at least one pinned item")
    allowed_roles = (
        {role for role in roles if isinstance(role, str)} if isinstance(roles, list) else set()
    )
    covered_roles: set[str] = set()
    identifiers: list[str] = []
    for index, item in enumerate(items):
        item_prefix = f"{prefix}.items[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix}: expected an object")
            continue
        if isinstance(item.get("id"), str):
            identifiers.append(item["id"])
            item_prefix = f"{prefix}.{item['id']}"
        if expected_kind == "fixture-corpus":
            item_errors, item_roles = _validate_fixture_corpus_item(
                item,
                allowed_roles=allowed_roles,
                prefix=item_prefix,
            )
        else:
            item_errors, item_roles = _validate_oracle_source_item(
                item,
                allowed_roles=allowed_roles,
                oracle_source_dir=oracle_source_dir,
                prefix=item_prefix,
            )
        errors.extend(item_errors)
        covered_roles.update(item_roles)
    duplicates = _duplicates(identifiers)
    if duplicates:
        errors.append(f"{prefix}: duplicate artifact IDs: {', '.join(duplicates)}")
    if value.get("status") == "approved":
        missing_roles = sorted(allowed_roles - covered_roles)
        if missing_roles:
            errors.append(f"{prefix}: approved artifacts do not cover roles: {missing_roles}")
        if expected_kind == "fixture-corpus" and any(
            item.get("status") != "oracle-validated" for item in items if isinstance(item, dict)
        ):
            errors.append(f"{prefix}: approved fixtures must be oracle-validated")
        if expected_kind == "oracle-source" and any(
            item.get("status") != "interop-verified" for item in items if isinstance(item, dict)
        ):
            errors.append(f"{prefix}: approved oracles must be interop-verified")
    return errors


def _validate_approval(value: Any, *, prefix: str) -> list[str]:
    errors = _field_errors(value, _APPROVAL_FIELDS, prefix=prefix)
    if not isinstance(value, dict):
        return errors
    status = value.get("status")
    if status not in {"pending", "approved", "rejected"}:
        errors.append(f"{prefix}: invalid status")
    if value.get("required_owner_role") != "project_owner":
        errors.append(f"{prefix}: required_owner_role must be project_owner")
    if status == "approved":
        if not isinstance(value.get("owner"), str) or not value["owner"].strip():
            errors.append(f"{prefix}: approved record requires an owner")
        if not _is_utc_timestamp(value.get("approved_at")):
            errors.append(f"{prefix}: approved_at must be an ISO-8601 UTC timestamp")
        digest = value.get("approval_hash")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            errors.append(f"{prefix}: approved record requires an approval_hash")
    elif any(value.get(field) is not None for field in ("owner", "approved_at", "approval_hash")):
        errors.append(f"{prefix}: non-approved record must not claim approval metadata")
    return errors


def _validate_records(
    records: Any,
    *,
    baseline: dict[str, Any],
    documents: dict[str, dict[str, Any]],
    traceability: dict[str, Any],
    oracle_source_dir: Path | None,
    require_approved: bool,
) -> tuple[list[str], list[str]]:
    if not isinstance(records, list):
        return ["records: expected a list"], []

    errors: list[str] = []
    pending: list[str] = []
    record_ids: list[str] = []
    capability_owners: dict[str, str] = {}
    known_capabilities = {
        item["id"]
        for item in traceability.get("capabilities", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }

    for index, record in enumerate(records):
        prefix = f"records[{index}]"
        errors.extend(_field_errors(record, _RECORD_FIELDS, prefix=prefix))
        if not isinstance(record, dict):
            continue
        identifier = record.get("id")
        if not isinstance(identifier, str) or not re.fullmatch(r"O-02-[A-Z0-9-]+", identifier):
            errors.append(f"{prefix}: invalid record id")
            identifier = prefix
        else:
            record_ids.append(identifier)
            prefix = identifier

        if not isinstance(record.get("protocol"), str) or not record["protocol"].strip():
            errors.append(f"{prefix}: protocol must be a non-empty string")
        if not isinstance(record.get("role"), str) or not re.fullmatch(
            r"[a-z0-9]+(?:_[a-z0-9]+)*",
            record["role"],
        ):
            errors.append(f"{prefix}: role must be a stable lowercase identifier")
        if record.get("status") not in {
            "pending-owner-approval",
            "approved",
            "rejected",
        }:
            errors.append(f"{prefix}: invalid status")

        capability_ids = record.get("capability_ids")
        if not isinstance(capability_ids, list) or not capability_ids:
            errors.append(f"{prefix}: capability_ids must be a non-empty list")
            capability_ids = []
        elif len(capability_ids) != len(set(capability_ids)):
            errors.append(f"{prefix}: capability_ids contains duplicates")
        for capability_id in capability_ids:
            if capability_id not in known_capabilities:
                errors.append(f"{prefix}: dangling capability {capability_id}")
            previous_owner = capability_owners.get(capability_id)
            if previous_owner is not None:
                errors.append(
                    f"{prefix}: capability {capability_id} is already owned by {previous_owner}"
                )
            else:
                capability_owners[capability_id] = identifier

        normative_ids = record.get("normative_document_ids")
        if not isinstance(normative_ids, list) or not normative_ids:
            errors.append(f"{prefix}: normative_document_ids must be a non-empty list")
            normative_ids = []
        elif len(normative_ids) != len(set(normative_ids)):
            errors.append(f"{prefix}: normative_document_ids contains duplicates")
        for document_id in normative_ids:
            if document_id not in documents:
                errors.append(f"{prefix}: dangling normative document {document_id}")

        applicability = record.get("applicability")
        applicability_ids: list[str] = []
        if not isinstance(applicability, list):
            errors.append(f"{prefix}: applicability must be a list")
        else:
            for item_index, item in enumerate(applicability):
                item_prefix = f"{prefix}.applicability[{item_index}]"
                errors.extend(_field_errors(item, _APPLICABILITY_FIELDS, prefix=item_prefix))
                if not isinstance(item, dict):
                    continue
                document_id = item.get("document_id")
                if isinstance(document_id, str):
                    applicability_ids.append(document_id)
                included = item.get("included_sections")
                excluded = item.get("excluded_sections")
                if not isinstance(included, list) or not included:
                    errors.append(f"{item_prefix}: included_sections must be non-empty")
                if not isinstance(excluded, list):
                    errors.append(f"{item_prefix}: excluded_sections must be a list")
            if sorted(applicability_ids) != sorted(normative_ids):
                errors.append(
                    f"{prefix}: applicability must cover each normative document exactly once"
                )

        if record.get("vendor_deviation_policy") != "none-approved":
            errors.append(f"{prefix}: vendor_deviation_policy must be none-approved")
        if record.get("vendor_deviations") != []:
            errors.append(f"{prefix}: no vendor deviation is approved in this baseline")

        fixtures = record.get("golden_fixtures")
        oracles = record.get("independent_oracles")
        approval = record.get("owner_approval")
        errors.extend(
            _validate_artifact_set(
                fixtures,
                prefix=f"{prefix}.golden_fixtures",
                expected_kind="fixture-corpus",
            )
        )
        errors.extend(
            _validate_artifact_set(
                oracles,
                prefix=f"{prefix}.independent_oracles",
                expected_kind="oracle-source",
                oracle_source_dir=oracle_source_dir,
            )
        )
        errors.extend(_validate_approval(approval, prefix=f"{prefix}.owner_approval"))

        owner_approved = isinstance(approval, dict) and approval.get("status") == "approved"
        fixtures_approved = isinstance(fixtures, dict) and fixtures.get("status") == "approved"
        oracles_approved = isinstance(oracles, dict) and oracles.get("status") == "approved"
        record_approved = record.get("status") == "approved"
        ready = owner_approved and fixtures_approved and oracles_approved and record_approved

        expected_blocking: list[str] = []
        if not owner_approved:
            expected_blocking.append("OWNER_APPROVAL_PENDING")
        if not fixtures_approved:
            expected_blocking.append("GOLDEN_FIXTURE_PENDING")
        if not oracles_approved:
            expected_blocking.append("INDEPENDENT_ORACLE_PENDING")
        if record.get("blocking_reasons") != expected_blocking:
            errors.append(f"{prefix}: blocking_reasons do not match approval readiness")

        support_marker = record.get("support_marker")
        if support_marker not in _SUPPORT_MARKERS:
            errors.append(f"{prefix}: invalid support_marker")
        if not ready and support_marker != "unsupported":
            errors.append(f"{prefix}: incomplete O-02 record must remain unsupported")
        if ready and support_marker != "interop-verified":
            errors.append(
                f"{prefix}: approved O-02 record must use interop-verified support marker"
            )
        if record_approved != owner_approved:
            errors.append(f"{prefix}: record and owner approval status disagree")
        if owner_approved and not (fixtures_approved and oracles_approved):
            errors.append(f"{prefix}: owner approval requires approved fixtures and oracles")
        if owner_approved and isinstance(approval, dict):
            expected_approval_hash = calculate_record_approval_hash(baseline, record)
            if approval.get("approval_hash") != expected_approval_hash:
                errors.append(f"{prefix}: approval_hash does not bind the current O-02 content")
        if not ready:
            pending.append(identifier)
            if require_approved:
                errors.append(f"{prefix}: O-02 approval is still pending")

    duplicates = _duplicates(record_ids)
    if duplicates:
        errors.append(f"records: duplicate IDs: {', '.join(duplicates)}")

    netconf_capabilities = {
        capability_id
        for capability_id in known_capabilities
        if capability_id.startswith("CAP.NETCONF.")
    }
    baseline_netconf_capabilities = {
        capability_id
        for capability_id in capability_owners
        if capability_id.startswith("CAP.NETCONF.")
    }
    if baseline_netconf_capabilities != netconf_capabilities:
        missing = sorted(netconf_capabilities - baseline_netconf_capabilities)
        extra = sorted(baseline_netconf_capabilities - netconf_capabilities)
        errors.append(
            f"NETCONF O-02 capability coverage mismatch; missing={missing}, extra={extra}"
        )
    return errors, pending


def validate_baseline(
    baseline: dict[str, Any],
    *,
    traceability_path: Path = DEFAULT_LEDGER,
    snapshot_dir: Path | None = None,
    oracle_source_dir: Path | None = None,
    require_approved: bool = False,
) -> BaselineValidation:
    """Validate O-02 records while preserving pending records as unsupported."""

    errors = _field_errors(baseline, _ROOT_FIELDS, prefix="root")
    if baseline.get("schema_version") != "1.0":
        errors.append("schema_version must be 1.0")
    if baseline.get("serialization") != "json-compatible-yaml-1.2":
        errors.append("serialization must be json-compatible-yaml-1.2")
    expected_schema = {
        "path": PROTOCOL_BASELINE_SCHEMA.relative_to(ROOT).as_posix(),
        "sha256": sha256_file(PROTOCOL_BASELINE_SCHEMA),
    }
    if baseline.get("schema") != expected_schema:
        errors.append("schema path/hash does not match the committed schema")
    if baseline.get("baseline_id") != "O-02":
        errors.append("baseline_id must be O-02")

    document_errors, documents = _validate_documents(
        baseline.get("document_snapshots"),
        snapshot_dir=snapshot_dir,
    )
    errors.extend(document_errors)
    try:
        traceability = load_ledger(traceability_path)
    except (OSError, ValueError) as error:
        errors.append(f"cannot load traceability ledger: {error}")
        traceability = {}
    record_errors, pending = _validate_records(
        baseline.get("records"),
        baseline=baseline,
        documents=documents,
        traceability=traceability,
        oracle_source_dir=oracle_source_dir,
        require_approved=require_approved,
    )
    errors.extend(record_errors)
    return BaselineValidation(tuple(errors), tuple(sorted(pending)))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--traceability", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument(
        "--snapshot-dir",
        type=Path,
        help="optionally re-hash exact RFC/errata cache files",
    )
    parser.add_argument(
        "--oracle-source-dir",
        type=Path,
        help="optionally re-hash exact independent-oracle source archives",
    )
    parser.add_argument(
        "--require-approved",
        action="store_true",
        help="fail unless every O-02 record has owner, fixture, and oracle approval",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        baseline = load_baseline(args.baseline)
    except (OSError, ValueError) as error:
        print(f"ERROR: cannot load protocol baseline: {error}", file=sys.stderr)
        return 1
    validation = validate_baseline(
        baseline,
        traceability_path=args.traceability,
        snapshot_dir=args.snapshot_dir,
        oracle_source_dir=args.oracle_source_dir,
        require_approved=args.require_approved,
    )
    if validation.errors:
        for error in validation.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "Protocol baseline structure OK: "
        f"{len(baseline['document_snapshots'])} document snapshots, "
        f"{len(baseline['records'])} records, "
        f"{len(validation.pending_records)} pending/unsupported"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
