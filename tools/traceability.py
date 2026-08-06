"""Generate and validate the normative FR/capability/AC traceability ledger.

The committed ``.yaml`` file uses JSON-compatible YAML 1.2. This keeps the
ledger consumable by YAML tooling while allowing bootstrap validation with
the Python standard library only.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from tools.check_spec_counts import EXPECTED
except ModuleNotFoundError:  # pragma: no cover - direct script invocation
    from check_spec_counts import EXPECTED

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "NETVERIFY_STUDIO_PROJECT_SPEC.md"
DEFAULT_LEDGER = ROOT / "docs" / "requirements" / "traceability.yaml"
TRACEABILITY_SCHEMA = ROOT / "schemas" / "traceability.schema.json"
DEFAULT_BUILD_MANIFEST = ROOT / "docs" / "requirements" / "build-capability-manifest.json"

_AC_HEADER = re.compile(
    r"^### (?P<id>AC-[A-Z]+-\d{3})(?:\s+(?P<title>.+))?$",
    re.MULTILINE,
)
_FR_ID = re.compile(r"FR-[A-Z]+-\d{3}")
_CAPABILITY_ID = re.compile(r"CAP\.[A-Z0-9_.]+")
_AC_ID = re.compile(r"AC-[A-Z]+-\d{3}")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

_ACTION_PROFILES = {
    "CAP.NETCONF.WRITE.CANDIDATE": ("candidate.confirmed",),
    "CAP.NETCONF.WRITE.CANDIDATE.REGULAR": ("candidate.regular",),
    "CAP.NETCONF.WRITE.RUNNING": ("running.watchdog",),
}
_CASE_FIELDS = {
    "case_id",
    "acceptance_id",
    "capability_id",
    "action_profile_id",
    "verifies",
    "executable",
    "profile_hash",
    "build_id",
    "fixture_hash",
    "precondition",
    "stimulus",
    "oracle",
    "evidence",
    "cleanup",
}


@dataclass(frozen=True, slots=True)
class SpecDefinitions:
    """Definitions parsed from the normative Markdown tables and AC section."""

    requirements: tuple[dict[str, Any], ...]
    capabilities: tuple[dict[str, Any], ...]
    acceptances: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class TraceabilityValidation:
    """Structural errors and release-case coverage for a ledger."""

    errors: tuple[str, ...]
    uncovered_edges: tuple[tuple[str, str, str], ...]

    @property
    def release_gate_ready(self) -> bool:
        return not self.errors and not self.uncovered_edges


def sha256_file(path: Path) -> str:
    """Return a lowercase SHA-256 digest for an exact file snapshot."""

    return hashlib.sha256(path.read_bytes()).hexdigest()


def _relative_path(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _parse_markdown_row(line: str, expected_fields: int) -> list[str]:
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        raise ValueError(f"not a Markdown table row: {line!r}")
    fields = [field.strip() for field in stripped[1:-1].split(" | ")]
    if len(fields) != expected_fields:
        raise ValueError(f"expected {expected_fields} fields, found {len(fields)}: {line!r}")
    return fields


def _role_slug(label: str) -> str:
    role = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")
    if not role:
        raise ValueError(f"capability label cannot produce a stable role: {label!r}")
    return role


def _parse_requirements(lines: list[str]) -> tuple[dict[str, Any], ...]:
    requirements: list[dict[str, Any]] = []
    for line in lines:
        if not line.startswith("| FR-"):
            continue
        identifier, priority, target, capability, acceptances, text = _parse_markdown_row(line, 6)
        requirements.append(
            {
                "id": identifier,
                "priority": priority,
                "target_release": target,
                "capability_id": capability,
                "acceptance_ids": _AC_ID.findall(acceptances),
                "text": text,
            }
        )
    return tuple(requirements)


def _parse_capabilities(lines: list[str]) -> tuple[dict[str, Any], ...]:
    capabilities: list[dict[str, Any]] = []
    for line in lines:
        if not line.startswith("| `CAP."):
            continue
        (
            identifier_cell,
            label,
            priority,
            target,
            support_policy,
            fr_cell,
            acceptance_cell,
        ) = _parse_markdown_row(line, 7)
        identifier_match = _CAPABILITY_ID.fullmatch(identifier_cell.strip("`"))
        if identifier_match is None:
            raise ValueError(f"invalid capability identifier cell: {identifier_cell!r}")
        identifier = identifier_match.group(0)
        capabilities.append(
            {
                "id": identifier,
                "role": _role_slug(label),
                "label": label,
                "priority": priority,
                "target_release": target,
                "support_policy": support_policy,
                "action_profiles": list(_ACTION_PROFILES.get(identifier, ("default",))),
                "verdict_scope": "per_action_profile",
                "fr_ids": _FR_ID.findall(fr_cell),
                "acceptance_ids": _AC_ID.findall(acceptance_cell),
            }
        )
    return tuple(capabilities)


def _parse_acceptances(text: str) -> tuple[dict[str, Any], ...]:
    matches = list(_AC_HEADER.finditer(text))
    acceptances: list[dict[str, Any]] = []
    for index, match in enumerate(matches):
        following_heading = text.find("\n## ", match.end())
        next_acceptance = matches[index + 1].start() if index + 1 < len(matches) else -1
        candidates = [
            position for position in (following_heading, next_acceptance) if position >= 0
        ]
        end = min(candidates) if candidates else len(text)
        contract = text[match.end() : end].strip()
        acceptances.append(
            {
                "id": match["id"],
                "title": (match["title"] or match["id"]).strip(),
                "contract_markdown": contract,
            }
        )
    return tuple(acceptances)


def parse_spec(path: Path = DEFAULT_SPEC) -> SpecDefinitions:
    """Parse the normative Markdown source without silently skipping bad rows."""

    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    return SpecDefinitions(
        requirements=_parse_requirements(lines),
        capabilities=_parse_capabilities(lines),
        acceptances=_parse_acceptances(text),
    )


def _duplicates(values: list[str]) -> list[str]:
    return sorted(value for value, count in Counter(values).items() if count > 1)


def validate_definitions(definitions: SpecDefinitions) -> list[str]:
    """Check the source tables before a ledger can be generated."""

    errors: list[str] = []
    requirement_ids = [item["id"] for item in definitions.requirements]
    capability_ids = [item["id"] for item in definitions.capabilities]
    acceptance_ids = [item["id"] for item in definitions.acceptances]

    for label, identifiers in (
        ("requirement", requirement_ids),
        ("capability", capability_ids),
        ("acceptance", acceptance_ids),
    ):
        duplicates = _duplicates(identifiers)
        if duplicates:
            errors.append(f"duplicate {label} IDs: {', '.join(duplicates)}")

    expected_counts = {
        "requirements": EXPECTED["requirements"],
        "capabilities": EXPECTED["capabilities"],
        "acceptances": EXPECTED["acceptances"],
    }
    actual_counts = {
        "requirements": len(requirement_ids),
        "capabilities": len(capability_ids),
        "acceptances": len(acceptance_ids),
    }
    for label, expected in expected_counts.items():
        if actual_counts[label] != expected:
            errors.append(f"{label}: expected {expected}, found {actual_counts[label]}")

    capability_set = set(capability_ids)
    acceptance_set = set(acceptance_ids)
    requirements_by_capability: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for requirement in definitions.requirements:
        requirement_id = requirement["id"]
        capability_id = requirement["capability_id"]
        requirement_acceptances = requirement["acceptance_ids"]
        if capability_id not in capability_set:
            errors.append(f"{requirement_id}: dangling capability {capability_id}")
        if not requirement_acceptances:
            errors.append(f"{requirement_id}: acceptance_ids must not be empty")
        for acceptance_id in requirement_acceptances:
            if acceptance_id not in acceptance_set:
                errors.append(f"{requirement_id}: dangling acceptance {acceptance_id}")
        requirements_by_capability[capability_id].append(requirement)

    for capability in definitions.capabilities:
        capability_id = capability["id"]
        if not capability["role"]:
            errors.append(f"{capability_id}: role must not be empty")
        profiles = capability["action_profiles"]
        if not profiles or len(profiles) != len(set(profiles)):
            errors.append(f"{capability_id}: action_profiles must be finite and unique")

        owned_requirements = requirements_by_capability.get(capability_id, [])
        actual_fr_ids = sorted(item["id"] for item in owned_requirements)
        matrix_fr_ids = sorted(capability["fr_ids"])
        if matrix_fr_ids != actual_fr_ids:
            errors.append(
                f"{capability_id}: matrix FR exact set mismatch; "
                f"expected {actual_fr_ids}, found {matrix_fr_ids}"
            )

        actual_acceptances = sorted(
            {
                acceptance_id
                for requirement in owned_requirements
                for acceptance_id in requirement["acceptance_ids"]
            }
        )
        matrix_acceptances = sorted(capability["acceptance_ids"])
        if matrix_acceptances != actual_acceptances:
            errors.append(
                f"{capability_id}: acceptance exact union mismatch; "
                f"expected {actual_acceptances}, found {matrix_acceptances}"
            )
        for acceptance_id in matrix_acceptances:
            if acceptance_id not in acceptance_set:
                errors.append(f"{capability_id}: dangling acceptance {acceptance_id}")

    distributions = {
        "requirement_priorities": Counter(item["priority"] for item in definitions.requirements),
        "requirement_targets": Counter(item["target_release"] for item in definitions.requirements),
        "capability_priorities": Counter(item["priority"] for item in definitions.capabilities),
        "capability_targets": Counter(item["target_release"] for item in definitions.capabilities),
    }
    for label, actual in distributions.items():
        if actual != EXPECTED[label]:
            errors.append(f"{label}: expected {EXPECTED[label]}, found {actual}")
    return errors


def _ordered_counter(values: list[str], order: tuple[str, ...]) -> dict[str, int]:
    counts = Counter(values)
    return {key: counts[key] for key in order}


def build_ledger(
    definitions: SpecDefinitions,
    *,
    spec_path: Path = DEFAULT_SPEC,
    schema_path: Path = TRACEABILITY_SCHEMA,
) -> dict[str, Any]:
    """Build a deterministic ledger from validated source definitions."""

    source_errors = validate_definitions(definitions)
    if source_errors:
        raise ValueError("invalid specification:\n" + "\n".join(source_errors))

    requirements = copy.deepcopy(list(definitions.requirements))
    capabilities = copy.deepcopy(list(definitions.capabilities))
    acceptances = copy.deepcopy(list(definitions.acceptances))
    return {
        "schema_version": "1.0",
        "serialization": "json-compatible-yaml-1.2",
        "schema": {
            "path": _relative_path(schema_path),
            "sha256": sha256_file(schema_path),
        },
        "source": {
            "path": _relative_path(spec_path),
            "sha256": sha256_file(spec_path),
        },
        "ledger_status": "bootstrap",
        "release_gate_ready": False,
        "counts": {
            "requirements": len(requirements),
            "capabilities": len(capabilities),
            "acceptances": len(acceptances),
            "executable_cases": 0,
            "requirement_priorities": _ordered_counter(
                [item["priority"] for item in requirements],
                ("MUST", "SHOULD", "COULD"),
            ),
            "requirement_targets": _ordered_counter(
                [item["target_release"] for item in requirements],
                ("E1-PROTOTYPE", "V0.5-INTERNAL", "V1.0", "POST-V1"),
            ),
            "capability_priorities": _ordered_counter(
                [item["priority"] for item in capabilities],
                ("MUST", "SHOULD", "COULD"),
            ),
            "capability_targets": _ordered_counter(
                [item["target_release"] for item in capabilities],
                ("E1-PROTOTYPE", "V0.5-INTERNAL", "V1.0", "POST-V1"),
            ),
        },
        "requirements": requirements,
        "capabilities": capabilities,
        "acceptances": acceptances,
        "executable_cases": [],
    }


def write_ledger(
    output_path: Path = DEFAULT_LEDGER,
    *,
    spec_path: Path = DEFAULT_SPEC,
) -> dict[str, Any]:
    """Regenerate definitions while preserving validated executable cases."""

    definitions = parse_spec(spec_path)
    existing_cases: list[dict[str, Any]] = []
    if output_path.is_file():
        existing = json.loads(output_path.read_text(encoding="utf-8"))
        if not isinstance(existing, dict):
            raise ValueError("existing traceability ledger root must be an object")
        raw_cases = existing.get("executable_cases")
        if not isinstance(raw_cases, list):
            raise ValueError("existing executable_cases must be a list")
        existing_cases = copy.deepcopy(raw_cases)

    ledger = _attach_executable_cases(
        build_ledger(definitions, spec_path=spec_path),
        existing_cases,
        definitions,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(ledger, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return ledger


def load_ledger(path: Path = DEFAULT_LEDGER) -> dict[str, Any]:
    """Load JSON-compatible YAML without an external YAML dependency."""

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("traceability ledger root must be an object")
    return data


def _compare_definition_section(
    *,
    section: str,
    actual: Any,
    expected: list[dict[str, Any]],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(actual, list):
        return [f"{section}: expected a list"]
    if any(not isinstance(item, dict) for item in actual):
        return [f"{section}: every entry must be an object"]

    actual_ids = [item.get("id") for item in actual]
    duplicates = _duplicates([item for item in actual_ids if isinstance(item, str)])
    if duplicates:
        errors.append(f"{section}: duplicate IDs: {', '.join(duplicates)}")

    actual_by_id = {item.get("id"): item for item in actual if isinstance(item.get("id"), str)}
    expected_by_id = {item["id"]: item for item in expected}
    missing = sorted(set(expected_by_id) - set(actual_by_id))
    extra = sorted(set(actual_by_id) - set(expected_by_id))
    if missing:
        errors.append(f"{section}: missing IDs: {', '.join(missing)}")
    if extra:
        errors.append(f"{section}: unexpected IDs: {', '.join(extra)}")
    for identifier in sorted(set(actual_by_id) & set(expected_by_id)):
        if actual_by_id[identifier] != expected_by_id[identifier]:
            errors.append(f"{section}: {identifier} differs from the normative source")
    if actual_ids != [item["id"] for item in expected]:
        errors.append(f"{section}: source order differs from the normative source")
    return errors


def _expected_edges(definitions: SpecDefinitions) -> set[tuple[str, str, str]]:
    return {
        (requirement["id"], acceptance_id, requirement["capability_id"])
        for requirement in definitions.requirements
        for acceptance_id in requirement["acceptance_ids"]
    }


def _validate_cases(
    cases: Any,
    definitions: SpecDefinitions,
) -> tuple[list[str], set[tuple[str, str, str]]]:
    if not isinstance(cases, list):
        return ["executable_cases: expected a list"], set()

    errors: list[str] = []
    covered: set[tuple[str, str, str]] = set()
    case_ids: list[str] = []
    requirements = {item["id"]: item for item in definitions.requirements}
    capabilities = {item["id"]: item for item in definitions.capabilities}
    acceptances = {item["id"] for item in definitions.acceptances}

    for index, case in enumerate(cases):
        prefix = f"executable_cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{prefix}: expected an object")
            continue
        missing_fields = sorted(_CASE_FIELDS - set(case))
        extra_fields = sorted(set(case) - _CASE_FIELDS)
        if missing_fields:
            errors.append(f"{prefix}: missing fields: {', '.join(missing_fields)}")
        if extra_fields:
            errors.append(f"{prefix}: unexpected fields: {', '.join(extra_fields)}")

        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            errors.append(f"{prefix}: case_id must be a non-empty string")
        else:
            case_ids.append(case_id)
            prefix = case_id

        acceptance_id = case.get("acceptance_id")
        capability_id = case.get("capability_id")
        action_profile = case.get("action_profile_id")
        verifies = case.get("verifies")

        if case.get("executable") is not True:
            errors.append(f"{prefix}: executable must be true")
        if acceptance_id not in acceptances:
            errors.append(f"{prefix}: dangling acceptance {acceptance_id}")
        capability = capabilities.get(capability_id)
        if capability is None:
            errors.append(f"{prefix}: dangling capability {capability_id}")
        elif action_profile not in capability["action_profiles"]:
            errors.append(
                f"{prefix}: action profile {action_profile!r} is not owned by {capability_id}"
            )

        if not isinstance(verifies, list) or not verifies:
            errors.append(f"{prefix}: verifies must be a non-empty list")
            continue
        if len(verifies) != len(set(verifies)):
            errors.append(f"{prefix}: verifies contains duplicate FR IDs")
        for requirement_id in verifies:
            requirement = requirements.get(requirement_id)
            if requirement is None:
                errors.append(f"{prefix}: dangling requirement {requirement_id}")
                continue
            if requirement["capability_id"] != capability_id:
                errors.append(
                    f"{prefix}: {requirement_id} belongs to "
                    f"{requirement['capability_id']}, not {capability_id}"
                )
                continue
            if acceptance_id not in requirement["acceptance_ids"]:
                errors.append(f"{prefix}: {requirement_id} does not reference {acceptance_id}")
                continue
            covered.add((requirement_id, acceptance_id, capability_id))

        for hash_field in ("profile_hash", "fixture_hash"):
            value = case.get(hash_field)
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                errors.append(f"{prefix}: {hash_field} must be a lowercase SHA-256")
        for text_field in (
            "build_id",
            "precondition",
            "stimulus",
            "oracle",
            "evidence",
            "cleanup",
        ):
            value = case.get(text_field)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{prefix}: {text_field} must be a non-empty string")

    duplicates = _duplicates(case_ids)
    if duplicates:
        errors.append(f"executable_cases: duplicate case IDs: {', '.join(duplicates)}")
    return errors, covered


def _attach_executable_cases(
    ledger: dict[str, Any],
    cases: list[dict[str, Any]],
    definitions: SpecDefinitions,
) -> dict[str, Any]:
    errors, covered = _validate_cases(cases, definitions)
    if errors:
        raise ValueError("invalid executable cases:\n" + "\n".join(errors))
    uncovered = _expected_edges(definitions) - covered
    ready = not uncovered
    ledger["executable_cases"] = copy.deepcopy(cases)
    ledger["counts"]["executable_cases"] = len(cases)
    ledger["release_gate_ready"] = ready
    ledger["ledger_status"] = "release-gate" if ready else "bootstrap"
    return ledger


def validate_ledger(
    ledger: dict[str, Any],
    *,
    spec_path: Path = DEFAULT_SPEC,
    require_case_coverage: bool = False,
) -> TraceabilityValidation:
    """Validate source parity, bidirectional edges, and optional release coverage."""

    errors: list[str] = []
    definitions = parse_spec(spec_path)
    errors.extend(validate_definitions(definitions))
    expected = build_ledger(definitions, spec_path=spec_path)

    if ledger.get("schema_version") != "1.0":
        errors.append("schema_version must be 1.0")
    if ledger.get("serialization") != "json-compatible-yaml-1.2":
        errors.append("serialization must be json-compatible-yaml-1.2")
    if ledger.get("schema") != expected["schema"]:
        errors.append("schema path/hash does not match the committed schema")
    if ledger.get("source") != expected["source"]:
        errors.append("source path/hash does not match the normative specification")
    if ledger.get("counts") != {
        **expected["counts"],
        "executable_cases": len(ledger.get("executable_cases", []))
        if isinstance(ledger.get("executable_cases"), list)
        else -1,
    }:
        errors.append("counts do not match definitions and executable cases")

    for section in ("requirements", "capabilities", "acceptances"):
        errors.extend(
            _compare_definition_section(
                section=section,
                actual=ledger.get(section),
                expected=expected[section],
            )
        )

    case_errors, covered = _validate_cases(
        ledger.get("executable_cases"),
        definitions,
    )
    errors.extend(case_errors)
    uncovered = tuple(sorted(_expected_edges(definitions) - covered))
    actual_ready = not uncovered and not case_errors

    if ledger.get("release_gate_ready") is not actual_ready:
        errors.append("release_gate_ready must equal executable edge coverage and case validity")
    expected_status = "release-gate" if actual_ready else "bootstrap"
    if ledger.get("ledger_status") != expected_status:
        errors.append(f"ledger_status must be {expected_status}")
    if require_case_coverage and uncovered:
        errors.append(f"release case coverage is missing {len(uncovered)} FR/AC/capability edges")

    return TraceabilityValidation(tuple(errors), uncovered)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="regenerate the committed ledger")
    generate.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    generate.add_argument("--output", type=Path, default=DEFAULT_LEDGER)

    check = subparsers.add_parser("check", help="validate the committed ledger")
    check.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    check.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    check.add_argument("--manifest", type=Path, default=DEFAULT_BUILD_MANIFEST)
    check.add_argument(
        "--release-gate",
        action="store_true",
        help="also fail while any executable FR/AC/capability edge is uncovered",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "generate":
        ledger = write_ledger(args.output, spec_path=args.spec)
        print(
            "Generated traceability ledger: "
            f"{ledger['counts']['requirements']} FR, "
            f"{ledger['counts']['capabilities']} capabilities, "
            f"{ledger['counts']['acceptances']} AC"
        )
        return 0

    try:
        ledger = load_ledger(args.ledger)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: cannot load traceability ledger: {error}", file=sys.stderr)
        return 1
    validation = validate_ledger(
        ledger,
        spec_path=args.spec,
        require_case_coverage=args.release_gate,
    )
    errors = list(validation.errors)
    manifest_profile_count = 0
    if not errors:
        try:
            from tools.capability_manifest import load_manifest, validate_manifest

            manifest = load_manifest(args.manifest)
            manifest_profile_count = len(manifest.get("capability_profiles", []))
            manifest_validation = validate_manifest(
                manifest,
                ledger,
                ledger_path=args.ledger,
                require_release=args.release_gate,
            )
            errors.extend(manifest_validation.errors)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            errors.append(f"cannot validate build capability manifest: {error}")
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "Traceability structure OK: "
        f"{ledger['counts']['requirements']} FR, "
        f"{ledger['counts']['capabilities']} capabilities, "
        f"{ledger['counts']['acceptances']} AC, "
        f"{len(validation.uncovered_edges)} executable edges pending, "
        f"{manifest_profile_count} independent profile verdicts"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
