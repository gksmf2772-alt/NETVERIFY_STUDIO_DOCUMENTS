"""Generate and validate the build capability manifest against traceability evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from tools.protocol_baseline import validate_baseline
except ModuleNotFoundError:  # pragma: no cover - direct script invocation
    from protocol_baseline import validate_baseline

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LEDGER = ROOT / "docs/requirements/traceability.yaml"
DEFAULT_STATUS = ROOT / "docs/requirements/capability-status.json"
DEFAULT_MANIFEST = ROOT / "docs/requirements/build-capability-manifest.json"
DEFAULT_PROTOCOL_BASELINE = ROOT / "docs/protocol-baseline.yaml"
MANIFEST_SCHEMA = ROOT / "schemas/capability-build-manifest.schema.json"
_GATE_DOCUMENTS = (
    "NETVERIFY_STUDIO_PROJECT_SPEC.md",
    "docs/FEATURE_PROGRESS.md",
    "docs/VERIFICATION.md",
)
_VERDICTS = {
    "planned",
    "implemented",
    "interop-verified",
    "experimental",
    "unsupported",
}
_PROFILE_FIELDS = {
    "capability_id",
    "role",
    "target_release",
    "action_profile_id",
    "support_verdict",
    "evidence_profile",
    "result_keys",
    "code_bindings",
    "test_bindings",
    "doc_bindings",
    "ui_commands",
    "lab_opt_in",
    "warning",
}
_RESULT_KEY_FIELDS = {
    "case_id",
    "acceptance_id",
    "profile_hash",
    "build_id",
}
_BINDING_FIELDS = {"path", "sha256"}


@dataclass(frozen=True, slots=True)
class CapabilityManifestValidation:
    """Structural and optional release-gate errors for one build manifest."""

    errors: tuple[str, ...]

    @property
    def release_gate_ready(self) -> bool:
        return not self.errors


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} root must be an object")
    return value


def _safe_file(relative_path: str) -> Path:
    path = Path(relative_path)
    if path.is_absolute() or not relative_path or ".." in path.parts:
        raise ValueError(f"binding path must be a repository-relative file: {relative_path!r}")
    resolved = (ROOT / path).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError as cause:
        raise ValueError(f"binding path escapes the repository: {relative_path!r}") from cause
    if not resolved.is_file():
        raise ValueError(f"binding file does not exist: {relative_path}")
    return resolved


def _binding(relative_path: str) -> dict[str, str]:
    return {"path": relative_path, "sha256": _sha256(_safe_file(relative_path))}


def _expected_result_keys(
    ledger: dict[str, Any], capability_id: str, action_profile_id: str
) -> list[dict[str, str]]:
    cases = ledger.get("executable_cases", [])
    if not isinstance(cases, list):
        return []
    results = [
        {
            "case_id": case["case_id"],
            "acceptance_id": case["acceptance_id"],
            "profile_hash": case["profile_hash"],
            "build_id": case["build_id"],
        }
        for case in cases
        if isinstance(case, dict)
        and case.get("capability_id") == capability_id
        and case.get("action_profile_id") == action_profile_id
        and all(
            isinstance(case.get(field), str)
            for field in ("case_id", "acceptance_id", "profile_hash", "build_id")
        )
    ]
    return sorted(results, key=lambda item: item["case_id"])


def _o02_blocked_capabilities(baseline: dict[str, Any]) -> set[str]:
    records = baseline.get("records")
    if not isinstance(records, list):
        return set()
    return {
        capability_id
        for record in records
        if isinstance(record, dict)
        and (
            record.get("status") != "approved" or record.get("support_marker") != "interop-verified"
        )
        for capability_id in record.get("capability_ids", [])
        if isinstance(capability_id, str)
    }


def build_manifest(
    ledger: dict[str, Any],
    status: dict[str, Any],
    protocol_baseline: dict[str, Any],
    *,
    ledger_path: Path = DEFAULT_LEDGER,
    protocol_baseline_path: Path = DEFAULT_PROTOCOL_BASELINE,
) -> dict[str, Any]:
    """Build a deterministic manifest from the normative ledger and status declarations."""

    baseline_validation = validate_baseline(
        protocol_baseline,
        traceability_path=ledger_path,
    )
    if baseline_validation.errors:
        raise ValueError("invalid protocol baseline: " + "; ".join(baseline_validation.errors))

    if status.get("schema_version") != "1.0":
        raise ValueError("capability status schema_version must be 1.0")
    declarations = status.get("profiles")
    if not isinstance(declarations, list):
        raise ValueError("capability status profiles must be a list")
    declaration_map: dict[tuple[str, str], dict[str, Any]] = {}
    for index, declaration in enumerate(declarations):
        if not isinstance(declaration, dict):
            raise ValueError(f"capability status profiles[{index}] must be an object")
        capability_id = declaration.get("capability_id")
        action_profile_id = declaration.get("action_profile_id")
        if not isinstance(capability_id, str) or not isinstance(action_profile_id, str):
            raise ValueError(f"capability status profiles[{index}] has an invalid key")
        key = (capability_id, action_profile_id)
        if key in declaration_map:
            raise ValueError(f"duplicate capability status profile: {key}")
        declaration_map[key] = declaration

    manifest_profiles: list[dict[str, Any]] = []
    o02_blocked = _o02_blocked_capabilities(protocol_baseline)
    expected_keys: set[tuple[str, str]] = set()
    capabilities = ledger.get("capabilities")
    if not isinstance(capabilities, list):
        raise ValueError("traceability capabilities must be a list")
    for capability in capabilities:
        if not isinstance(capability, dict):
            raise ValueError("traceability capability must be an object")
        capability_id = capability["id"]
        for action_profile_id in capability["action_profiles"]:
            key = (capability_id, action_profile_id)
            expected_keys.add(key)
            declaration = declaration_map.get(key, {})
            default_verdict = (
                "unsupported"
                if capability_id in o02_blocked or "unsupported(v1)" in capability["support_policy"]
                else "planned"
            )
            verdict = declaration.get("support_verdict", default_verdict)
            if capability_id in o02_blocked and verdict != "unsupported":
                raise ValueError(
                    f"{capability_id}/{action_profile_id} is blocked by an unapproved O-02 "
                    "record and must remain unsupported"
                )
            manifest_profiles.append(
                {
                    "capability_id": capability_id,
                    "role": capability["role"],
                    "target_release": capability["target_release"],
                    "action_profile_id": action_profile_id,
                    "support_verdict": verdict,
                    "evidence_profile": (
                        _binding(declaration["evidence_profile_path"])
                        if declaration.get("evidence_profile_path")
                        else None
                    ),
                    "result_keys": _expected_result_keys(ledger, capability_id, action_profile_id),
                    "code_bindings": [_binding(path) for path in declaration.get("code_paths", [])],
                    "test_bindings": [_binding(path) for path in declaration.get("test_paths", [])],
                    "doc_bindings": [_binding(path) for path in declaration.get("doc_paths", [])],
                    "ui_commands": list(declaration.get("ui_commands", [])),
                    "lab_opt_in": declaration.get("lab_opt_in", False),
                    "warning": declaration.get("warning"),
                }
            )
    unknown = sorted(set(declaration_map) - expected_keys)
    if unknown:
        raise ValueError(f"unknown capability status profiles: {unknown}")

    ledger_relative = ledger_path.resolve().relative_to(ROOT.resolve()).as_posix()
    baseline_relative = protocol_baseline_path.resolve().relative_to(ROOT.resolve()).as_posix()
    return {
        "schema_version": "1.0",
        "schema": _binding(MANIFEST_SCHEMA.relative_to(ROOT).as_posix()),
        "traceability": _binding(ledger_relative),
        "protocol_baseline": _binding(baseline_relative),
        "build_id": f"ledger-sha256:{_sha256(ledger_path)}",
        "gate_documents": [_binding(path) for path in _GATE_DOCUMENTS],
        "capability_profiles": manifest_profiles,
    }


def write_manifest(
    output_path: Path = DEFAULT_MANIFEST,
    *,
    ledger_path: Path = DEFAULT_LEDGER,
    status_path: Path = DEFAULT_STATUS,
    protocol_baseline_path: Path = DEFAULT_PROTOCOL_BASELINE,
) -> dict[str, Any]:
    ledger = _load_object(ledger_path)
    status = _load_object(status_path)
    protocol_baseline = _load_object(protocol_baseline_path)
    manifest = build_manifest(
        ledger,
        status,
        protocol_baseline,
        ledger_path=ledger_path,
        protocol_baseline_path=protocol_baseline_path,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def _validate_binding(
    value: Any,
    *,
    label: str,
    allowed_prefixes: tuple[str, ...] | None = None,
) -> list[str]:
    if not isinstance(value, dict) or set(value) != _BINDING_FIELDS:
        return [f"{label}: binding must contain exactly path and sha256"]
    path = value.get("path")
    digest = value.get("sha256")
    if not isinstance(path, str) or not isinstance(digest, str):
        return [f"{label}: binding path and sha256 must be strings"]
    if allowed_prefixes is not None and not path.startswith(allowed_prefixes):
        return [f"{label}: path is outside the allowed binding category: {path}"]
    try:
        actual = _sha256(_safe_file(path))
    except ValueError as error:
        return [f"{label}: {error}"]
    if digest != actual:
        return [f"{label}: hash mismatch for {path}"]
    return []


def _expected_edges(ledger: dict[str, Any]) -> set[tuple[str, str, str]]:
    requirements = ledger.get("requirements", [])
    if not isinstance(requirements, list):
        return set()
    return {
        (requirement["id"], acceptance_id, requirement["capability_id"])
        for requirement in requirements
        if isinstance(requirement, dict)
        for acceptance_id in requirement.get("acceptance_ids", [])
    }


def _covered_edges(
    ledger: dict[str, Any], capability_id: str | None = None, action_profile_id: str | None = None
) -> set[tuple[str, str, str]]:
    cases = ledger.get("executable_cases", [])
    if not isinstance(cases, list):
        return set()
    return {
        (requirement_id, case["acceptance_id"], case["capability_id"])
        for case in cases
        if isinstance(case, dict)
        and case.get("executable") is True
        and (capability_id is None or case.get("capability_id") == capability_id)
        and (action_profile_id is None or case.get("action_profile_id") == action_profile_id)
        for requirement_id in case.get("verifies", [])
        if isinstance(requirement_id, str)
        and isinstance(case.get("acceptance_id"), str)
        and isinstance(case.get("capability_id"), str)
    }


def validate_manifest(
    manifest: dict[str, Any],
    ledger: dict[str, Any],
    *,
    ledger_path: Path = DEFAULT_LEDGER,
    protocol_baseline_path: Path = DEFAULT_PROTOCOL_BASELINE,
    require_release: bool = False,
) -> CapabilityManifestValidation:
    """Validate exact profile cardinality, evidence bindings, visibility, and release rules."""

    errors: list[str] = []
    expected_root = {
        "schema_version",
        "schema",
        "traceability",
        "protocol_baseline",
        "build_id",
        "gate_documents",
        "capability_profiles",
    }
    if set(manifest) != expected_root:
        errors.append("manifest root fields do not match the build-manifest contract")
    if manifest.get("schema_version") != "1.0":
        errors.append("manifest schema_version must be 1.0")

    expected_schema = _binding(MANIFEST_SCHEMA.relative_to(ROOT).as_posix())
    if manifest.get("schema") != expected_schema:
        errors.append("manifest schema binding does not match the committed schema")
    try:
        ledger_relative = ledger_path.resolve().relative_to(ROOT.resolve()).as_posix()
        expected_traceability = _binding(ledger_relative)
    except ValueError:
        expected_traceability = {}
        errors.append("traceability ledger path must remain inside the repository")
    if manifest.get("traceability") != expected_traceability:
        errors.append("manifest traceability binding does not match the committed ledger")
    try:
        baseline_relative = protocol_baseline_path.resolve().relative_to(ROOT.resolve()).as_posix()
        expected_protocol_baseline = _binding(baseline_relative)
        protocol_baseline = _load_object(protocol_baseline_path)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        expected_protocol_baseline = {}
        protocol_baseline = {}
        errors.append(f"cannot bind protocol baseline: {error}")
    if manifest.get("protocol_baseline") != expected_protocol_baseline:
        errors.append("manifest protocol baseline binding does not match O-02")
    if protocol_baseline:
        baseline_validation = validate_baseline(
            protocol_baseline,
            traceability_path=ledger_path,
        )
        errors.extend(f"protocol baseline: {error}" for error in baseline_validation.errors)
    o02_blocked = _o02_blocked_capabilities(protocol_baseline)
    expected_build_id = f"ledger-sha256:{expected_traceability.get('sha256', '')}"
    if manifest.get("build_id") != expected_build_id:
        errors.append("manifest build_id must bind the exact traceability ledger hash")

    gate_documents = manifest.get("gate_documents")
    expected_gates = [_binding(path) for path in _GATE_DOCUMENTS]
    if gate_documents != expected_gates:
        errors.append(
            "gate_documents must bind the specification, progress, and verification gates"
        )

    capabilities = ledger.get("capabilities")
    requirements = ledger.get("requirements")
    if not isinstance(capabilities, list) or not isinstance(requirements, list):
        return CapabilityManifestValidation(tuple([*errors, "ledger definitions are invalid"]))
    capability_map = {
        item["id"]: item
        for item in capabilities
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    profiles = manifest.get("capability_profiles")
    if not isinstance(profiles, list):
        return CapabilityManifestValidation(tuple([*errors, "capability_profiles must be a list"]))

    actual_keys: list[tuple[str, str]] = []
    expected_keys = [
        (capability["id"], action_profile_id)
        for capability in capabilities
        if isinstance(capability, dict)
        for action_profile_id in capability.get("action_profiles", [])
    ]
    for index, profile in enumerate(profiles):
        prefix = f"capability_profiles[{index}]"
        if not isinstance(profile, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        if set(profile) != _PROFILE_FIELDS:
            errors.append(f"{prefix}: fields do not match the profile contract")
        capability_id = profile.get("capability_id")
        action_profile_id = profile.get("action_profile_id")
        if not isinstance(capability_id, str) or not isinstance(action_profile_id, str):
            errors.append(f"{prefix}: invalid capability/action profile key")
            continue
        key = (capability_id, action_profile_id)
        actual_keys.append(key)
        prefix = f"{capability_id}/{action_profile_id}"
        capability = capability_map.get(capability_id)
        if capability is None:
            errors.append(f"{prefix}: dangling capability")
            continue
        if action_profile_id not in capability["action_profiles"]:
            errors.append(f"{prefix}: action profile is not declared by the capability")
        if profile.get("role") != capability["role"]:
            errors.append(f"{prefix}: role differs from the normative ledger")
        if profile.get("target_release") != capability["target_release"]:
            errors.append(f"{prefix}: target_release differs from the normative ledger")

        verdict = profile.get("support_verdict")
        if verdict not in _VERDICTS:
            errors.append(f"{prefix}: support_verdict is invalid")
        if "unsupported(v1)" in capability["support_policy"] and verdict != "unsupported":
            errors.append(f"{prefix}: unsupported(v1) policy must remain unsupported")
        if capability_id in o02_blocked and verdict != "unsupported":
            errors.append(f"{prefix}: unapproved O-02 capability must remain unsupported")
        lab_opt_in = profile.get("lab_opt_in")
        warning = profile.get("warning")
        if not isinstance(lab_opt_in, bool):
            errors.append(f"{prefix}: lab_opt_in must be boolean")
        if verdict == "experimental":
            if lab_opt_in is not True or not isinstance(warning, str) or not warning.strip():
                errors.append(f"{prefix}: experimental verdict requires lab opt-in and warning")
        elif lab_opt_in is not False or warning is not None:
            errors.append(
                f"{prefix}: non-experimental verdict cannot declare lab opt-in or warning"
            )

        evidence_profile = profile.get("evidence_profile")
        evidence_source_paths: set[str] = set()
        if evidence_profile is not None:
            errors.extend(
                _validate_binding(
                    evidence_profile,
                    label=f"{prefix}.evidence_profile",
                    allowed_prefixes=("tests/cases/",),
                )
            )
            if isinstance(evidence_profile, dict) and isinstance(evidence_profile.get("path"), str):
                try:
                    evidence_value = _load_object(_safe_file(evidence_profile["path"]))
                except (OSError, ValueError, json.JSONDecodeError) as error:
                    errors.append(f"{prefix}: invalid evidence profile: {error}")
                else:
                    if evidence_value.get("capability_id") != capability_id:
                        errors.append(f"{prefix}: evidence profile capability_id mismatch")
                    if evidence_value.get("action_profile_id") != action_profile_id:
                        errors.append(f"{prefix}: evidence profile action_profile_id mismatch")
                    source_bindings = evidence_value.get("source_bindings")
                    if not isinstance(source_bindings, list):
                        errors.append(f"{prefix}: evidence profile source_bindings must be a list")
                    else:
                        evidence_source_paths = {
                            binding["path"]
                            for binding in source_bindings
                            if isinstance(binding, dict) and isinstance(binding.get("path"), str)
                        }

        expected_results = _expected_result_keys(ledger, capability_id, action_profile_id)
        result_keys = profile.get("result_keys")
        if result_keys != expected_results:
            errors.append(f"{prefix}: result keys differ from executable cases")
        if isinstance(result_keys, list):
            for result_index, result in enumerate(result_keys):
                if not isinstance(result, dict) or set(result) != _RESULT_KEY_FIELDS:
                    errors.append(f"{prefix}: result_keys[{result_index}] is invalid")

        bindings_by_kind = (
            ("code_bindings", ("src/", "tools/", "schemas/")),
            ("test_bindings", ("tests/",)),
            ("doc_bindings", ("docs/", "NETVERIFY_STUDIO_PROJECT_SPEC.md")),
        )
        for field, allowed_prefixes in bindings_by_kind:
            bindings = profile.get(field)
            if not isinstance(bindings, list):
                errors.append(f"{prefix}: {field} must be a list")
                continue
            paths: list[str] = []
            for binding_index, binding in enumerate(bindings):
                errors.extend(
                    _validate_binding(
                        binding,
                        label=f"{prefix}.{field}[{binding_index}]",
                        allowed_prefixes=allowed_prefixes,
                    )
                )
                if isinstance(binding, dict) and isinstance(binding.get("path"), str):
                    paths.append(binding["path"])
            if len(paths) != len(set(paths)):
                errors.append(f"{prefix}: {field} contains duplicate paths")

        ui_commands = profile.get("ui_commands")
        if not isinstance(ui_commands, list) or any(
            not isinstance(command, str) or not command for command in ui_commands
        ):
            errors.append(f"{prefix}: ui_commands must be a string list")
        elif len(ui_commands) != len(set(ui_commands)):
            errors.append(f"{prefix}: ui_commands contains duplicates")
        elif ui_commands and verdict not in {"implemented", "interop-verified"}:
            errors.append(f"{prefix}: unimplemented capability cannot expose UI commands")

        if verdict in {"implemented", "interop-verified"}:
            if evidence_profile is None:
                errors.append(f"{prefix}: {verdict} verdict requires evidence_profile")
            for field in ("code_bindings", "test_bindings", "doc_bindings"):
                if not profile.get(field):
                    errors.append(f"{prefix}: {verdict} verdict requires {field}")
            declared_code_test_paths = {
                binding["path"]
                for field in ("code_bindings", "test_bindings")
                for binding in profile.get(field, [])
                if isinstance(binding, dict) and isinstance(binding.get("path"), str)
            }
            missing_profile_bindings = declared_code_test_paths - evidence_source_paths
            if missing_profile_bindings:
                errors.append(
                    f"{prefix}: evidence profile does not bind code/test paths: "
                    f"{sorted(missing_profile_bindings)}"
                )
            expected_owned = {edge for edge in _expected_edges(ledger) if edge[2] == capability_id}
            covered_owned = _covered_edges(ledger, capability_id, action_profile_id)
            missing_owned = expected_owned - covered_owned
            if missing_owned:
                errors.append(
                    f"{prefix}: {verdict} verdict is missing {len(missing_owned)} owned edges"
                )

    if len(actual_keys) != len(set(actual_keys)):
        errors.append("capability_profiles contains duplicate capability/action-profile keys")
    if actual_keys != expected_keys:
        errors.append("capability_profiles must exactly match ledger action-profile order and set")

    if require_release:
        uncovered = _expected_edges(ledger) - _covered_edges(ledger)
        if uncovered:
            errors.append(f"release case coverage is missing {len(uncovered)} edges")
        profile_map = {
            (profile.get("capability_id"), profile.get("action_profile_id")): profile
            for profile in profiles
            if isinstance(profile, dict)
        }
        for capability in capabilities:
            if capability.get("priority") == "MUST" and capability.get("target_release") == "V1.0":
                for action_profile_id in capability.get("action_profiles", []):
                    profile = profile_map.get((capability["id"], action_profile_id), {})
                    if profile.get("support_verdict") not in {
                        "implemented",
                        "interop-verified",
                    }:
                        errors.append(
                            f"{capability['id']}/{action_profile_id}: V1 MUST capability "
                            "is not implemented"
                        )

    return CapabilityManifestValidation(tuple(errors))


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    return _load_object(path)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    generate = subparsers.add_parser("generate")
    generate.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    generate.add_argument("--status", type=Path, default=DEFAULT_STATUS)
    generate.add_argument("--protocol-baseline", type=Path, default=DEFAULT_PROTOCOL_BASELINE)
    generate.add_argument("--output", type=Path, default=DEFAULT_MANIFEST)
    check = subparsers.add_parser("check")
    check.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    check.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    check.add_argument("--protocol-baseline", type=Path, default=DEFAULT_PROTOCOL_BASELINE)
    check.add_argument("--release-gate", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "generate":
            manifest = write_manifest(
                args.output,
                ledger_path=args.ledger,
                status_path=args.status,
                protocol_baseline_path=args.protocol_baseline,
            )
            print(
                "Generated build capability manifest: "
                f"{len(manifest['capability_profiles'])} action profiles"
            )
            return 0
        ledger = _load_object(args.ledger)
        manifest = load_manifest(args.manifest)
        validation = validate_manifest(
            manifest,
            ledger,
            ledger_path=args.ledger,
            protocol_baseline_path=args.protocol_baseline,
            require_release=args.release_gate,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: cannot process build capability manifest: {error}", file=sys.stderr)
        return 1
    if validation.errors:
        for error in validation.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "Build capability manifest OK: "
        f"{len(manifest['capability_profiles'])} independent action-profile verdicts"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
