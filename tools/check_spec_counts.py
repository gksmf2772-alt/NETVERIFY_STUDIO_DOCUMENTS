"""Verify the normative requirement/capability/acceptance inventory."""

from __future__ import annotations

import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "NETVERIFY_STUDIO_PROJECT_SPEC.md"

_FR_PATTERN = re.compile(
    r"^\| (?P<id>FR-[A-Z]+-\d{3}) \| "
    r"(?P<priority>MUST|SHOULD|COULD) \| "
    r"(?P<target>E1-PROTOTYPE|V0\.5-INTERNAL|V1\.0|POST-V1) \|",
    re.MULTILINE,
)
_CAPABILITY_PATTERN = re.compile(
    r"^\| `(?P<id>CAP\.[A-Z0-9_.]+)` \| [^|\r\n]+ \| "
    r"(?P<priority>MUST|SHOULD|COULD) \| "
    r"(?P<target>E1-PROTOTYPE|V0\.5-INTERNAL|V1\.0|POST-V1) \|",
    re.MULTILINE,
)
_AC_PATTERN = re.compile(r"^### (?P<id>AC-[A-Z]+-\d{3})(?:\s|$)", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class Inventory:
    requirement_ids: tuple[str, ...]
    capability_ids: tuple[str, ...]
    acceptance_ids: tuple[str, ...]
    requirement_priorities: Counter[str]
    requirement_targets: Counter[str]
    capability_priorities: Counter[str]
    capability_targets: Counter[str]


EXPECTED = {
    "requirements": 257,
    "capabilities": 95,
    "acceptances": 59,
    "requirement_priorities": Counter({"MUST": 222, "SHOULD": 9, "COULD": 26}),
    "requirement_targets": Counter(
        {
            "E1-PROTOTYPE": 21,
            "V0.5-INTERNAL": 50,
            "V1.0": 160,
            "POST-V1": 26,
        }
    ),
    "capability_priorities": Counter({"MUST": 75, "SHOULD": 9, "COULD": 11}),
    "capability_targets": Counter(
        {
            "E1-PROTOTYPE": 11,
            "V0.5-INTERNAL": 22,
            "V1.0": 51,
            "POST-V1": 11,
        }
    ),
}


def scan_spec(path: Path = DEFAULT_SPEC) -> Inventory:
    text = path.read_text(encoding="utf-8")
    requirements = list(_FR_PATTERN.finditer(text))
    capabilities = list(_CAPABILITY_PATTERN.finditer(text))
    acceptances = list(_AC_PATTERN.finditer(text))
    return Inventory(
        requirement_ids=tuple(match["id"] for match in requirements),
        capability_ids=tuple(match["id"] for match in capabilities),
        acceptance_ids=tuple(match["id"] for match in acceptances),
        requirement_priorities=Counter(match["priority"] for match in requirements),
        requirement_targets=Counter(match["target"] for match in requirements),
        capability_priorities=Counter(match["priority"] for match in capabilities),
        capability_targets=Counter(match["target"] for match in capabilities),
    )


def validate_inventory(inventory: Inventory) -> list[str]:
    errors: list[str] = []
    for label, identifiers in (
        ("FR", inventory.requirement_ids),
        ("Capability", inventory.capability_ids),
        ("AC", inventory.acceptance_ids),
    ):
        duplicates = sorted(
            identifier for identifier, count in Counter(identifiers).items() if count > 1
        )
        if duplicates:
            errors.append(f"{label} duplicate definitions: {', '.join(duplicates)}")

    actual_scalars = {
        "requirements": len(inventory.requirement_ids),
        "capabilities": len(inventory.capability_ids),
        "acceptances": len(inventory.acceptance_ids),
    }
    for key, actual in actual_scalars.items():
        if actual != EXPECTED[key]:
            errors.append(f"{key}: expected {EXPECTED[key]}, found {actual}")

    actual_distributions = {
        "requirement_priorities": inventory.requirement_priorities,
        "requirement_targets": inventory.requirement_targets,
        "capability_priorities": inventory.capability_priorities,
        "capability_targets": inventory.capability_targets,
    }
    for key, actual in actual_distributions.items():
        if actual != EXPECTED[key]:
            errors.append(f"{key}: expected {EXPECTED[key]}, found {actual}")
    return errors


def validate_spec(path: Path = DEFAULT_SPEC) -> tuple[Inventory, list[str]]:
    """Validate both definition rows and the human-readable baseline summary."""

    inventory = scan_spec(path)
    errors = validate_inventory(inventory)
    text = path.read_text(encoding="utf-8")
    expected_fragments = (
        (
            f"기능 요구사항 {len(inventory.requirement_ids)}개, "
            f"capability {len(inventory.capability_ids)}개, "
            f"acceptance criteria {len(inventory.acceptance_ids)}개"
        ),
        (
            "FR priority 분포는 "
            f"MUST {inventory.requirement_priorities['MUST']}개, "
            f"SHOULD {inventory.requirement_priorities['SHOULD']}개, "
            f"COULD {inventory.requirement_priorities['COULD']}개"
        ),
        (
            "FR target_release 분포는 "
            f"E1-PROTOTYPE {inventory.requirement_targets['E1-PROTOTYPE']}개, "
            f"V0.5-INTERNAL {inventory.requirement_targets['V0.5-INTERNAL']}개, "
            f"V1.0 {inventory.requirement_targets['V1.0']}개, "
            f"POST-V1 {inventory.requirement_targets['POST-V1']}개"
        ),
        (
            "Capability priority 분포는 "
            f"MUST {inventory.capability_priorities['MUST']}개, "
            f"SHOULD {inventory.capability_priorities['SHOULD']}개, "
            f"COULD {inventory.capability_priorities['COULD']}개"
        ),
        (
            "capability target_release 분포는 "
            f"E1-PROTOTYPE {inventory.capability_targets['E1-PROTOTYPE']}개, "
            f"V0.5-INTERNAL {inventory.capability_targets['V0.5-INTERNAL']}개, "
            f"V1.0 {inventory.capability_targets['V1.0']}개, "
            f"POST-V1 {inventory.capability_targets['POST-V1']}개"
        ),
    )
    for fragment in expected_fragments:
        if fragment not in text:
            errors.append(f"baseline summary does not contain: {fragment}")
    return inventory, errors


def main() -> int:
    inventory, errors = validate_spec()
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "Spec inventory OK: "
        f"{len(inventory.requirement_ids)} FR, "
        f"{len(inventory.capability_ids)} capabilities, "
        f"{len(inventory.acceptance_ids)} AC"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
