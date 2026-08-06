"""Hash-bound Scenario approval context evaluated before execution."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from netverify.domain import SafetyClass

_HASH_CHARACTERS = frozenset("0123456789abcdef")
_APPROVAL_REQUIRED_CLASSES = frozenset(
    safety_class for safety_class in SafetyClass if safety_class is not SafetyClass.READ_ONLY
)


class ScenarioApprovalError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ScenarioApprovalContext:
    scenario_hash: str
    parameter_hash: str
    inventory_hash: str
    policy_hash: str
    fixture_hash: str
    safety_classes: frozenset[SafetyClass]

    def __post_init__(self) -> None:
        for label, value in (
            ("scenario_hash", self.scenario_hash),
            ("parameter_hash", self.parameter_hash),
            ("inventory_hash", self.inventory_hash),
            ("policy_hash", self.policy_hash),
            ("fixture_hash", self.fixture_hash),
        ):
            _require_hash(value, label)
        if not isinstance(self.safety_classes, frozenset) or any(
            not isinstance(item, SafetyClass) for item in self.safety_classes
        ):
            raise ScenarioApprovalError(
                "SCENARIO_APPROVAL_CONTEXT_INVALID",
                "safety_classes must be a frozenset of SafetyClass",
            )


@dataclass(frozen=True, slots=True)
class ScenarioApproval:
    binding_hash: str
    approver: str
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        _require_hash(self.binding_hash, "binding_hash")
        if (
            not isinstance(self.approver, str)
            or not self.approver
            or self.approver != self.approver.strip()
        ):
            raise ScenarioApprovalError(
                "SCENARIO_APPROVAL_INVALID",
                "approver is required",
            )
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.issued_at_ns < 0
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ScenarioApprovalError(
                "SCENARIO_APPROVAL_INVALID",
                "approval validity window is invalid",
            )


def scenario_requires_approval(safety_classes: frozenset[SafetyClass]) -> bool:
    if not isinstance(safety_classes, frozenset) or any(
        not isinstance(item, SafetyClass) for item in safety_classes
    ):
        raise TypeError("safety_classes must be a frozenset of SafetyClass")
    return bool(safety_classes & _APPROVAL_REQUIRED_CLASSES)


def calculate_scenario_approval_context_hash(context: ScenarioApprovalContext) -> str:
    if not isinstance(context, ScenarioApprovalContext):
        raise TypeError("context must be ScenarioApprovalContext")
    payload = {
        "fixture_hash": context.fixture_hash,
        "inventory_hash": context.inventory_hash,
        "parameter_hash": context.parameter_hash,
        "policy_hash": context.policy_hash,
        "safety_classes": sorted(item.value for item in context.safety_classes),
        "scenario_hash": context.scenario_hash,
        "schema": "netverify.scenario-approval-context/v1",
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def issue_scenario_approval(
    context: ScenarioApprovalContext,
    *,
    approver: str,
    issued_at_ns: int,
    expires_at_ns: int,
) -> ScenarioApproval:
    return ScenarioApproval(
        binding_hash=calculate_scenario_approval_context_hash(context),
        approver=approver,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
    )


def validate_scenario_approval(
    context: ScenarioApprovalContext,
    approval: ScenarioApproval | None,
    *,
    now_ns: int,
) -> str:
    if not isinstance(context, ScenarioApprovalContext):
        raise TypeError("context must be ScenarioApprovalContext")
    if approval is None:
        raise ScenarioApprovalError(
            "SCENARIO_APPROVAL_REQUIRED",
            "a hash-bound Scenario approval is required",
        )
    if not isinstance(approval, ScenarioApproval):
        raise TypeError("approval must be ScenarioApproval or None")
    if isinstance(now_ns, bool) or not isinstance(now_ns, int) or now_ns < 0:
        raise ValueError("now_ns must be a non-negative integer")
    if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
        raise ScenarioApprovalError(
            "SCENARIO_APPROVAL_EXPIRED",
            "Scenario approval is not current",
        )
    expected = calculate_scenario_approval_context_hash(context)
    if approval.binding_hash != expected:
        raise ScenarioApprovalError(
            "SCENARIO_APPROVAL_CONTEXT_CHANGED",
            "Scenario, parameter, inventory, policy, fixture, or safety context changed",
        )
    return expected


def _require_hash(value: str, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARACTERS for character in value)
    ):
        raise ScenarioApprovalError(
            "SCENARIO_APPROVAL_CONTEXT_INVALID",
            f"{label} must be a lowercase SHA-256 digest",
        )
