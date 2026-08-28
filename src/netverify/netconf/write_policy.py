"""Safety preflight for NETCONF configuration writes.

This module deliberately does not open a socket or construct arbitrary XML.
It produces a semantic execution plan only after every V1 safety gate passes.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from netverify.domain import SafetyClass

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_MIN_CONFIRMED_TIMEOUT_SECONDS = 30
_MAX_CONFIRMED_TIMEOUT_SECONDS = 600


class NetconfWritePath(str, Enum):
    """The only write path exposed by the V1 public API."""

    CANDIDATE_CONFIRMED = "candidate.confirmed"


@dataclass(frozen=True, slots=True)
class NetconfCapabilities:
    """Server capabilities relevant to write safety."""

    candidate: bool
    confirmed_commit: bool
    cancel_commit: bool
    validate: bool = False
    rollback_on_error: bool = False
    writable_running: bool = False

    def __post_init__(self) -> None:
        if any(
            not isinstance(value, bool)
            for value in (
                self.candidate,
                self.confirmed_commit,
                self.cancel_commit,
                self.validate,
                self.rollback_on_error,
                self.writable_running,
            )
        ):
            raise TypeError("NETCONF capability flags must be booleans")


@dataclass(frozen=True, slots=True)
class NetconfWriteRequest:
    """Inputs bound into the immutable write preflight context."""

    path: NetconfWritePath
    target_device_id: str
    target_allowed: bool
    lab_opt_in: bool
    schema_hash: str | None
    fixture_hash: str | None
    before_snapshot_hash: str | None
    scenario_hash: str | None
    parameter_hash: str | None
    inventory_hash: str | None
    policy_hash: str | None
    approval_binding_hash: str | None
    approval_expires_at: datetime | None
    confirmed_timeout_seconds: int
    lock_candidate: bool = True


@dataclass(frozen=True, slots=True)
class PreflightIssue:
    """A stable machine-readable rejection reason."""

    code: str
    message: str


@dataclass(frozen=True, slots=True)
class NetconfWritePlan:
    """A semantic plan consumed later by the NETCONF worker."""

    path: NetconfWritePath
    target_device_id: str
    capabilities: NetconfCapabilities
    safety_classes: frozenset[SafetyClass]
    operation_sequence: tuple[str, ...]
    failure_cleanup_sequence: tuple[str, ...]
    confirmed_timeout_seconds: int
    execution_context_hash: str
    persist_id: str
    schema_hash: str
    fixture_hash: str
    before_snapshot_hash: str
    scenario_hash: str
    parameter_hash: str
    inventory_hash: str
    policy_hash: str
    approval_expires_at: datetime
    required_evidence: tuple[str, ...]
    lock_candidate: bool = True


class NetconfWriteRejected(ValueError):
    """Raised when write preflight must block before any wire action."""

    def __init__(self, issues: tuple[PreflightIssue, ...]) -> None:
        if not issues:
            raise ValueError("NetconfWriteRejected requires at least one issue")
        self.issues = issues
        super().__init__(", ".join(issue.code for issue in issues))


def _is_sha256(value: str | None) -> bool:
    return bool(value and _SHA256_PATTERN.fullmatch(value))


def _is_aware(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() is not None


def _hash_write_context(payload: dict[str, object]) -> str:
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def calculate_write_context_hash(request: NetconfWriteRequest) -> str:
    """Bind approval to every write input controlled by the current slice."""

    return _hash_write_context(
        {
            "before_snapshot_hash": request.before_snapshot_hash,
            "confirmed_timeout_seconds": request.confirmed_timeout_seconds,
            "fixture_hash": request.fixture_hash,
            "inventory_hash": request.inventory_hash,
            "lock_candidate": request.lock_candidate,
            "parameter_hash": request.parameter_hash,
            "path": request.path.value,
            "policy_hash": request.policy_hash,
            "scenario_hash": request.scenario_hash,
            "schema_hash": request.schema_hash,
            "target_device_id": request.target_device_id,
        }
    )


def calculate_write_plan_context_hash(plan: NetconfWritePlan) -> str:
    """Recompute the approval context retained by an immutable execution plan."""

    return _hash_write_context(
        {
            "before_snapshot_hash": plan.before_snapshot_hash,
            "confirmed_timeout_seconds": plan.confirmed_timeout_seconds,
            "fixture_hash": plan.fixture_hash,
            "inventory_hash": plan.inventory_hash,
            "lock_candidate": plan.lock_candidate,
            "parameter_hash": plan.parameter_hash,
            "path": plan.path.value,
            "policy_hash": plan.policy_hash,
            "scenario_hash": plan.scenario_hash,
            "schema_hash": plan.schema_hash,
            "target_device_id": plan.target_device_id,
        }
    )


def build_write_plan(
    request: NetconfWriteRequest,
    capabilities: NetconfCapabilities,
    *,
    now: datetime,
) -> NetconfWritePlan:
    """Return the only V1 NETCONF write plan or reject before wire I/O.

    ``now`` is injected so expiry behavior is deterministic and testable.
    Candidate regular-commit and writable-running remain POST-V1 because they
    require an independent Recovery Watchdog failure domain.
    """

    issues: list[PreflightIssue] = []

    if request.path is not NetconfWritePath.CANDIDATE_CONFIRMED:
        issues.append(
            PreflightIssue(
                "NETCONF_WRITE_PATH_POST_V1",
                "V1 only permits candidate confirmed-commit writes.",
            )
        )

    if not request.target_device_id.strip():
        issues.append(PreflightIssue("NETCONF_TARGET_REQUIRED", "A target device is required."))
    if not isinstance(request.lock_candidate, bool):
        issues.append(
            PreflightIssue(
                "NETCONF_WRITE_LOCK_MODE_INVALID",
                "Candidate lock mode must be an exact boolean.",
            )
        )
    if not request.target_allowed:
        issues.append(
            PreflightIssue(
                "NETCONF_TARGET_NOT_ALLOWED",
                "The target device is outside the approved Lab allowlist.",
            )
        )
    if not request.lab_opt_in:
        issues.append(
            PreflightIssue(
                "NETCONF_LAB_OPT_IN_REQUIRED",
                "NETCONF configuration writes require an explicit Lab opt-in.",
            )
        )

    for field_name, value, code in (
        ("schema", request.schema_hash, "NETCONF_SCHEMA_HASH_INVALID"),
        ("fixture", request.fixture_hash, "NETCONF_FIXTURE_HASH_INVALID"),
        ("before snapshot", request.before_snapshot_hash, "NETCONF_BEFORE_HASH_INVALID"),
        ("scenario", request.scenario_hash, "NETCONF_SCENARIO_HASH_INVALID"),
        ("parameters", request.parameter_hash, "NETCONF_PARAMETER_HASH_INVALID"),
        ("inventory", request.inventory_hash, "NETCONF_INVENTORY_HASH_INVALID"),
        ("policy", request.policy_hash, "NETCONF_POLICY_HASH_INVALID"),
    ):
        if not _is_sha256(value):
            issues.append(
                PreflightIssue(code, f"The {field_name} must be a lowercase SHA-256 digest.")
            )

    execution_context_hash = calculate_write_context_hash(request)
    if not _is_sha256(request.approval_binding_hash):
        issues.append(
            PreflightIssue(
                "NETCONF_APPROVAL_HASH_INVALID",
                "A valid approval binding hash is required.",
            )
        )
    elif request.approval_binding_hash != execution_context_hash:
        issues.append(
            PreflightIssue(
                "NETCONF_APPROVAL_CONTEXT_CHANGED",
                "The approval does not match the current execution context.",
            )
        )

    if not _is_aware(now):
        issues.append(
            PreflightIssue(
                "NETCONF_CLOCK_CONTEXT_INVALID",
                "Preflight time must include a timezone.",
            )
        )
    if request.approval_expires_at is None or not _is_aware(request.approval_expires_at):
        issues.append(
            PreflightIssue(
                "NETCONF_APPROVAL_EXPIRY_INVALID",
                "Approval expiry must include a timezone.",
            )
        )
    elif _is_aware(now) and request.approval_expires_at <= now:
        issues.append(PreflightIssue("NETCONF_APPROVAL_EXPIRED", "The write approval has expired."))

    if not capabilities.candidate:
        issues.append(
            PreflightIssue(
                "NETCONF_CANDIDATE_NOT_SUPPORTED",
                "The server does not advertise the candidate datastore.",
            )
        )
    if not capabilities.confirmed_commit:
        issues.append(
            PreflightIssue(
                "NETCONF_CONFIRMED_COMMIT_NOT_SUPPORTED",
                "The server does not advertise confirmed-commit.",
            )
        )
    if not capabilities.cancel_commit:
        issues.append(
            PreflightIssue(
                "NETCONF_CANCEL_COMMIT_NOT_SUPPORTED",
                "The server cannot provide the required cancel-commit path.",
            )
        )

    if not (
        _MIN_CONFIRMED_TIMEOUT_SECONDS
        <= request.confirmed_timeout_seconds
        <= _MAX_CONFIRMED_TIMEOUT_SECONDS
    ):
        issues.append(
            PreflightIssue(
                "NETCONF_CONFIRMED_TIMEOUT_OUT_OF_RANGE",
                "Confirmed timeout must be between 30 and 600 seconds.",
            )
        )

    if issues:
        raise NetconfWriteRejected(tuple(issues))

    assert request.schema_hash is not None
    assert request.fixture_hash is not None
    assert request.before_snapshot_hash is not None
    assert request.scenario_hash is not None
    assert request.parameter_hash is not None
    assert request.inventory_hash is not None
    assert request.policy_hash is not None
    assert request.approval_expires_at is not None
    operations = []
    if request.lock_candidate:
        operations.append("lock(candidate)")
    operations.append("edit-config(candidate)")
    if capabilities.validate:
        operations.append("validate(candidate)")
    operations.extend(
        (
            "confirmed-commit",
            "post-check(candidate)",
            "confirm-commit",
        )
    )
    if request.lock_candidate:
        operations.append("unlock(candidate)")

    cleanup = ["cancel-commit(if-active)"]
    if request.lock_candidate:
        cleanup.extend(("discard-changes(candidate)", "unlock(candidate)"))

    return NetconfWritePlan(
        path=request.path,
        target_device_id=request.target_device_id,
        capabilities=capabilities,
        safety_classes=frozenset({SafetyClass.CONFIGURATION_CHANGE}),
        operation_sequence=tuple(operations),
        failure_cleanup_sequence=tuple(cleanup),
        confirmed_timeout_seconds=request.confirmed_timeout_seconds,
        execution_context_hash=execution_context_hash,
        persist_id=f"netverify-{execution_context_hash[:32]}",
        schema_hash=request.schema_hash,
        fixture_hash=request.fixture_hash,
        before_snapshot_hash=request.before_snapshot_hash,
        scenario_hash=request.scenario_hash,
        parameter_hash=request.parameter_hash,
        inventory_hash=request.inventory_hash,
        policy_hash=request.policy_hash,
        approval_expires_at=request.approval_expires_at,
        required_evidence=(
            "server-capabilities",
            "schema-hash",
            "fixture-hash",
            "before-snapshot-hash",
            "approval-binding-hash",
            "confirmed-timeout",
            "rpc-transcript",
            "post-check",
            "timeout-rollback-check",
            "unlock-result" if request.lock_candidate else "global-shared-risk-approval",
        ),
        lock_candidate=request.lock_candidate,
    )
