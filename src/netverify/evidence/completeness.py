"""Deterministic evidence completeness profile and terminal verdict oracle."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from netverify.domain import RunState
from netverify.evidence.counter_profile import StageRequirement


class CompletenessError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class EvidenceKind(StrEnum):
    EVIDENCE = "evidence"
    COUNTER = "counter"
    CLOCK = "clock"
    RAW_LINKAGE = "raw_linkage"
    SEGMENT_HASH = "segment_hash"


class EvidenceStatus(StrEnum):
    KNOWN = "known"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class CompletenessImpact(StrEnum):
    NONE = "none"
    BLOCKER = "blocker"
    WARNING = "warning"
    EXCLUDED = "excluded"


_TERMINAL_STATES = frozenset(
    {
        RunState.PASSED,
        RunState.FAILED,
        RunState.INCONCLUSIVE,
        RunState.ERROR,
        RunState.CANCELLED,
        RunState.ABORTED,
        RunState.ABORTED_ENGINE_CRASH,
    }
)


@dataclass(frozen=True, slots=True)
class CompletenessReason:
    code: str
    message: str

    def __post_init__(self) -> None:
        _required_text(self.code, "reason.code")
        _required_text(self.message, "reason.message")


@dataclass(frozen=True, slots=True)
class EvidenceProfileItem:
    evidence_id: str
    kind: EvidenceKind
    requirement: StageRequirement
    not_applicable_reason: CompletenessReason | None = None

    def __post_init__(self) -> None:
        _required_text(self.evidence_id, "evidence_id")
        if not isinstance(self.kind, EvidenceKind):
            raise TypeError("kind must be EvidenceKind")
        if not isinstance(self.requirement, StageRequirement):
            raise TypeError("requirement must be StageRequirement")
        if self.requirement is StageRequirement.NOT_APPLICABLE:
            if not isinstance(self.not_applicable_reason, CompletenessReason):
                raise CompletenessError(
                    "COMPLETENESS_PROFILE_INVALID",
                    "not-applicable profile items require a structured reason",
                )
        elif self.not_applicable_reason is not None:
            raise CompletenessError(
                "COMPLETENESS_PROFILE_INVALID",
                "required and optional profile items cannot carry a not-applicable reason",
            )


@dataclass(frozen=True, slots=True)
class EvidenceCompletenessProfile:
    profile_id: str
    items: tuple[EvidenceProfileItem, ...]

    def __post_init__(self) -> None:
        _required_text(self.profile_id, "profile_id")
        if (
            not isinstance(self.items, tuple)
            or not self.items
            or any(not isinstance(item, EvidenceProfileItem) for item in self.items)
        ):
            raise CompletenessError(
                "COMPLETENESS_PROFILE_INVALID",
                "profile items must be a non-empty typed tuple",
            )
        identities = tuple((item.kind.value, item.evidence_id) for item in self.items)
        if identities != tuple(sorted(identities)) or len(set(identities)) != len(identities):
            raise CompletenessError(
                "COMPLETENESS_PROFILE_INVALID",
                "profile item identities must be sorted and unique",
            )

    @property
    def sha256(self) -> str:
        return hashlib.sha256(_canonical_json(_profile_body_to_payload(self)).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class EvidenceObservation:
    evidence_id: str
    kind: EvidenceKind
    status: EvidenceStatus
    evidence_sha256: str | None
    reason: CompletenessReason | None

    def __post_init__(self) -> None:
        _required_text(self.evidence_id, "evidence_id")
        if not isinstance(self.kind, EvidenceKind):
            raise TypeError("kind must be EvidenceKind")
        if not isinstance(self.status, EvidenceStatus):
            raise TypeError("status must be EvidenceStatus")
        if self.status is EvidenceStatus.KNOWN:
            _sha256(self.evidence_sha256, "evidence_sha256")
            if self.reason is not None:
                raise CompletenessError(
                    "COMPLETENESS_OBSERVATION_INVALID",
                    "known observations require a hash and null reason",
                )
        elif self.evidence_sha256 is not None or not isinstance(self.reason, CompletenessReason):
            raise CompletenessError(
                "COMPLETENESS_OBSERVATION_INVALID",
                "unknown and not-applicable observations require null hash and a reason",
            )


@dataclass(frozen=True, slots=True)
class CompletenessEntry:
    evidence_id: str
    kind: EvidenceKind
    requirement: StageRequirement
    status: EvidenceStatus
    evidence_sha256: str | None
    reason: CompletenessReason | None
    impact: CompletenessImpact

    def __post_init__(self) -> None:
        observation = EvidenceObservation(
            evidence_id=self.evidence_id,
            kind=self.kind,
            status=self.status,
            evidence_sha256=self.evidence_sha256,
            reason=self.reason,
        )
        del observation
        if not isinstance(self.requirement, StageRequirement):
            raise TypeError("requirement must be StageRequirement")
        if not isinstance(self.impact, CompletenessImpact):
            raise TypeError("impact must be CompletenessImpact")
        expected_impact = _expected_impact(self.requirement, self.status)
        if self.impact is not expected_impact:
            raise CompletenessError(
                "COMPLETENESS_ENTRY_INVALID",
                "entry impact does not match requirement and status",
            )


@dataclass(frozen=True, slots=True)
class CompletenessVerdict:
    profile: EvidenceCompletenessProfile
    base_state: RunState
    final_state: RunState
    entries: tuple[CompletenessEntry, ...]
    required_total: int
    required_known: int
    required_unknown: int
    optional_unknown: int
    not_applicable_total: int

    def __post_init__(self) -> None:
        if not isinstance(self.profile, EvidenceCompletenessProfile):
            raise TypeError("profile must be EvidenceCompletenessProfile")
        if self.base_state not in _TERMINAL_STATES or self.final_state not in _TERMINAL_STATES:
            raise CompletenessError(
                "COMPLETENESS_STATE_INVALID",
                "base and final state must be terminal Run states",
            )
        if (
            not isinstance(self.entries, tuple)
            or any(not isinstance(entry, CompletenessEntry) for entry in self.entries)
            or len(self.entries) != len(self.profile.items)
        ):
            raise CompletenessError(
                "COMPLETENESS_VERDICT_INVALID",
                "verdict must have exactly one entry per profile item",
            )
        expected_identities = tuple(
            (item.kind, item.evidence_id, item.requirement) for item in self.profile.items
        )
        actual_identities = tuple(
            (entry.kind, entry.evidence_id, entry.requirement) for entry in self.entries
        )
        if actual_identities != expected_identities:
            raise CompletenessError(
                "COMPLETENESS_VERDICT_INVALID",
                "verdict entries must preserve exact profile order and requirements",
            )
        counts = _entry_counts(self.entries)
        supplied_counts = (
            self.required_total,
            self.required_known,
            self.required_unknown,
            self.optional_unknown,
            self.not_applicable_total,
        )
        if supplied_counts != counts:
            raise CompletenessError(
                "COMPLETENESS_VERDICT_INVALID",
                "verdict counts do not match entries",
            )
        expected_final = (
            RunState.INCONCLUSIVE
            if self.base_state is RunState.PASSED and self.required_unknown
            else self.base_state
        )
        if self.final_state is not expected_final:
            raise CompletenessError(
                "COMPLETENESS_VERDICT_INVALID",
                "final state does not match completeness downgrade policy",
            )

    @property
    def required_complete(self) -> bool:
        return self.required_unknown == 0


def evaluate_completeness(
    profile: EvidenceCompletenessProfile,
    observations: Sequence[EvidenceObservation],
    *,
    base_state: RunState,
) -> CompletenessVerdict:
    if not isinstance(profile, EvidenceCompletenessProfile):
        raise TypeError("profile must be EvidenceCompletenessProfile")
    if base_state not in _TERMINAL_STATES:
        raise CompletenessError(
            "COMPLETENESS_STATE_INVALID", "base_state must be a terminal Run state"
        )
    if isinstance(observations, str | bytes) or not isinstance(observations, Sequence):
        raise TypeError("observations must be a sequence")
    by_identity: dict[tuple[EvidenceKind, str], EvidenceObservation] = {}
    profile_by_identity = {(item.kind, item.evidence_id): item for item in profile.items}
    for observation in observations:
        if not isinstance(observation, EvidenceObservation):
            raise TypeError("observations must contain EvidenceObservation")
        identity = (observation.kind, observation.evidence_id)
        if identity not in profile_by_identity:
            raise CompletenessError(
                "COMPLETENESS_OBSERVATION_UNKNOWN",
                "observation is not declared by the evidence profile",
            )
        if identity in by_identity:
            raise CompletenessError(
                "COMPLETENESS_OBSERVATION_DUPLICATE",
                "observation identities must be unique",
            )
        by_identity[identity] = observation

    entries: list[CompletenessEntry] = []
    for item in profile.items:
        observation = by_identity.get((item.kind, item.evidence_id))
        if observation is None:
            if item.requirement is StageRequirement.NOT_APPLICABLE:
                status = EvidenceStatus.NOT_APPLICABLE
                reason = item.not_applicable_reason
            else:
                status = EvidenceStatus.UNKNOWN
                reason = CompletenessReason(
                    code="EVIDENCE_MISSING",
                    message="profile-declared evidence was not observed",
                )
            evidence_sha256 = None
        else:
            status = observation.status
            reason = observation.reason
            evidence_sha256 = observation.evidence_sha256
        _validate_requirement_status(item.requirement, status)
        entries.append(
            CompletenessEntry(
                evidence_id=item.evidence_id,
                kind=item.kind,
                requirement=item.requirement,
                status=status,
                evidence_sha256=evidence_sha256,
                reason=reason,
                impact=_expected_impact(item.requirement, status),
            )
        )

    entry_tuple = tuple(entries)
    counts = _entry_counts(entry_tuple)
    required_unknown = counts[2]
    final_state = (
        RunState.INCONCLUSIVE if base_state is RunState.PASSED and required_unknown else base_state
    )
    return CompletenessVerdict(
        profile=profile,
        base_state=base_state,
        final_state=final_state,
        entries=entry_tuple,
        required_total=counts[0],
        required_known=counts[1],
        required_unknown=required_unknown,
        optional_unknown=counts[3],
        not_applicable_total=counts[4],
    )


def completeness_verdict_to_payload(verdict: CompletenessVerdict) -> dict[str, object]:
    if not isinstance(verdict, CompletenessVerdict):
        raise TypeError("verdict must be CompletenessVerdict")
    return {
        "base_state": verdict.base_state.value,
        "counts": {
            "not_applicable_total": verdict.not_applicable_total,
            "optional_unknown": verdict.optional_unknown,
            "required_known": verdict.required_known,
            "required_total": verdict.required_total,
            "required_unknown": verdict.required_unknown,
        },
        "entries": [_entry_to_payload(entry) for entry in verdict.entries],
        "final_state": verdict.final_state.value,
        "profile": {
            **_profile_body_to_payload(verdict.profile),
            "sha256": verdict.profile.sha256,
        },
        "required_complete": verdict.required_complete,
        "schema_version": "evidence-completeness-verdict/v1",
    }


def completeness_verdict_from_payload(payload: object) -> CompletenessVerdict:
    root = _mapping(
        payload,
        {
            "base_state",
            "counts",
            "entries",
            "final_state",
            "profile",
            "required_complete",
            "schema_version",
        },
        "verdict",
    )
    if root["schema_version"] != "evidence-completeness-verdict/v1":
        raise CompletenessError(
            "COMPLETENESS_PAYLOAD_INVALID", "unsupported completeness schema version"
        )
    profile_payload = _mapping(root["profile"], {"items", "profile_id", "sha256"}, "profile")
    profile = EvidenceCompletenessProfile(
        profile_id=profile_payload["profile_id"],
        items=tuple(
            _profile_item_from_payload(item)
            for item in _sequence(profile_payload["items"], "profile.items")
        ),
    )
    if profile_payload["sha256"] != profile.sha256:
        raise CompletenessError(
            "COMPLETENESS_PROFILE_HASH_MISMATCH",
            "profile hash does not match its canonical content",
        )
    counts = _mapping(
        root["counts"],
        {
            "not_applicable_total",
            "optional_unknown",
            "required_known",
            "required_total",
            "required_unknown",
        },
        "counts",
    )
    verdict = CompletenessVerdict(
        profile=profile,
        base_state=_enum(RunState, root["base_state"], "base_state"),
        final_state=_enum(RunState, root["final_state"], "final_state"),
        entries=tuple(_entry_from_payload(item) for item in _sequence(root["entries"], "entries")),
        required_total=counts["required_total"],
        required_known=counts["required_known"],
        required_unknown=counts["required_unknown"],
        optional_unknown=counts["optional_unknown"],
        not_applicable_total=counts["not_applicable_total"],
    )
    if root["required_complete"] is not verdict.required_complete:
        raise CompletenessError(
            "COMPLETENESS_VERDICT_INVALID",
            "required_complete does not match verdict counts",
        )
    return verdict


def _profile_body_to_payload(profile: EvidenceCompletenessProfile) -> dict[str, object]:
    return {
        "items": [
            {
                "evidence_id": item.evidence_id,
                "kind": item.kind.value,
                "not_applicable_reason": _reason_to_payload(item.not_applicable_reason),
                "requirement": item.requirement.value,
            }
            for item in profile.items
        ],
        "profile_id": profile.profile_id,
    }


def _profile_item_from_payload(payload: object) -> EvidenceProfileItem:
    item = _mapping(
        payload,
        {"evidence_id", "kind", "not_applicable_reason", "requirement"},
        "profile.item",
    )
    reason_payload = item["not_applicable_reason"]
    return EvidenceProfileItem(
        evidence_id=item["evidence_id"],
        kind=_enum(EvidenceKind, item["kind"], "profile.item.kind"),
        requirement=_enum(StageRequirement, item["requirement"], "profile.item.requirement"),
        not_applicable_reason=(
            None if reason_payload is None else _reason_from_payload(reason_payload)
        ),
    )


def _entry_to_payload(entry: CompletenessEntry) -> dict[str, object]:
    return {
        "evidence_id": entry.evidence_id,
        "evidence_sha256": entry.evidence_sha256,
        "impact": entry.impact.value,
        "kind": entry.kind.value,
        "reason": _reason_to_payload(entry.reason),
        "requirement": entry.requirement.value,
        "status": entry.status.value,
    }


def _entry_from_payload(payload: object) -> CompletenessEntry:
    item = _mapping(
        payload,
        {
            "evidence_id",
            "evidence_sha256",
            "impact",
            "kind",
            "reason",
            "requirement",
            "status",
        },
        "entry",
    )
    reason_payload = item["reason"]
    return CompletenessEntry(
        evidence_id=item["evidence_id"],
        kind=_enum(EvidenceKind, item["kind"], "entry.kind"),
        requirement=_enum(StageRequirement, item["requirement"], "entry.requirement"),
        status=_enum(EvidenceStatus, item["status"], "entry.status"),
        evidence_sha256=item["evidence_sha256"],
        reason=None if reason_payload is None else _reason_from_payload(reason_payload),
        impact=_enum(CompletenessImpact, item["impact"], "entry.impact"),
    )


def _reason_to_payload(reason: CompletenessReason | None) -> dict[str, str] | None:
    return None if reason is None else {"code": reason.code, "message": reason.message}


def _reason_from_payload(payload: object) -> CompletenessReason:
    reason = _mapping(payload, {"code", "message"}, "reason")
    return CompletenessReason(code=reason["code"], message=reason["message"])


def _validate_requirement_status(requirement: StageRequirement, status: EvidenceStatus) -> None:
    if requirement is StageRequirement.NOT_APPLICABLE:
        if status is not EvidenceStatus.NOT_APPLICABLE:
            raise CompletenessError(
                "COMPLETENESS_STATUS_INVALID",
                "profile not-applicable items must remain not-applicable",
            )
    elif status is EvidenceStatus.NOT_APPLICABLE:
        raise CompletenessError(
            "COMPLETENESS_STATUS_INVALID",
            "required or optional evidence cannot become not-applicable at runtime",
        )


def _expected_impact(requirement: StageRequirement, status: EvidenceStatus) -> CompletenessImpact:
    _validate_requirement_status(requirement, status)
    if requirement is StageRequirement.NOT_APPLICABLE:
        return CompletenessImpact.EXCLUDED
    if status is EvidenceStatus.KNOWN:
        return CompletenessImpact.NONE
    if requirement is StageRequirement.REQUIRED:
        return CompletenessImpact.BLOCKER
    return CompletenessImpact.WARNING


def _entry_counts(entries: tuple[CompletenessEntry, ...]) -> tuple[int, int, int, int, int]:
    required = tuple(entry for entry in entries if entry.requirement is StageRequirement.REQUIRED)
    return (
        len(required),
        sum(entry.status is EvidenceStatus.KNOWN for entry in required),
        sum(entry.status is EvidenceStatus.UNKNOWN for entry in required),
        sum(
            entry.status is EvidenceStatus.UNKNOWN
            for entry in entries
            if entry.requirement is StageRequirement.OPTIONAL
        ),
        sum(entry.requirement is StageRequirement.NOT_APPLICABLE for entry in entries),
    )


def _mapping(payload: object, expected: set[str], label: str) -> Mapping[str, object]:
    if not isinstance(payload, Mapping) or set(payload) != expected:
        raise CompletenessError(
            "COMPLETENESS_PAYLOAD_INVALID",
            f"{label} fields are incomplete or unknown",
        )
    return payload


def _sequence(payload: object, label: str) -> list[object] | tuple[object, ...]:
    if not isinstance(payload, list | tuple):
        raise CompletenessError("COMPLETENESS_PAYLOAD_INVALID", f"{label} must be a sequence")
    return payload


def _enum[T](enum_type: type[T], value: object, label: str) -> T:
    try:
        return enum_type(value)  # type: ignore[call-arg]
    except (TypeError, ValueError) as cause:
        raise CompletenessError("COMPLETENESS_VALUE_INVALID", f"{label} is invalid") from cause


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise CompletenessError("COMPLETENESS_VALUE_INVALID", f"{label} is required")
    return value


def _sha256(value: object, label: str) -> str:
    text = _required_text(value, label)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise CompletenessError("COMPLETENESS_HASH_INVALID", f"{label} must be a lowercase SHA-256")
    return text


def _canonical_json(payload: object) -> str:
    return json.dumps(
        payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True
    )
