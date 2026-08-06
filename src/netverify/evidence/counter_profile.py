"""Typed stage-counter profiles, envelopes, comparison, and durable snapshots."""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum

from netverify.storage import (
    CounterEvidenceStore,
    CounterProfileRecord,
    CounterSampleRecord,
    RepositoryError,
    canonical_json,
    new_uuid7,
)


class CounterEvidenceError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


class CounterChain(str, Enum):
    TRANSPORT = "transport"
    SEMANTIC = "semantic"


class CounterDirection(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"


class CounterUnit(str, Enum):
    DATAGRAM = "datagram"
    FRAME = "frame"
    BYTE = "byte"
    MESSAGE = "message"
    RECORD = "record"
    TRANSACTION = "transaction"
    ROW = "row"


class CounterProvider(str, Enum):
    LEDGER = "ledger"
    ETW = "etw"
    PKTMON = "pktmon"
    DRIVER = "driver"
    WINSOCK = "winsock"
    QUEUE = "queue"
    PARSER = "parser"
    STORAGE = "storage"


class CounterStatus(str, Enum):
    KNOWN = "known"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class StageRequirement(str, Enum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class CounterReason:
    code: str
    message: str

    def __post_init__(self) -> None:
        _required_text(self.code, "reason code")
        _required_text(self.message, "reason message")


@dataclass(frozen=True, slots=True)
class CounterFilter:
    expression: str
    sha256: str

    def __post_init__(self) -> None:
        _required_text(self.expression, "filter expression")
        expected = hashlib.sha256(self.expression.encode()).hexdigest()
        if self.sha256 != expected:
            raise CounterEvidenceError(
                "COUNTER_FILTER_HASH_MISMATCH",
                "counter filter hash does not match its canonical expression",
            )

    @classmethod
    def from_expression(cls, expression: str) -> CounterFilter:
        _required_text(expression, "filter expression")
        return cls(expression, hashlib.sha256(expression.encode()).hexdigest())


@dataclass(frozen=True, slots=True)
class CounterInterval:
    start_ns: int
    end_ns: int

    def __post_init__(self) -> None:
        _nonnegative_integer(self.start_ns, "interval start")
        _nonnegative_integer(self.end_ns, "interval end")
        if self.end_ns < self.start_ns:
            raise CounterEvidenceError(
                "COUNTER_INTERVAL_INVALID",
                "counter interval end must not precede its start",
            )


@dataclass(frozen=True, slots=True)
class CounterEpoch:
    kind: str
    id: str

    def __post_init__(self) -> None:
        if self.kind != "monotonic":
            raise CounterEvidenceError(
                "COUNTER_EPOCH_INVALID",
                "counter epoch kind must be monotonic",
            )
        _required_text(self.id, "epoch id")


@dataclass(frozen=True, slots=True)
class CounterStageProfile:
    stage: str
    chain: CounterChain
    unit: CounterUnit
    requirement: StageRequirement

    def __post_init__(self) -> None:
        _required_text(self.stage, "counter stage")
        if not isinstance(self.chain, CounterChain):
            raise TypeError("chain must be CounterChain")
        if not isinstance(self.unit, CounterUnit):
            raise TypeError("unit must be CounterUnit")
        _validate_chain_unit(self.chain, self.unit)
        if not isinstance(self.requirement, StageRequirement):
            raise TypeError("requirement must be StageRequirement")


@dataclass(frozen=True, slots=True)
class CounterEvidenceProfile:
    profile_id: str
    stages: tuple[CounterStageProfile, ...]
    schema_version: str = "counter-evidence-profile/v1"

    def __post_init__(self) -> None:
        _required_text(self.profile_id, "counter profile id")
        if self.schema_version != "counter-evidence-profile/v1":
            raise CounterEvidenceError(
                "COUNTER_PROFILE_SCHEMA_UNSUPPORTED",
                "counter profile schema version is unsupported",
            )
        if not isinstance(self.stages, tuple) or not self.stages:
            raise CounterEvidenceError(
                "COUNTER_PROFILE_EMPTY",
                "counter profile must contain at least one stage",
            )
        if any(not isinstance(stage, CounterStageProfile) for stage in self.stages):
            raise TypeError("stages must contain CounterStageProfile values")
        names = tuple(stage.stage for stage in self.stages)
        if names != tuple(sorted(names)) or len(names) != len(set(names)):
            raise CounterEvidenceError(
                "COUNTER_PROFILE_STAGE_INVALID",
                "counter profile stages must be unique and sorted by name",
            )


@dataclass(frozen=True, slots=True)
class CounterSample:
    stage: str
    chain: CounterChain
    host_id: str
    measurement_window_id: str
    window_sequence: int
    provider: CounterProvider
    version: str
    privilege: str
    deployment_conditions: tuple[tuple[str, str], ...]
    interface: str | None
    interface_reason: CounterReason | None
    direction: CounterDirection
    unit: CounterUnit
    filter: CounterFilter
    interval: CounterInterval
    epoch: CounterEpoch
    value: int | float | None
    status: CounterStatus
    reason: CounterReason | None

    def __post_init__(self) -> None:
        _required_text(self.stage, "counter stage")
        if not isinstance(self.chain, CounterChain):
            raise TypeError("chain must be CounterChain")
        _required_text(self.host_id, "host_id")
        _required_text(self.measurement_window_id, "measurement_window_id")
        _positive_integer(self.window_sequence, "window_sequence")
        if not isinstance(self.provider, CounterProvider):
            raise TypeError("provider must be CounterProvider")
        _required_text(self.version, "provider version")
        _required_text(self.privilege, "provider privilege")
        if (
            not isinstance(self.deployment_conditions, tuple)
            or not self.deployment_conditions
            or any(
                not isinstance(condition, tuple)
                or len(condition) != 2
                or not all(isinstance(value, str) for value in condition)
                for condition in self.deployment_conditions
            )
        ):
            raise CounterEvidenceError(
                "COUNTER_DEPLOYMENT_INVALID",
                "provider deployment conditions must be non-empty string pairs",
            )
        for name, value in self.deployment_conditions:
            _required_text(name, "deployment condition name")
            _required_text(value, "deployment condition value")
        if self.deployment_conditions != tuple(sorted(self.deployment_conditions)) or len(
            {name for name, _ in self.deployment_conditions}
        ) != len(self.deployment_conditions):
            raise CounterEvidenceError(
                "COUNTER_DEPLOYMENT_INVALID",
                "provider deployment conditions must be unique and sorted by name",
            )
        if self.interface is None:
            if not isinstance(self.interface_reason, CounterReason):
                raise CounterEvidenceError(
                    "COUNTER_INTERFACE_REASON_REQUIRED",
                    "a null interface requires a structured reason",
                )
        else:
            _required_text(self.interface, "interface")
            if self.interface.casefold() in {
                "n/a",
                "na",
                "none",
                "null",
                "not_applicable",
                "unknown",
            }:
                raise CounterEvidenceError(
                    "COUNTER_INTERFACE_SENTINEL_INVALID",
                    "interface status must not be encoded as a sentinel string",
                )
            if self.interface_reason is not None:
                raise CounterEvidenceError(
                    "COUNTER_INTERFACE_REASON_INVALID",
                    "an identified interface cannot also have an interface reason",
                )
        if not isinstance(self.direction, CounterDirection):
            raise TypeError("direction must be CounterDirection")
        if not isinstance(self.unit, CounterUnit):
            raise TypeError("unit must be CounterUnit")
        _validate_chain_unit(self.chain, self.unit)
        if not isinstance(self.filter, CounterFilter):
            raise TypeError("filter must be CounterFilter")
        if not isinstance(self.interval, CounterInterval):
            raise TypeError("interval must be CounterInterval")
        if not isinstance(self.epoch, CounterEpoch):
            raise TypeError("epoch must be CounterEpoch")
        if not isinstance(self.status, CounterStatus):
            raise TypeError("status must be CounterStatus")
        if self.status is CounterStatus.KNOWN:
            _json_number(self.value, "counter value")
            if self.reason is not None:
                raise CounterEvidenceError(
                    "COUNTER_REASON_INVALID",
                    "a known counter must have a null reason",
                )
        elif self.value is not None or not isinstance(self.reason, CounterReason):
            raise CounterEvidenceError(
                "COUNTER_UNKNOWN_INVARIANT_INVALID",
                "unknown and not-applicable counters require null value and a reason",
            )


@dataclass(frozen=True, slots=True)
class CounterEvidenceSnapshot:
    profile: CounterEvidenceProfile
    samples: tuple[CounterSample, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.profile, CounterEvidenceProfile):
            raise TypeError("profile must be CounterEvidenceProfile")
        if not isinstance(self.samples, tuple) or any(
            not isinstance(sample, CounterSample) for sample in self.samples
        ):
            raise TypeError("samples must contain CounterSample values")
        expected_stages = tuple(stage.stage for stage in self.profile.stages)
        actual_stages = tuple(sample.stage for sample in self.samples)
        if actual_stages != expected_stages:
            raise CounterEvidenceError(
                "COUNTER_PROFILE_COVERAGE_INVALID",
                "counter snapshot must contain exactly one sample for every profile stage",
            )
        windows = {
            (sample.measurement_window_id, sample.window_sequence) for sample in self.samples
        }
        if len(windows) != 1:
            raise CounterEvidenceError(
                "COUNTER_WINDOW_MISMATCH",
                "counter snapshot samples must share one measurement window and sequence",
            )
        for stage_profile, sample in zip(self.profile.stages, self.samples, strict=True):
            _validate_sample_against_stage(stage_profile, sample)

    @property
    def measurement_window_id(self) -> str:
        return self.samples[0].measurement_window_id

    @property
    def window_sequence(self) -> int:
        return self.samples[0].window_sequence


@dataclass(frozen=True, slots=True)
class CardinalityTransform:
    transform_id: str
    profile_id: str
    source_chain: CounterChain
    source_unit: CounterUnit
    target_chain: CounterChain
    target_unit: CounterUnit
    numerator: int
    denominator: int

    def __post_init__(self) -> None:
        _required_text(self.transform_id, "transform id")
        _required_text(self.profile_id, "transform profile id")
        if not isinstance(self.source_chain, CounterChain) or not isinstance(
            self.target_chain, CounterChain
        ):
            raise TypeError("transform chains must be CounterChain")
        if not isinstance(self.source_unit, CounterUnit) or not isinstance(
            self.target_unit, CounterUnit
        ):
            raise TypeError("transform units must be CounterUnit")
        _positive_integer(self.numerator, "transform numerator")
        _positive_integer(self.denominator, "transform denominator")


@dataclass(frozen=True, slots=True)
class CounterComparison:
    left_value: int | float
    right_value: int | float
    normalized_left_value: int | float
    delta: int | float
    transform_id: str | None


class RepositoryCounterEvidenceService:
    def __init__(
        self,
        store: CounterEvidenceStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, CounterEvidenceStore):
            raise TypeError("store must implement CounterEvidenceStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("counter evidence factories must be callable")
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def record_snapshot(
        self,
        run_id: str,
        snapshot: CounterEvidenceSnapshot,
    ) -> CounterEvidenceSnapshot:
        _required_text(run_id, "run_id")
        if not isinstance(snapshot, CounterEvidenceSnapshot):
            raise TypeError("snapshot must be CounterEvidenceSnapshot")
        profile_payload = counter_profile_to_payload(snapshot.profile)
        profile_json = _service_json(profile_payload)
        created_at_ns = self._clock_ns()
        profile_record = CounterProfileRecord(
            profile_id=snapshot.profile.profile_id,
            schema_version=snapshot.profile.schema_version,
            profile_json=profile_json,
            profile_sha256=hashlib.sha256(profile_json.encode()).hexdigest(),
            created_at_ns=created_at_ns,
        )
        records = tuple(
            self._sample_record(
                run_id,
                snapshot.profile.profile_id,
                sample,
                created_at_ns,
            )
            for sample in snapshot.samples
        )
        self._mutate(lambda: self._store.add_counter_snapshot(profile_record, records))
        return snapshot

    def get_snapshot(
        self,
        run_id: str,
        profile_id: str,
        measurement_window_id: str,
        window_sequence: int,
    ) -> CounterEvidenceSnapshot | None:
        profile_record = self._read(lambda: self._store.get_counter_profile(profile_id))
        if profile_record is None:
            return None
        records = self._read(
            lambda: self._store.list_counter_samples(
                run_id,
                profile_id,
                measurement_window_id,
                window_sequence,
            )
        )
        if not records:
            return None
        profile = counter_profile_from_payload(json.loads(profile_record.profile_json))
        samples = tuple(
            counter_sample_from_payload(json.loads(record.envelope_json)) for record in records
        )
        return CounterEvidenceSnapshot(profile, samples)

    def _sample_record(
        self,
        run_id: str,
        profile_id: str,
        sample: CounterSample,
        created_at_ns: int,
    ) -> CounterSampleRecord:
        envelope_json = _service_json(counter_sample_to_payload(sample))
        return CounterSampleRecord(
            id=self._id_factory(),
            run_id=run_id,
            profile_id=profile_id,
            stage=sample.stage,
            chain=sample.chain.value,
            host_id=sample.host_id,
            measurement_window_id=sample.measurement_window_id,
            window_sequence=sample.window_sequence,
            unit=sample.unit.value,
            status=sample.status.value,
            envelope_json=envelope_json,
            envelope_sha256=hashlib.sha256(envelope_json.encode()).hexdigest(),
            created_at_ns=created_at_ns,
        )

    def _read[T](self, operation: Callable[[], T]) -> T:
        try:
            return operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause

    def _mutate(self, operation: Callable[[], None]) -> None:
        try:
            operation()
        except RepositoryError as cause:
            raise _translate_repository_error(cause) from cause


def compare_counter_samples(
    left: CounterSample,
    right: CounterSample,
    *,
    transform: CardinalityTransform | None = None,
) -> CounterComparison:
    if not isinstance(left, CounterSample) or not isinstance(right, CounterSample):
        raise TypeError("left and right must be CounterSample")
    if left.status is not CounterStatus.KNOWN or right.status is not CounterStatus.KNOWN:
        raise CounterEvidenceError(
            "COUNTER_VALUE_UNKNOWN",
            "only known counter values can be compared",
        )
    if (
        left.host_id != right.host_id
        or left.measurement_window_id != right.measurement_window_id
        or left.window_sequence != right.window_sequence
        or left.filter != right.filter
        or left.interval != right.interval
        or left.epoch != right.epoch
    ):
        raise CounterEvidenceError(
            "COUNTER_COMPARISON_SCOPE_MISMATCH",
            "counter comparison requires the same host, window, filter, interval, and epoch",
        )
    assert left.value is not None and right.value is not None
    if left.chain is right.chain and left.unit is right.unit:
        if transform is not None:
            raise CounterEvidenceError(
                "COUNTER_TRANSFORM_UNNECESSARY",
                "same-unit counters must not apply a cardinality transform",
            )
        normalized = left.value
        transform_id = None
    else:
        if transform is None:
            raise CounterEvidenceError(
                "COUNTER_UNIT_COMPARISON_FORBIDDEN",
                "different chains or units require an approved cardinality transform",
            )
        if (
            transform.source_chain is not left.chain
            or transform.source_unit is not left.unit
            or transform.target_chain is not right.chain
            or transform.target_unit is not right.unit
        ):
            raise CounterEvidenceError(
                "COUNTER_TRANSFORM_MISMATCH",
                "cardinality transform does not bind both observed chain and unit inputs",
            )
        normalized = left.value * transform.numerator / transform.denominator
        transform_id = transform.transform_id
    return CounterComparison(
        left_value=left.value,
        right_value=right.value,
        normalized_left_value=normalized,
        delta=right.value - normalized,
        transform_id=transform_id,
    )


def counter_reason_to_payload(reason: CounterReason | None) -> dict[str, str] | None:
    return None if reason is None else {"code": reason.code, "message": reason.message}


def counter_sample_to_payload(sample: CounterSample) -> dict[str, object]:
    if not isinstance(sample, CounterSample):
        raise TypeError("sample must be CounterSample")
    return {
        "chain": sample.chain.value,
        "direction": sample.direction.value,
        "deployment_conditions": dict(sample.deployment_conditions),
        "epoch": {"id": sample.epoch.id, "kind": sample.epoch.kind},
        "filter": {
            "expression": sample.filter.expression,
            "sha256": sample.filter.sha256,
        },
        "host_id": sample.host_id,
        "interface": sample.interface,
        "interface_reason": counter_reason_to_payload(sample.interface_reason),
        "interval": {
            "end_ns": sample.interval.end_ns,
            "start_ns": sample.interval.start_ns,
        },
        "measurement_window_id": sample.measurement_window_id,
        "provider": sample.provider.value,
        "privilege": sample.privilege,
        "reason": counter_reason_to_payload(sample.reason),
        "stage": sample.stage,
        "status": sample.status.value,
        "unit": sample.unit.value,
        "value": sample.value,
        "version": sample.version,
        "window_sequence": sample.window_sequence,
    }


def counter_sample_from_payload(payload: object) -> CounterSample:
    mapping = _exact_mapping(
        payload,
        {
            "chain",
            "direction",
            "deployment_conditions",
            "epoch",
            "filter",
            "host_id",
            "interface",
            "interface_reason",
            "interval",
            "measurement_window_id",
            "provider",
            "privilege",
            "reason",
            "stage",
            "status",
            "unit",
            "value",
            "version",
            "window_sequence",
        },
        "counter sample",
    )
    filter_payload = _exact_mapping(mapping["filter"], {"expression", "sha256"}, "filter")
    interval_payload = _exact_mapping(mapping["interval"], {"start_ns", "end_ns"}, "interval")
    epoch_payload = _exact_mapping(mapping["epoch"], {"kind", "id"}, "epoch")
    deployment_payload = mapping["deployment_conditions"]
    if not isinstance(deployment_payload, Mapping):
        raise CounterEvidenceError(
            "COUNTER_PAYLOAD_INVALID",
            "deployment conditions must be a mapping",
        )
    try:
        return CounterSample(
            stage=mapping["stage"],
            chain=CounterChain(mapping["chain"]),
            host_id=mapping["host_id"],
            measurement_window_id=mapping["measurement_window_id"],
            window_sequence=mapping["window_sequence"],
            provider=CounterProvider(mapping["provider"]),
            version=mapping["version"],
            privilege=mapping["privilege"],
            deployment_conditions=tuple(
                sorted((name, value) for name, value in deployment_payload.items())
            ),
            interface=mapping["interface"],
            interface_reason=_reason_from_payload(mapping["interface_reason"]),
            direction=CounterDirection(mapping["direction"]),
            unit=CounterUnit(mapping["unit"]),
            filter=CounterFilter(
                expression=filter_payload["expression"],
                sha256=filter_payload["sha256"],
            ),
            interval=CounterInterval(
                start_ns=interval_payload["start_ns"],
                end_ns=interval_payload["end_ns"],
            ),
            epoch=CounterEpoch(kind=epoch_payload["kind"], id=epoch_payload["id"]),
            value=mapping["value"],
            status=CounterStatus(mapping["status"]),
            reason=_reason_from_payload(mapping["reason"]),
        )
    except (ValueError, TypeError) as cause:
        if isinstance(cause, CounterEvidenceError):
            raise
        raise CounterEvidenceError(
            "COUNTER_PAYLOAD_INVALID",
            "counter sample payload contains an invalid enum or value type",
        ) from cause


def counter_profile_to_payload(profile: CounterEvidenceProfile) -> dict[str, object]:
    if not isinstance(profile, CounterEvidenceProfile):
        raise TypeError("profile must be CounterEvidenceProfile")
    return {
        "profile_id": profile.profile_id,
        "schema_version": profile.schema_version,
        "stages": [
            {
                "chain": stage.chain.value,
                "requirement": stage.requirement.value,
                "stage": stage.stage,
                "unit": stage.unit.value,
            }
            for stage in profile.stages
        ],
    }


def counter_profile_from_payload(payload: object) -> CounterEvidenceProfile:
    mapping = _exact_mapping(
        payload,
        {"profile_id", "schema_version", "stages"},
        "counter profile",
    )
    stages_payload = mapping["stages"]
    if not isinstance(stages_payload, list):
        raise CounterEvidenceError(
            "COUNTER_PROFILE_PAYLOAD_INVALID",
            "counter profile stages must be a list",
        )
    try:
        stages = tuple(
            CounterStageProfile(
                stage=stage["stage"],
                chain=CounterChain(stage["chain"]),
                unit=CounterUnit(stage["unit"]),
                requirement=StageRequirement(stage["requirement"]),
            )
            for item in stages_payload
            for stage in [
                _exact_mapping(
                    item,
                    {"stage", "chain", "unit", "requirement"},
                    "counter stage profile",
                )
            ]
        )
        return CounterEvidenceProfile(
            profile_id=mapping["profile_id"],
            schema_version=mapping["schema_version"],
            stages=stages,
        )
    except (ValueError, TypeError) as cause:
        if isinstance(cause, CounterEvidenceError):
            raise
        raise CounterEvidenceError(
            "COUNTER_PROFILE_PAYLOAD_INVALID",
            "counter profile payload contains an invalid enum or value type",
        ) from cause


def counter_snapshot_to_payload(snapshot: CounterEvidenceSnapshot) -> dict[str, object]:
    if not isinstance(snapshot, CounterEvidenceSnapshot):
        raise TypeError("snapshot must be CounterEvidenceSnapshot")
    return {
        "profile": counter_profile_to_payload(snapshot.profile),
        "samples": [counter_sample_to_payload(sample) for sample in snapshot.samples],
    }


def counter_snapshot_from_payload(payload: object) -> CounterEvidenceSnapshot:
    mapping = _exact_mapping(payload, {"profile", "samples"}, "counter snapshot")
    samples_payload = mapping["samples"]
    if not isinstance(samples_payload, list):
        raise CounterEvidenceError(
            "COUNTER_SNAPSHOT_PAYLOAD_INVALID",
            "counter snapshot samples must be a list",
        )
    return CounterEvidenceSnapshot(
        profile=counter_profile_from_payload(mapping["profile"]),
        samples=tuple(counter_sample_from_payload(sample) for sample in samples_payload),
    )


def _validate_sample_against_stage(
    stage_profile: CounterStageProfile,
    sample: CounterSample,
) -> None:
    if sample.chain is not stage_profile.chain or sample.unit is not stage_profile.unit:
        raise CounterEvidenceError(
            "COUNTER_PROFILE_BINDING_MISMATCH",
            "counter sample chain and unit do not match its fixed stage profile",
        )
    if stage_profile.requirement is StageRequirement.NOT_APPLICABLE:
        if sample.status is not CounterStatus.NOT_APPLICABLE:
            raise CounterEvidenceError(
                "COUNTER_NOT_APPLICABLE_REQUIRED",
                "a not-applicable profile stage requires not-applicable sample status",
            )
    elif sample.status is CounterStatus.NOT_APPLICABLE:
        raise CounterEvidenceError(
            "COUNTER_NOT_APPLICABLE_UNEXPECTED",
            "required and optional profile stages cannot become not-applicable at runtime",
        )


def _validate_chain_unit(chain: CounterChain, unit: CounterUnit) -> None:
    if chain is CounterChain.TRANSPORT and unit not in {
        CounterUnit.DATAGRAM,
        CounterUnit.FRAME,
        CounterUnit.BYTE,
    }:
        raise CounterEvidenceError(
            "COUNTER_CHAIN_UNIT_INVALID",
            "transport stages require datagram, frame, or byte units",
        )
    if chain is CounterChain.SEMANTIC and unit not in {
        CounterUnit.MESSAGE,
        CounterUnit.RECORD,
        CounterUnit.TRANSACTION,
        CounterUnit.ROW,
    }:
        raise CounterEvidenceError(
            "COUNTER_CHAIN_UNIT_INVALID",
            "semantic stages require message, record, transaction, or row units",
        )


def _reason_from_payload(payload: object) -> CounterReason | None:
    if payload is None:
        return None
    mapping = _exact_mapping(payload, {"code", "message"}, "counter reason")
    return CounterReason(code=mapping["code"], message=mapping["message"])


def _exact_mapping(
    payload: object,
    fields: set[str],
    label: str,
) -> Mapping[str, object]:
    if not isinstance(payload, Mapping) or set(payload) != fields:
        raise CounterEvidenceError(
            "COUNTER_PAYLOAD_INVALID",
            f"{label} fields are incomplete or unknown",
        )
    return payload


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise CounterEvidenceError("COUNTER_VALUE_INVALID", f"{label} is required")
    return value


def _json_number(value: object, label: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise CounterEvidenceError(
            "COUNTER_VALUE_INVALID",
            f"{label} must be a JSON number",
        )
    if isinstance(value, float) and not math.isfinite(value):
        raise CounterEvidenceError(
            "COUNTER_VALUE_INVALID",
            f"{label} must be finite",
        )
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CounterEvidenceError(
            "COUNTER_VALUE_INVALID",
            f"{label} must be a positive integer",
        )
    return value


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CounterEvidenceError(
            "COUNTER_VALUE_INVALID",
            f"{label} must be a nonnegative integer",
        )
    return value


def _service_json(value: object) -> str:
    try:
        return canonical_json(value)
    except RepositoryError as cause:
        raise _translate_repository_error(cause) from cause


def _translate_repository_error(cause: RepositoryError) -> CounterEvidenceError:
    mapping = {
        "REPOSITORY_CLOSED": (
            "COUNTER_STORE_UNAVAILABLE",
            "counter evidence store is unavailable",
        ),
        "REPOSITORY_CONFLICT": (
            "COUNTER_EVIDENCE_CONFLICT",
            "counter evidence identity already exists",
        ),
        "REPOSITORY_REFERENCE_INVALID": (
            "COUNTER_REFERENCE_INVALID",
            "counter evidence references a missing record",
        ),
    }
    code, message = mapping.get(
        cause.code,
        ("COUNTER_EVIDENCE_INVALID", "counter evidence mutation was rejected"),
    )
    return CounterEvidenceError(code, message, cause_code=cause.code)
