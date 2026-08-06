"""Profile-pinned, leased and bounded NMS KPI status polling."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Protocol, runtime_checkable


class NmsStatusError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class NmsStatusState(str, Enum):
    FRESH = "fresh"
    STALE = "stale"
    UNKNOWN = "unknown"


class NmsPollAttemptStatus(str, Enum):
    SUCCESS = "success"
    SOURCE_ERROR = "source_error"
    BUDGET_EXCEEDED = "budget_exceeded"
    FALLBACK_BLOCKED = "fallback_blocked"


@dataclass(frozen=True, slots=True)
class NmsNormalizationRule:
    rule_id: str
    source_unit: str
    output_unit: str
    multiplier: str = "1"
    offset: str = "0"

    def __post_init__(self) -> None:
        for value, label in (
            (self.rule_id, "normalization rule ID"),
            (self.source_unit, "source unit"),
            (self.output_unit, "output unit"),
        ):
            _text(value, label)
        multiplier = _decimal(self.multiplier, "normalization multiplier")
        _decimal(self.offset, "normalization offset")
        if multiplier == 0:
            raise ValueError("normalization multiplier must not be zero")

    @property
    def rule_sha256(self) -> str:
        return _json_hash(asdict(self))

    def normalize(self, value: Decimal | int | str, unit: str) -> Decimal:
        if unit != self.source_unit:
            raise NmsStatusError(
                "NMS_STATUS_SOURCE_UNIT_MISMATCH",
                "source sample unit differs from pinned normalization rule",
            )
        raw = _decimal(value, "source sample value")
        return raw * _decimal(self.multiplier, "normalization multiplier") + _decimal(
            self.offset, "normalization offset"
        )


@dataclass(frozen=True, slots=True)
class NmsKpiSourceProfile:
    source_id: str
    source_kind: str
    query_sha256: str
    normalization: NmsNormalizationRule

    def __post_init__(self) -> None:
        _text(self.source_id, "KPI source ID")
        if self.source_kind not in {"snmp", "netconf", "ssh"}:
            raise ValueError("KPI source kind must be snmp, netconf, or ssh")
        _sha256(self.query_sha256, "KPI source query hash")
        if not isinstance(self.normalization, NmsNormalizationRule):
            raise TypeError("KPI source normalization rule is required")

    @property
    def source_profile_sha256(self) -> str:
        return _json_hash(
            {
                "normalization_rule_sha256": self.normalization.rule_sha256,
                "query_sha256": self.query_sha256,
                "source_id": self.source_id,
                "source_kind": self.source_kind,
            }
        )


@dataclass(frozen=True, slots=True)
class NmsSourceEquivalence:
    mapping_id: str
    left_source_id: str
    right_source_id: str
    semantic_sha256: str

    def __post_init__(self) -> None:
        for value, label in (
            (self.mapping_id, "equivalence mapping ID"),
            (self.left_source_id, "left source ID"),
            (self.right_source_id, "right source ID"),
        ):
            _text(value, label)
        if self.left_source_id == self.right_source_id:
            raise ValueError("equivalence mapping requires two sources")
        _sha256(self.semantic_sha256, "equivalence semantic hash")

    def matches(self, left: str, right: str) -> bool:
        return {left, right} == {self.left_source_id, self.right_source_id}


@dataclass(frozen=True, slots=True)
class NmsKpiProfile:
    profile_id: str
    profile_version: int
    kpi_id: str
    output_unit: str
    sources: tuple[NmsKpiSourceProfile, ...]
    equivalence_mappings: tuple[NmsSourceEquivalence, ...] = ()

    def __post_init__(self) -> None:
        for value, label in (
            (self.profile_id, "KPI profile ID"),
            (self.kpi_id, "KPI ID"),
            (self.output_unit, "KPI output unit"),
        ):
            _text(value, label)
        if (
            isinstance(self.profile_version, bool)
            or not isinstance(self.profile_version, int)
            or self.profile_version <= 0
        ):
            raise ValueError("KPI profile version must be positive")
        if not self.sources:
            raise ValueError("KPI profile requires at least one pinned source")
        source_ids = tuple(item.source_id for item in self.sources)
        if len(source_ids) != len(set(source_ids)):
            raise ValueError("KPI profile source IDs must be unique")
        if any(item.normalization.output_unit != self.output_unit for item in self.sources):
            raise ValueError("all KPI normalization rules must produce the profile output unit")
        mapping_ids = tuple(item.mapping_id for item in self.equivalence_mappings)
        if len(mapping_ids) != len(set(mapping_ids)):
            raise ValueError("KPI equivalence mapping IDs must be unique")
        if any(
            item.left_source_id not in source_ids or item.right_source_id not in source_ids
            for item in self.equivalence_mappings
        ):
            raise ValueError("KPI equivalence mapping references an unpinned source")

    @property
    def profile_sha256(self) -> str:
        return _json_hash(
            {
                "equivalence_mappings": [asdict(item) for item in self.equivalence_mappings],
                "kpi_id": self.kpi_id,
                "output_unit": self.output_unit,
                "profile_id": self.profile_id,
                "profile_version": self.profile_version,
                "sources": [
                    {
                        "normalization": asdict(item.normalization),
                        "query_sha256": item.query_sha256,
                        "source_id": item.source_id,
                        "source_kind": item.source_kind,
                    }
                    for item in self.sources
                ],
                "type": "netverify.nms.kpi-profile.v1",
            }
        )

    def equivalence(self, left: str, right: str) -> NmsSourceEquivalence | None:
        return next(
            (item for item in self.equivalence_mappings if item.matches(left, right)),
            None,
        )


@dataclass(frozen=True, slots=True)
class NmsPollLease:
    run_id: str
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    interval_ns: int
    poll_budget_ns: int
    stale_after_ns: int
    max_poll_cycles: int
    continuous_24x7: bool = False

    def __post_init__(self) -> None:
        _text(self.run_id, "status Run ID")
        _text(self.lease_id, "status lease ID")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("status poll lease window is invalid")
        for value, label in (
            (self.interval_ns, "poll interval"),
            (self.poll_budget_ns, "poll budget"),
            (self.stale_after_ns, "stale threshold"),
            (self.max_poll_cycles, "poll cycle limit"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{label} must be positive")
        if self.poll_budget_ns > self.interval_ns:
            raise ValueError("poll budget must not exceed poll interval")
        if self.stale_after_ns < self.interval_ns:
            raise ValueError("stale threshold must be at least one poll interval")
        if self.max_poll_cycles > 1_000_000:
            raise ValueError("poll cycle limit exceeds bounded maximum")
        if self.continuous_24x7 is not False:
            raise ValueError("24x7 polling is disabled in V1")


@dataclass(frozen=True, slots=True)
class NmsKpiTarget:
    device_id: str
    profile: NmsKpiProfile

    def __post_init__(self) -> None:
        _text(self.device_id, "status device ID")
        if not isinstance(self.profile, NmsKpiProfile):
            raise TypeError("status KPI profile is required")


@dataclass(frozen=True, slots=True)
class NmsStatusPlan:
    project_id: str
    lease: NmsPollLease
    targets: tuple[NmsKpiTarget, ...]

    def __post_init__(self) -> None:
        _text(self.project_id, "status project ID")
        if not isinstance(self.lease, NmsPollLease):
            raise TypeError("status poll lease is required")
        if not self.targets or len(self.targets) > 10_000:
            raise ValueError("status plan requires 1..10000 targets")
        identities = tuple((item.device_id, item.profile.kpi_id) for item in self.targets)
        if len(identities) != len(set(identities)):
            raise ValueError("status target device/KPI identities must be unique")

    @property
    def plan_sha256(self) -> str:
        return _json_hash(
            {
                "lease": asdict(self.lease),
                "project_id": self.project_id,
                "targets": [
                    {
                        "device_id": item.device_id,
                        "kpi_id": item.profile.kpi_id,
                        "profile_sha256": item.profile.profile_sha256,
                    }
                    for item in self.targets
                ],
                "type": "netverify.nms.status-plan.v1",
            }
        )


@dataclass(frozen=True, slots=True)
class NmsSourceRequest:
    project_id: str
    run_id: str
    lease_id: str
    device_id: str
    kpi_id: str
    source_id: str
    source_kind: str
    query_sha256: str
    cycle_index: int
    absolute_budget_deadline_ns: int


@dataclass(frozen=True, slots=True)
class NmsSourceSample:
    value: Decimal | int | str
    unit: str
    source_sample_id: str
    observed_at_ns: int

    def __post_init__(self) -> None:
        _decimal(self.value, "source sample value")
        _text(self.unit, "source sample unit")
        _text(self.source_sample_id, "source sample ID")
        if self.observed_at_ns < 0:
            raise ValueError("source sample time must not be negative")


@runtime_checkable
class NmsKpiSourceAdapter(Protocol):
    async def poll(self, request: NmsSourceRequest) -> NmsSourceSample: ...


@dataclass(frozen=True, slots=True)
class NmsHealthSeries:
    series_id: str
    device_id: str
    kpi_id: str
    source_id: str
    source_kind: str
    profile_sha256: str
    normalization_rule_sha256: str
    generation: int
    started_at_ns: int
    continuous_from_series_id: str | None = None


@dataclass(frozen=True, slots=True)
class NmsNormalizedSample:
    series_id: str
    device_id: str
    kpi_id: str
    source_id: str
    normalized_value: str
    output_unit: str
    observed_at_ns: int
    received_at_ns: int
    source_sample_id_sha256: str
    raw_value_sha256: str


@dataclass(frozen=True, slots=True)
class NmsPollAttempt:
    device_id: str
    kpi_id: str
    source_id: str
    cycle_index: int
    status: NmsPollAttemptStatus
    reason_code: str
    mapping_id: str | None
    started_at_ns: int
    completed_at_ns: int
    absolute_budget_deadline_ns: int


@dataclass(frozen=True, slots=True)
class NmsStatusAuditEvent:
    event_id: str
    event_type: str
    project_id: str
    run_id: str
    lease_id: str
    device_id: str | None
    kpi_id: str | None
    previous_source_id: str | None
    source_id: str | None
    previous_series_id: str | None
    series_id: str | None
    mapping_id: str | None
    reason_code: str
    at_ns: int


@dataclass(frozen=True, slots=True)
class NmsKpiStatusView:
    device_id: str
    kpi_id: str
    profile_sha256: str
    state: NmsStatusState
    stale_reason: str | None
    source_id: str | None
    series_id: str | None
    normalized_value: str | None
    output_unit: str
    last_observed_at_ns: int | None


@dataclass(frozen=True, slots=True)
class NmsStatusResult:
    project_id: str
    run_id: str
    lease_id: str
    plan_sha256: str
    stop_reason: str
    poll_cycles: int
    series: tuple[NmsHealthSeries, ...]
    samples: tuple[NmsNormalizedSample, ...]
    attempts: tuple[NmsPollAttempt, ...]
    audits: tuple[NmsStatusAuditEvent, ...]
    views: tuple[NmsKpiStatusView, ...]
    started_at_ns: int
    completed_at_ns: int

    @property
    def result_sha256(self) -> str:
        payload = asdict(self)
        for attempt in payload["attempts"]:
            attempt["status"] = attempt["status"].value
        for view in payload["views"]:
            view["state"] = view["state"].value
        return _json_hash(payload)


@runtime_checkable
class NmsStatusQueryService(Protocol):
    def get_project_status(self, project_id: str) -> NmsStatusResult | None: ...


class InMemoryNmsStatusStore(NmsStatusQueryService):
    def __init__(self, *, max_projects: int = 1000) -> None:
        if isinstance(max_projects, bool) or not isinstance(max_projects, int) or max_projects <= 0:
            raise ValueError("status store project limit must be positive")
        self._max_projects = max_projects
        self._results: dict[str, NmsStatusResult] = {}
        self._lock = threading.RLock()

    def put(self, result: NmsStatusResult) -> None:
        if not isinstance(result, NmsStatusResult):
            raise TypeError("status result must be NmsStatusResult")
        with self._lock:
            if result.project_id not in self._results and len(self._results) >= self._max_projects:
                raise NmsStatusError("NMS_STATUS_STORE_LIMIT", "status store project limit reached")
            self._results[result.project_id] = result

    def get_project_status(self, project_id: str) -> NmsStatusResult | None:
        _text(project_id, "status project ID")
        with self._lock:
            return self._results.get(project_id)


class NmsStatusPoller:
    def __init__(
        self,
        adapters: Mapping[str, NmsKpiSourceAdapter],
        store: InMemoryNmsStatusStore,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not isinstance(store, InMemoryNmsStatusStore):
            raise TypeError("status store must be InMemoryNmsStatusStore")
        if not callable(clock_ns) or not callable(monotonic_ns) or not callable(sleep):
            raise TypeError("status clocks and sleep must be callable")
        copied: dict[str, NmsKpiSourceAdapter] = {}
        for source_id, adapter in adapters.items():
            _text(source_id, "status adapter source ID")
            if not isinstance(adapter, NmsKpiSourceAdapter):
                raise TypeError("status adapter must implement NmsKpiSourceAdapter")
            copied[source_id] = adapter
        self._adapters = copied
        self._store = store
        self._clock_ns = clock_ns
        self._monotonic_ns = monotonic_ns
        self._sleep = sleep

    async def run(self, plan: NmsStatusPlan) -> NmsStatusResult:
        if not isinstance(plan, NmsStatusPlan):
            raise TypeError("status plan must be NmsStatusPlan")
        lease = plan.lease
        started_at_ns = int(self._clock_ns())
        if not lease.issued_at_ns <= started_at_ns < lease.expires_at_ns:
            raise NmsStatusError("NMS_STATUS_LEASE_INACTIVE", "status lease is not active")
        expected_attempts = (
            len(plan.targets)
            * lease.max_poll_cycles
            * max(len(item.profile.sources) for item in plan.targets)
        )
        if expected_attempts > 1_000_000:
            raise NmsStatusError("NMS_STATUS_ATTEMPT_LIMIT", "status attempt bound is too large")
        series: list[NmsHealthSeries] = []
        samples: list[NmsNormalizedSample] = []
        attempts: list[NmsPollAttempt] = []
        audits: list[NmsStatusAuditEvent] = []
        current_source: dict[tuple[str, str], str] = {}
        current_series: dict[tuple[str, str], NmsHealthSeries] = {}
        last_sample: dict[tuple[str, str], NmsNormalizedSample] = {}
        generations: dict[tuple[str, str], int] = {}
        run_start_monotonic = int(self._monotonic_ns())
        cycles = 0
        stop_reason = "poll_limit_reached"
        for cycle_index in range(lease.max_poll_cycles):
            scheduled_ns = run_start_monotonic + cycle_index * lease.interval_ns
            delay_ns = scheduled_ns - int(self._monotonic_ns())
            if delay_ns > 0:
                await self._sleep(delay_ns / 1_000_000_000)
            if int(self._clock_ns()) >= lease.expires_at_ns:
                stop_reason = "lease_expired"
                break
            for target in plan.targets:
                if int(self._clock_ns()) >= lease.expires_at_ns:
                    stop_reason = "lease_expired"
                    break
                await self._poll_target(
                    plan,
                    target,
                    cycle_index,
                    series,
                    samples,
                    attempts,
                    audits,
                    current_source,
                    current_series,
                    last_sample,
                    generations,
                )
            if stop_reason == "lease_expired":
                break
            cycles += 1
        completed_at_ns = int(self._clock_ns())
        if completed_at_ns >= lease.expires_at_ns:
            stop_reason = "lease_expired"
        audits.append(
            self._audit(
                plan,
                event_type="polling_stopped",
                device_id=None,
                kpi_id=None,
                previous_source_id=None,
                source_id=None,
                previous_series_id=None,
                series_id=None,
                mapping_id=None,
                reason_code=stop_reason,
                at_ns=completed_at_ns,
                ordinal=len(audits),
            )
        )
        views = tuple(
            self._view(
                target,
                current_source.get((target.device_id, target.profile.kpi_id)),
                current_series.get((target.device_id, target.profile.kpi_id)),
                last_sample.get((target.device_id, target.profile.kpi_id)),
                completed_at_ns,
                lease,
                stop_reason,
            )
            for target in plan.targets
        )
        result = NmsStatusResult(
            project_id=plan.project_id,
            run_id=lease.run_id,
            lease_id=lease.lease_id,
            plan_sha256=plan.plan_sha256,
            stop_reason=stop_reason,
            poll_cycles=cycles,
            series=tuple(series),
            samples=tuple(samples),
            attempts=tuple(attempts),
            audits=tuple(audits),
            views=views,
            started_at_ns=started_at_ns,
            completed_at_ns=completed_at_ns,
        )
        self._store.put(result)
        return result

    async def _poll_target(
        self,
        plan: NmsStatusPlan,
        target: NmsKpiTarget,
        cycle_index: int,
        series: list[NmsHealthSeries],
        samples: list[NmsNormalizedSample],
        attempts: list[NmsPollAttempt],
        audits: list[NmsStatusAuditEvent],
        current_source: dict[tuple[str, str], str],
        current_series: dict[tuple[str, str], NmsHealthSeries],
        last_sample: dict[tuple[str, str], NmsNormalizedSample],
        generations: dict[tuple[str, str], int],
    ) -> None:
        profile = target.profile
        identity = (target.device_id, profile.kpi_id)
        primary = profile.sources[0]
        lease_remaining_ns = plan.lease.expires_at_ns - int(self._clock_ns())
        budget_deadline_ns = int(self._monotonic_ns()) + min(
            plan.lease.poll_budget_ns,
            max(0, lease_remaining_ns),
        )
        for source_index, source in enumerate(profile.sources):
            mapping: NmsSourceEquivalence | None = None
            if source_index > 0:
                mapping = profile.equivalence(primary.source_id, source.source_id)
                if mapping is None:
                    now_ns = int(self._clock_ns())
                    attempts.append(
                        NmsPollAttempt(
                            target.device_id,
                            profile.kpi_id,
                            source.source_id,
                            cycle_index,
                            NmsPollAttemptStatus.FALLBACK_BLOCKED,
                            "equivalence_mapping_missing",
                            None,
                            now_ns,
                            now_ns,
                            budget_deadline_ns,
                        )
                    )
                    audits.append(
                        self._audit(
                            plan,
                            event_type="fallback_blocked",
                            device_id=target.device_id,
                            kpi_id=profile.kpi_id,
                            previous_source_id=primary.source_id,
                            source_id=source.source_id,
                            previous_series_id=None,
                            series_id=None,
                            mapping_id=None,
                            reason_code="equivalence_mapping_missing",
                            at_ns=now_ns,
                            ordinal=len(audits),
                        )
                    )
                    continue
            adapter = self._adapters.get(source.source_id)
            attempt_started_ns = int(self._clock_ns())
            remaining_ns = budget_deadline_ns - int(self._monotonic_ns())
            if adapter is None or remaining_ns <= 0:
                status = (
                    NmsPollAttemptStatus.SOURCE_ERROR
                    if adapter is None
                    else NmsPollAttemptStatus.BUDGET_EXCEEDED
                )
                reason = "adapter_unavailable" if adapter is None else "poll_budget_exceeded"
                attempts.append(
                    NmsPollAttempt(
                        target.device_id,
                        profile.kpi_id,
                        source.source_id,
                        cycle_index,
                        status,
                        reason,
                        None if mapping is None else mapping.mapping_id,
                        attempt_started_ns,
                        int(self._clock_ns()),
                        budget_deadline_ns,
                    )
                )
                continue
            request = NmsSourceRequest(
                project_id=plan.project_id,
                run_id=plan.lease.run_id,
                lease_id=plan.lease.lease_id,
                device_id=target.device_id,
                kpi_id=profile.kpi_id,
                source_id=source.source_id,
                source_kind=source.source_kind,
                query_sha256=source.query_sha256,
                cycle_index=cycle_index,
                absolute_budget_deadline_ns=budget_deadline_ns,
            )
            try:
                sample = await asyncio.wait_for(
                    adapter.poll(request),
                    timeout=remaining_ns / 1_000_000_000,
                )
                if not isinstance(sample, NmsSourceSample):
                    raise NmsStatusError(
                        "NMS_STATUS_SOURCE_RESULT_INVALID", "source adapter returned invalid sample"
                    )
                normalized = source.normalization.normalize(sample.value, sample.unit)
            except TimeoutError:
                attempts.append(
                    NmsPollAttempt(
                        target.device_id,
                        profile.kpi_id,
                        source.source_id,
                        cycle_index,
                        NmsPollAttemptStatus.BUDGET_EXCEEDED,
                        "poll_budget_exceeded",
                        None if mapping is None else mapping.mapping_id,
                        attempt_started_ns,
                        int(self._clock_ns()),
                        budget_deadline_ns,
                    )
                )
                continue
            except Exception as cause:
                reason = cause.code if isinstance(cause, NmsStatusError) else "source_poll_failed"
                attempts.append(
                    NmsPollAttempt(
                        target.device_id,
                        profile.kpi_id,
                        source.source_id,
                        cycle_index,
                        NmsPollAttemptStatus.SOURCE_ERROR,
                        reason,
                        None if mapping is None else mapping.mapping_id,
                        attempt_started_ns,
                        int(self._clock_ns()),
                        budget_deadline_ns,
                    )
                )
                continue
            completed_ns = int(self._clock_ns())
            attempts.append(
                NmsPollAttempt(
                    target.device_id,
                    profile.kpi_id,
                    source.source_id,
                    cycle_index,
                    NmsPollAttemptStatus.SUCCESS,
                    "sample_normalized",
                    None if mapping is None else mapping.mapping_id,
                    attempt_started_ns,
                    completed_ns,
                    budget_deadline_ns,
                )
            )
            previous_source = current_source.get(identity)
            active_series = current_series.get(identity)
            if active_series is None or previous_source != source.source_id:
                if previous_source is not None and previous_source != source.source_id:
                    mapping = mapping or profile.equivalence(previous_source, source.source_id)
                    if mapping is None:
                        raise AssertionError("source transition lacks an equivalence mapping")
                generation = generations.get(identity, 0) + 1
                generations[identity] = generation
                new_series = NmsHealthSeries(
                    series_id=_json_hash(
                        {
                            "device_id": target.device_id,
                            "generation": generation,
                            "kpi_id": profile.kpi_id,
                            "profile_sha256": profile.profile_sha256,
                            "run_id": plan.lease.run_id,
                            "source_id": source.source_id,
                        }
                    ),
                    device_id=target.device_id,
                    kpi_id=profile.kpi_id,
                    source_id=source.source_id,
                    source_kind=source.source_kind,
                    profile_sha256=profile.profile_sha256,
                    normalization_rule_sha256=source.normalization.rule_sha256,
                    generation=generation,
                    started_at_ns=completed_ns,
                    continuous_from_series_id=None,
                )
                series.append(new_series)
                audits.append(
                    self._audit(
                        plan,
                        event_type="series_started" if active_series is None else "source_changed",
                        device_id=target.device_id,
                        kpi_id=profile.kpi_id,
                        previous_source_id=previous_source,
                        source_id=source.source_id,
                        previous_series_id=None
                        if active_series is None
                        else active_series.series_id,
                        series_id=new_series.series_id,
                        mapping_id=None if mapping is None else mapping.mapping_id,
                        reason_code=(
                            "initial_source"
                            if active_series is None
                            else "fallback_source_selected"
                        ),
                        at_ns=completed_ns,
                        ordinal=len(audits),
                    )
                )
                current_source[identity] = source.source_id
                current_series[identity] = new_series
                active_series = new_series
            assert active_series is not None
            normalized_text = _decimal_text(normalized)
            source_value = _decimal_text(_decimal(sample.value, "source sample value"))
            normalized_sample = NmsNormalizedSample(
                series_id=active_series.series_id,
                device_id=target.device_id,
                kpi_id=profile.kpi_id,
                source_id=source.source_id,
                normalized_value=normalized_text,
                output_unit=profile.output_unit,
                observed_at_ns=sample.observed_at_ns,
                received_at_ns=completed_ns,
                source_sample_id_sha256=hashlib.sha256(
                    sample.source_sample_id.encode("utf-8")
                ).hexdigest(),
                raw_value_sha256=hashlib.sha256(
                    f"{source_value}|{sample.unit}".encode()
                ).hexdigest(),
            )
            samples.append(normalized_sample)
            last_sample[identity] = normalized_sample
            return

    def _view(
        self,
        target: NmsKpiTarget,
        source_id: str | None,
        series: NmsHealthSeries | None,
        sample: NmsNormalizedSample | None,
        now_ns: int,
        lease: NmsPollLease,
        stop_reason: str,
    ) -> NmsKpiStatusView:
        if stop_reason == "lease_expired":
            state = NmsStatusState.STALE
            stale_reason = "lease_expired"
        elif stop_reason == "poll_limit_reached":
            state = NmsStatusState.STALE
            stale_reason = "polling_stopped"
        elif sample is None:
            state = NmsStatusState.UNKNOWN
            stale_reason = "no_valid_sample"
        elif now_ns - sample.received_at_ns >= lease.stale_after_ns:
            state = NmsStatusState.STALE
            stale_reason = "stale_threshold_exceeded"
        else:
            state = NmsStatusState.FRESH
            stale_reason = None
        return NmsKpiStatusView(
            device_id=target.device_id,
            kpi_id=target.profile.kpi_id,
            profile_sha256=target.profile.profile_sha256,
            state=state,
            stale_reason=stale_reason,
            source_id=source_id,
            series_id=None if series is None else series.series_id,
            normalized_value=None if sample is None else sample.normalized_value,
            output_unit=target.profile.output_unit,
            last_observed_at_ns=None if sample is None else sample.observed_at_ns,
        )

    @staticmethod
    def _audit(
        plan: NmsStatusPlan,
        *,
        event_type: str,
        device_id: str | None,
        kpi_id: str | None,
        previous_source_id: str | None,
        source_id: str | None,
        previous_series_id: str | None,
        series_id: str | None,
        mapping_id: str | None,
        reason_code: str,
        at_ns: int,
        ordinal: int,
    ) -> NmsStatusAuditEvent:
        event_id = _json_hash(
            {
                "at_ns": at_ns,
                "device_id": device_id,
                "event_type": event_type,
                "kpi_id": kpi_id,
                "lease_id": plan.lease.lease_id,
                "ordinal": ordinal,
                "run_id": plan.lease.run_id,
                "series_id": series_id,
                "source_id": source_id,
            }
        )
        return NmsStatusAuditEvent(
            event_id=event_id,
            event_type=event_type,
            project_id=plan.project_id,
            run_id=plan.lease.run_id,
            lease_id=plan.lease.lease_id,
            device_id=device_id,
            kpi_id=kpi_id,
            previous_source_id=previous_source_id,
            source_id=source_id,
            previous_series_id=previous_series_id,
            series_id=series_id,
            mapping_id=mapping_id,
            reason_code=reason_code,
            at_ns=at_ns,
        )


def _decimal(value: Decimal | int | str, label: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, Decimal | int | str):
        raise ValueError(f"{label} must be Decimal-compatible")
    try:
        result = Decimal(value)
    except (InvalidOperation, ValueError) as cause:
        raise ValueError(f"{label} is invalid") from cause
    if not result.is_finite():
        raise ValueError(f"{label} must be finite")
    return result


def _decimal_text(value: Decimal) -> str:
    normalized = value.normalize()
    if normalized == 0:
        return "0"
    return format(normalized, "f")


def _text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required")


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(item not in "0123456789abcdef" for item in value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _json_hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
