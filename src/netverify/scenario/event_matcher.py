"""Deterministic event matching with durable criteria and verdict evidence."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from netverify.domain import StepState
from netverify.storage import (
    EventMatchRecord,
    EventMatchStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .runner import ActionOutcome, ActionRequest

_COLLECTOR_HEALTH = frozenset({"HEALTHY", "UNHEALTHY", "UNKNOWN"})


class EventMatcherError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ScenarioEvent:
    event_id: str
    source: str
    observed_at_ns: int
    sequence_value: str

    def __post_init__(self) -> None:
        for label, value in (
            ("event_id", self.event_id),
            ("source", self.source),
            ("sequence_value", self.sequence_value),
        ):
            _required_text(value, label)
        _non_negative(self.observed_at_ns, "observed_at_ns")


@dataclass(frozen=True, slots=True)
class EventMatchRequest:
    run_id: str
    step_id: str
    source: str
    window_start_ns: int
    window_end_ns: int
    collector_health: str
    health_required: bool
    min_count: int
    max_count: int
    expected_sequence: tuple[str, ...] = ()
    within_ns: int | None = None

    def __post_init__(self) -> None:
        _required_text(self.run_id, "run_id")
        _required_text(self.step_id, "step_id")
        _required_text(self.source, "source")
        _non_negative(self.window_start_ns, "window_start_ns")
        _non_negative(self.window_end_ns, "window_end_ns")
        if self.window_end_ns <= self.window_start_ns:
            raise EventMatcherError("EVENT_WINDOW_INVALID", "event window is invalid")
        if self.collector_health not in _COLLECTOR_HEALTH:
            raise EventMatcherError(
                "EVENT_COLLECTOR_HEALTH_INVALID",
                "collector health is invalid",
            )
        if not isinstance(self.health_required, bool):
            raise EventMatcherError(
                "EVENT_MATCH_INPUT_INVALID",
                "health_required must be boolean",
            )
        _non_negative(self.min_count, "min_count")
        _non_negative(self.max_count, "max_count")
        if self.max_count < self.min_count:
            raise EventMatcherError("EVENT_COUNT_INVALID", "event count range is invalid")
        if not isinstance(self.expected_sequence, tuple) or any(
            not isinstance(value, str) or not value for value in self.expected_sequence
        ):
            raise EventMatcherError(
                "EVENT_SEQUENCE_INVALID",
                "expected sequence must be a tuple of strings",
            )
        if self.within_ns is not None:
            if (
                isinstance(self.within_ns, bool)
                or not isinstance(self.within_ns, int)
                or self.within_ns < 1
            ):
                raise EventMatcherError(
                    "EVENT_WITHIN_INVALID",
                    "within_ns must be a positive integer",
                )


@dataclass(frozen=True, slots=True)
class EventMatchResult:
    record: EventMatchRecord
    matched_events: tuple[ScenarioEvent, ...]


class EventMatcher:
    def __init__(
        self,
        store: EventMatchStore,
        *,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(store, EventMatchStore):
            raise TypeError("store must implement EventMatchStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("event matcher factories must be callable")
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns

    def evaluate(
        self,
        request: EventMatchRequest,
        events: Sequence[ScenarioEvent],
    ) -> EventMatchResult:
        if not isinstance(request, EventMatchRequest):
            raise TypeError("request must be EventMatchRequest")
        if not isinstance(events, Sequence) or any(
            not isinstance(event, ScenarioEvent) for event in events
        ):
            raise TypeError("events must be a sequence of ScenarioEvent")

        wrong_source_count = 0
        out_of_window_count = 0
        duplicate_count = 0
        seen: set[str] = set()
        candidates: list[ScenarioEvent] = []
        for event in events:
            if event.source != request.source:
                wrong_source_count += 1
                continue
            if not request.window_start_ns <= event.observed_at_ns < request.window_end_ns:
                out_of_window_count += 1
                continue
            if event.event_id in seen:
                duplicate_count += 1
                continue
            seen.add(event.event_id)
            candidates.append(event)
        candidates.sort(key=lambda event: (event.observed_at_ns, event.event_id))
        observed_sequence = tuple(event.sequence_value for event in candidates)

        verdict, reason_code = _verdict(request, candidates, observed_sequence)
        record = EventMatchRecord(
            id=self._id_factory(),
            run_id=request.run_id,
            step_id=request.step_id,
            source=request.source,
            window_start_ns=request.window_start_ns,
            window_end_ns=request.window_end_ns,
            collector_health=request.collector_health,
            health_required=int(request.health_required),
            min_count=request.min_count,
            max_count=request.max_count,
            expected_sequence_json=canonical_json(list(request.expected_sequence)),
            within_ns=request.within_ns,
            matched_count=len(candidates),
            matched_event_ids_json=canonical_json([event.event_id for event in candidates]),
            observed_sequence_json=canonical_json(list(observed_sequence)),
            duplicate_count=duplicate_count,
            wrong_source_count=wrong_source_count,
            out_of_window_count=out_of_window_count,
            verdict=verdict,
            reason_code=reason_code,
            evaluated_at_ns=self._clock_ns(),
        )
        try:
            self._store.add_event_match(record)
        except RepositoryError as cause:
            raise EventMatcherError(
                "EVENT_MATCH_STORE_FAILED",
                "event match evidence could not be stored",
            ) from cause
        return EventMatchResult(record=record, matched_events=tuple(candidates))


class EventMatcherAdapter:
    """Scenario ``event.await`` adapter over a bounded event snapshot provider."""

    def __init__(
        self,
        matcher: EventMatcher,
        events: Callable[[], Sequence[ScenarioEvent]],
    ) -> None:
        if not isinstance(matcher, EventMatcher):
            raise TypeError("matcher must be EventMatcher")
        if not callable(events):
            raise TypeError("events must be callable")
        self._matcher = matcher
        self._events = events

    async def execute(self, request: ActionRequest) -> ActionOutcome:
        if not isinstance(request, ActionRequest):
            raise TypeError("request must be ActionRequest")
        try:
            match_request = _request_from_action(request)
            result = self._matcher.evaluate(match_request, self._events())
        except EventMatcherError as cause:
            return ActionOutcome(
                state=StepState.ERROR,
                reason_code=cause.code,
                error_code=cause.code,
            )
        state = {
            "PASSED": StepState.PASSED,
            "FAILED": StepState.FAILED,
            "INCONCLUSIVE": StepState.INCONCLUSIVE,
        }[result.record.verdict]
        return ActionOutcome(
            state=state,
            reason_code=result.record.reason_code,
            outputs={
                "collector_health": result.record.collector_health,
                "evidence_id": result.record.id,
                "matched_count": result.record.matched_count,
                "verdict": result.record.verdict,
            },
        )


def _verdict(
    request: EventMatchRequest,
    candidates: Sequence[ScenarioEvent],
    observed_sequence: tuple[str, ...],
) -> tuple[str, str]:
    if request.health_required and request.collector_health == "UNKNOWN":
        return "INCONCLUSIVE", "COLLECTOR_HEALTH_UNKNOWN"
    if request.collector_health == "UNHEALTHY":
        return "FAILED", "COLLECTOR_UNHEALTHY"
    if not request.min_count <= len(candidates) <= request.max_count:
        return "FAILED", "EVENT_COUNT_MISMATCH"
    if request.expected_sequence and observed_sequence != request.expected_sequence:
        return "FAILED", "EVENT_SEQUENCE_MISMATCH"
    if request.within_ns is not None and len(candidates) > 1:
        elapsed = candidates[-1].observed_at_ns - candidates[0].observed_at_ns
        if elapsed > request.within_ns:
            return "FAILED", "EVENT_WITHIN_EXCEEDED"
    return "PASSED", "EVENT_MATCHED"


def _request_from_action(request: ActionRequest) -> EventMatchRequest:
    inputs: Mapping[str, object] = request.inputs
    expected = inputs.get("expected_sequence", [])
    if not isinstance(expected, list) or any(not isinstance(item, str) for item in expected):
        raise EventMatcherError(
            "EVENT_SEQUENCE_INVALID",
            "expected_sequence must be an array of strings",
        )
    return EventMatchRequest(
        run_id=request.run_id,
        step_id=request.step_id,
        source=_input_text(inputs, "source"),
        window_start_ns=_input_int(inputs, "window_start_ns"),
        window_end_ns=_input_int(inputs, "window_end_ns"),
        collector_health=_input_text(inputs, "collector_health"),
        health_required=_input_bool(inputs, "health_required"),
        min_count=_input_int(inputs, "min_count"),
        max_count=_input_int(inputs, "max_count"),
        expected_sequence=tuple(expected),
        within_ns=_optional_input_int(inputs, "within_ns"),
    )


def _input_text(inputs: Mapping[str, object], name: str) -> str:
    value = inputs.get(name)
    if not isinstance(value, str):
        raise EventMatcherError("EVENT_MATCH_INPUT_INVALID", f"{name} must be a string")
    return value


def _input_int(inputs: Mapping[str, object], name: str) -> int:
    value = inputs.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise EventMatcherError("EVENT_MATCH_INPUT_INVALID", f"{name} must be an integer")
    return value


def _optional_input_int(inputs: Mapping[str, object], name: str) -> int | None:
    value = inputs.get(name)
    if value is None:
        return None
    return _input_int(inputs, name)


def _input_bool(inputs: Mapping[str, object], name: str) -> bool:
    value = inputs.get(name)
    if not isinstance(value, bool):
        raise EventMatcherError("EVENT_MATCH_INPUT_INVALID", f"{name} must be boolean")
    return value


def _required_text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise EventMatcherError("EVENT_MATCH_INPUT_INVALID", f"{label} is required")


def _non_negative(value: int, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EventMatcherError(
            "EVENT_MATCH_INPUT_INVALID",
            f"{label} must be a non-negative integer",
        )
