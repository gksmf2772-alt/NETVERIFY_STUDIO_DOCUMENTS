from __future__ import annotations

import asyncio
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.engine import CreateRun, CreateStepRun, RepositoryRunStateService
from netverify.evidence import RepositoryEvidenceService, SaveScenarioVersion
from netverify.scenario import (
    ActionRequest,
    EventMatcher,
    EventMatcherAdapter,
    EventMatchRequest,
    ScenarioEvent,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        value = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_720_900_000_000 + value, random_bits=value)


class ScenarioEventMatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = TemporaryDirectory()
        self.path = Path(self.temporary.name) / "event-matcher.sqlite3"
        self.repository = SqliteRepository(self.path)
        self.ids = _IdSequence()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="event-matcher",
                owner="operator",
                timezone="UTC",
            )
        )
        evidence = RepositoryEvidenceService(
            self.repository,
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: 100,
        )
        scenario = evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version="1.0",
                canonical_yaml='schema_version: "1.0"\nid: event-matcher\n',
                created_by="operator",
            )
        )
        states = RepositoryRunStateService(
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: 100,
        )
        self.run = states.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                seed=42,
            )
        )
        self.step = states.create_step(
            CreateStepRun(
                run_id=self.run.id,
                step_key="wait",
                action="event.await",
            )
        )
        self.matcher = EventMatcher(
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: 250,
        )

    def tearDown(self) -> None:
        self.repository.close()
        self.temporary.cleanup()

    def _request(self, **changes: object) -> EventMatchRequest:
        values = {
            "run_id": self.run.id,
            "step_id": self.step.id,
            "source": "syslog:collector-a",
            "window_start_ns": 100,
            "window_end_ns": 200,
            "collector_health": "HEALTHY",
            "health_required": True,
            "min_count": 2,
            "max_count": 2,
            "expected_sequence": ("START", "DONE"),
            "within_ns": 50,
        }
        values.update(changes)
        return EventMatchRequest(**values)

    def _events(self) -> tuple[ScenarioEvent, ...]:
        return (
            ScenarioEvent("done", "syslog:collector-a", 140, "DONE"),
            ScenarioEvent("wrong", "trap:collector-b", 120, "START"),
            ScenarioEvent("start", "syslog:collector-a", 100, "START"),
            ScenarioEvent("start", "syslog:collector-a", 105, "START"),
            ScenarioEvent("boundary", "syslog:collector-a", 200, "DONE"),
        )

    def test_source_window_health_count_sequence_within_are_durably_stored(self) -> None:
        result = self.matcher.evaluate(self._request(), self._events())

        self.assertEqual(result.record.verdict, "PASSED")
        self.assertEqual(result.record.matched_count, 2)
        self.assertEqual(result.record.duplicate_count, 1)
        self.assertEqual(result.record.wrong_source_count, 1)
        self.assertEqual(result.record.out_of_window_count, 1)
        self.assertEqual(
            [event.event_id for event in result.matched_events],
            ["start", "done"],
        )

        self.repository.close()
        self.repository = SqliteRepository(self.path)
        reopened = self.repository.get_event_match(result.record.id)
        self.assertEqual(reopened, result.record)
        self.assertEqual(self.repository.list_event_matches(self.run.id), (result.record,))
        self.assertEqual(self.repository.diagnostics.schema_version, 9)

    def test_sequence_health_and_within_fail_without_false_match(self) -> None:
        reversed_events = (
            ScenarioEvent("done-first", "syslog:collector-a", 110, "DONE"),
            ScenarioEvent("start-late", "syslog:collector-a", 120, "START"),
        )
        sequence = self.matcher.evaluate(self._request(), reversed_events)
        self.assertEqual(sequence.record.verdict, "FAILED")
        self.assertEqual(sequence.record.reason_code, "EVENT_SEQUENCE_MISMATCH")

        unknown = self.matcher.evaluate(
            self._request(collector_health="UNKNOWN"),
            self._events(),
        )
        self.assertEqual(unknown.record.verdict, "INCONCLUSIVE")
        self.assertEqual(unknown.record.reason_code, "COLLECTOR_HEALTH_UNKNOWN")

        unhealthy = self.matcher.evaluate(
            self._request(collector_health="UNHEALTHY"),
            self._events(),
        )
        self.assertEqual(unhealthy.record.verdict, "FAILED")
        self.assertEqual(unhealthy.record.reason_code, "COLLECTOR_UNHEALTHY")

        too_slow = self.matcher.evaluate(
            self._request(within_ns=10),
            self._events(),
        )
        self.assertEqual(too_slow.record.verdict, "FAILED")
        self.assertEqual(too_slow.record.reason_code, "EVENT_WITHIN_EXCEEDED")

    def test_event_await_adapter_returns_match_evidence(self) -> None:
        adapter = EventMatcherAdapter(self.matcher, self._events)
        outcome = asyncio.run(
            adapter.execute(
                ActionRequest(
                    run_id=self.run.id,
                    step_id=self.step.id,
                    step_key="wait",
                    action="event.await",
                    target=None,
                    inputs={
                        "source": "syslog:collector-a",
                        "window_start_ns": 100,
                        "window_end_ns": 200,
                        "collector_health": "HEALTHY",
                        "health_required": True,
                        "min_count": 2,
                        "max_count": 2,
                        "expected_sequence": ["START", "DONE"],
                        "within_ns": 50,
                    },
                    attempt=1,
                    idempotency_key="event-await",
                    seed=42,
                )
            )
        )

        self.assertEqual(outcome.state.value, "PASSED")
        self.assertEqual(outcome.outputs["matched_count"], 2)
        self.assertIsNotNone(self.repository.get_event_match(outcome.outputs["evidence_id"]))


if __name__ == "__main__":
    unittest.main()
