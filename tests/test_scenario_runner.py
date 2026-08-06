from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState, SafetyClass, StepState
from netverify.engine import RepositoryRunStateService, ScenarioRecoveryCoordinator
from netverify.evidence import RepositoryEvidenceService, SaveScenarioVersion
from netverify.scenario import (
    ActionOutcome,
    ActionRegistration,
    RunScenario,
    ScenarioApprovalContext,
    ScenarioApprovalError,
    ScenarioLimits,
    ScenarioRunner,
    issue_scenario_approval,
    parse_and_compile_scenario,
)
from netverify.storage import ProjectRecord, SqliteRepository, canonical_json, new_uuid7


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_700_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._next = 1_720_700_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


class _Adapter:
    def __init__(self) -> None:
        self.calls = []

    async def execute(self, request):
        self.calls.append(request)
        if request.action == "event.await" and request.attempt == 1:
            return ActionOutcome(
                state=StepState.ERROR,
                reason_code="TRANSIENT_FAILURE",
                error_code="TRANSIENT",
            )
        if request.action == "action.fail":
            return ActionOutcome(
                state=StepState.FAILED,
                reason_code="DUT_REJECTED",
                error_code="DUT_REJECTED",
            )
        if request.action == "action.slow":
            await asyncio.sleep(0.1)
        return ActionOutcome(
            state=StepState.PASSED,
            reason_code="ACTION_COMPLETED",
            outputs={"observed": request.inputs.get("value")},
        )


class _RunnerCrash(BaseException):
    pass


class _CrashingAdapter:
    def __init__(self) -> None:
        self.side_effect_started = False

    async def execute(self, request):
        self.side_effect_started = True
        raise _RunnerCrash()


def _actions():
    return {
        name: ActionRegistration(
            action=name,
            capability_id="CAP.UNSUPPORTED" if name == "action.unsupported" else None,
            safety_classes=(
                frozenset({SafetyClass.CONFIGURATION_CHANGE})
                if name == "action.change"
                else frozenset()
            ),
            retryable_error_codes=(
                frozenset({"TRANSIENT"}) if name == "event.await" else frozenset()
            ),
        )
        for name in (
            "action.ok",
            "event.await",
            "action.fail",
            "action.slow",
            "action.unsupported",
            "action.crash",
            "action.compensate",
            "action.change",
        )
    }


def _source(*, steps: str, cleanup: str = "") -> str:
    return f"""
schema_version: "1.0"
id: runner-fixture
name: Runner fixture
run_timeout: 2s
safety:
  classes: []
setup:
  - id: setup
    action: action.ok
steps:
{steps}
assertions:
  - id: final
    action: action.ok
cleanup:
{cleanup or "  - id: cleanup\n    action: action.ok"}
"""


class ScenarioRunnerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.repository = SqliteRepository(
            Path(self._temporary_directory.name) / "scenario-runner.sqlite3"
        )
        self.ids = _IdSequence()
        self.clock = _Clock()
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="scenario-runner",
                owner="operator",
                timezone="UTC",
            )
        )
        self.states = RepositoryRunStateService(
            self.repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        self.evidence = RepositoryEvidenceService(
            self.repository,
            self.repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        self.adapter = _Adapter()
        self.sleeps = []

        async def fake_sleep(delay):
            self.sleeps.append(delay)

        self.runner = ScenarioRunner(
            self.states,
            self.evidence,
            adapters={name: self.adapter for name in _actions()},
            sleep=fake_sleep,
            clock_ns=self.clock,
        )

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    async def _run(self, source: str, *, verdicts=None):
        parsed, definition = parse_and_compile_scenario(
            source,
            actions=_actions(),
            capability_verdicts=verdicts or {},
        )
        scenario = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version=definition.schema_version,
                canonical_yaml=parsed.canonical_yaml,
                created_by="operator",
            )
        )
        result = await self.runner.run(
            definition,
            RunScenario(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                test_case_id="CASE-SCENARIO-RUNNER",
                actor="operator",
                seed=42,
                parameters={"enabled": True},
                inventory_snapshot={"devices": []},
            ),
        )
        return result

    async def test_executes_structure_retry_cleanup_and_commits_manifest(self) -> None:
        source = _source(
            steps="""  - id: ordered
    action: sequence
    steps:
      - id: retry
        action: event.await
        retry:
          max_attempts: 2
          backoff_ms: 5
          jitter_ms: 5
          error_codes: [TRANSIENT]
      - id: parallel
        action: parallel
        steps:
          - id: parallel-a
            action: action.ok
          - id: parallel-b
            action: action.ok
  - id: choice
    action: branch
    when:
      path: params.enabled
      op: eq
      value: true
    then:
      - id: selected
        action: action.ok
    else:
      - id: rejected
        action: action.fail
  - id: matrix
    action: for_each
    items: [one, two]
    steps:
      - id: item
        action: action.ok
        with:
          value: ${item.value}
"""
        )

        result = await self._run(source)
        verification = self.evidence.verify_manifest(result.run.id)
        payload = json.loads(result.manifest.manifest_json)
        records = {record.step_key: record for record in result.steps}

        self.assertEqual(result.run.state, RunState.PASSED.value)
        self.assertEqual(result.run.cleanup_status, "SUCCEEDED")
        self.assertTrue(verification.valid)
        self.assertEqual(records["retry"].attempts, 2)
        self.assertEqual(records["rejected"].state, StepState.SKIPPED.value)
        self.assertEqual(records["matrix[0].item"].state, StepState.PASSED.value)
        self.assertEqual(records["matrix[1].item"].state, StepState.PASSED.value)
        self.assertEqual(len(self.sleeps), 1)
        self.assertGreaterEqual(self.sleeps[0], 0.005)
        self.assertLessEqual(self.sleeps[0], 0.010)
        self.assertEqual(payload["run"]["state"], RunState.PASSED.value)
        self.assertTrue(all(step["state"] != "PENDING" for step in payload["steps"]))
        called_keys = [request.step_key for request in self.adapter.calls]
        self.assertNotIn("rejected", called_keys)
        self.assertEqual(called_keys.count("retry"), 2)
        self.assertTrue(all(request.seed == 42 for request in self.adapter.calls))
        self.assertLess(called_keys.index("setup"), called_keys.index("retry"))
        self.assertLess(called_keys.index("retry"), called_keys.index("selected"))
        self.assertLess(called_keys.index("selected"), called_keys.index("final"))
        self.assertLess(called_keys.index("final"), called_keys.index("cleanup"))

    async def test_retry_jitter_is_deterministic_for_the_same_seed(self) -> None:
        source = _source(
            steps="""  - id: wait
    action: event.await
    retry:
      max_attempts: 2
      backoff_ms: 7
      jitter_ms: 9
      error_codes: [TRANSIENT]
"""
        )

        await self._run(source)
        first_delays = list(self.sleeps)
        self.sleeps.clear()
        self.adapter.calls.clear()
        await self._run(source)

        self.assertEqual(self.sleeps, first_delays)
        self.assertEqual(len(self.sleeps), 1)

    async def test_unsupported_abort_never_calls_an_adapter(self) -> None:
        result = await self._run(
            _source(
                steps="""  - id: unavailable
    action: action.unsupported
"""
            ),
            verdicts={"CAP.UNSUPPORTED": "absent"},
        )

        records = {record.step_key: record for record in result.steps}
        self.assertEqual(result.run.state, RunState.ABORTED.value)
        self.assertEqual(result.run.terminal_reason_code, "CAPABILITY_UNSUPPORTED")
        self.assertEqual(records["unavailable"].state, StepState.NOT_APPLICABLE.value)
        self.assertEqual(self.adapter.calls, [])
        self.assertTrue(self.evidence.verify_manifest(result.run.id).valid)

    async def test_safety_approval_is_checked_before_run_or_adapter_side_effect(self) -> None:
        source = _source(
            steps="""  - id: change
    action: action.change
"""
        ).replace("classes: []", "classes: [CONFIGURATION_CHANGE]")
        parsed, definition = parse_and_compile_scenario(
            source,
            actions=_actions(),
            capability_verdicts={},
        )
        scenario = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version=definition.schema_version,
                canonical_yaml=parsed.canonical_yaml,
                created_by="operator",
            )
        )
        parameters = {"enabled": True}
        inventory = {"devices": []}
        policy_hash = "4" * 64
        fixture_hash = "5" * 64
        context = ScenarioApprovalContext(
            scenario_hash=scenario.sha256,
            parameter_hash=hashlib.sha256(canonical_json(parameters).encode()).hexdigest(),
            inventory_hash=hashlib.sha256(canonical_json(inventory).encode()).hexdigest(),
            policy_hash=policy_hash,
            fixture_hash=fixture_hash,
            safety_classes=definition.derived_safety_classes,
        )
        issued_at_ns = self.clock()
        approval = issue_scenario_approval(
            context,
            approver="operator",
            issued_at_ns=issued_at_ns,
            expires_at_ns=issued_at_ns + 10_000,
        )

        with self.assertRaises(ScenarioApprovalError) as changed:
            await self.runner.run(
                definition,
                RunScenario(
                    project_id=self.project_id,
                    scenario_version_id=scenario.id,
                    test_case_id="CASE-SCENARIO-SAFETY",
                    actor="operator",
                    seed=42,
                    parameters={"enabled": False},
                    inventory_snapshot=inventory,
                    policy_hash=policy_hash,
                    fixture_hash=fixture_hash,
                    approval=approval,
                ),
            )
        self.assertEqual(changed.exception.code, "SCENARIO_APPROVAL_CONTEXT_CHANGED")
        self.assertEqual(self.states.list_runs(self.project_id), ())
        self.assertEqual(self.adapter.calls, [])

        result = await self.runner.run(
            definition,
            RunScenario(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                test_case_id="CASE-SCENARIO-SAFETY",
                actor="operator",
                seed=42,
                parameters=parameters,
                inventory_snapshot=inventory,
                policy_hash=policy_hash,
                fixture_hash=fixture_hash,
                approval=approval,
            ),
        )
        self.assertEqual(result.run.state, RunState.PASSED.value)
        self.assertEqual(result.run.approval_binding_hash, approval.binding_hash)
        self.assertEqual(result.run.approval_policy_hash, policy_hash)
        self.assertEqual(result.run.approval_expires_at_ns, approval.expires_at_ns)
        self.assertIn("change", [request.step_key for request in self.adapter.calls])

    async def test_unsupported_not_applicable_is_not_reported_as_passed(self) -> None:
        result = await self._run(
            _source(
                steps="""  - id: unavailable
    action: action.unsupported
    on_unsupported: not_applicable
"""
            ),
            verdicts={"CAP.UNSUPPORTED": "unsupported"},
        )

        records = {record.step_key: record for record in result.steps}
        self.assertEqual(result.run.state, RunState.INCONCLUSIVE.value)
        self.assertEqual(records["unavailable"].state, StepState.NOT_APPLICABLE.value)
        self.assertNotIn(
            "unavailable",
            [request.step_key for request in self.adapter.calls],
        )

    async def test_step_timeout_runs_cleanup_and_records_tool_timeout(self) -> None:
        result = await self._run(
            _source(
                steps="""  - id: slow
    action: action.slow
    timeout: 1ms
"""
            )
        )

        records = {record.step_key: record for record in result.steps}
        self.assertEqual(result.run.state, RunState.ERROR.value)
        self.assertEqual(records["slow"].state, StepState.TIMED_OUT.value)
        self.assertEqual(records["slow"].timeout_owner, "TOOL")
        self.assertEqual(records["cleanup"].state, StepState.PASSED.value)

    async def test_regex_runtime_limit_becomes_bounded_step_error_and_runs_cleanup(self) -> None:
        source = _source(
            steps="""  - id: regex-choice
    action: branch
    when:
      path: params.marker
      op: matches
      value: "^a+$"
    then:
      - id: selected
        action: action.ok
    else:
      - id: rejected
        action: action.ok
"""
        )
        parsed, definition = parse_and_compile_scenario(
            source,
            actions=_actions(),
            capability_verdicts={},
            scenario_limits=ScenarioLimits(max_regex_input_length=4),
        )
        scenario = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version=definition.schema_version,
                canonical_yaml=parsed.canonical_yaml,
                created_by="operator",
            )
        )

        result = await self.runner.run(
            definition,
            RunScenario(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                test_case_id="CASE-SCENARIO-BOUNDS",
                actor="operator",
                seed=42,
                parameters={"marker": "a" * 5},
                inventory_snapshot={"devices": []},
            ),
        )

        records = {record.step_key: record for record in result.steps}
        called = [request.step_key for request in self.adapter.calls]
        self.assertEqual(result.run.state, RunState.ERROR.value)
        self.assertEqual(records["regex-choice"].state, StepState.ERROR.value)
        self.assertEqual(records["regex-choice"].reason_code, "SCENARIO_REGEX_INPUT_LIMIT")
        self.assertNotIn("selected", called)
        self.assertNotIn("rejected", called)
        self.assertEqual(records["cleanup"].state, StepState.PASSED.value)

    async def test_cleanup_failure_aborts_even_after_main_failure(self) -> None:
        result = await self._run(
            _source(
                steps="""  - id: main-failure
    action: action.fail
""",
                cleanup="""  - id: cleanup-failure
    action: action.fail""",
            )
        )

        records = {record.step_key: record for record in result.steps}
        self.assertEqual(result.run.state, RunState.ABORTED.value)
        self.assertEqual(result.run.cleanup_status, "FAILED")
        self.assertEqual(result.run.terminal_reason_code, "CLEANUP_FAILED")
        self.assertEqual(records["final"].state, StepState.SKIPPED.value)
        self.assertEqual(records["cleanup-failure"].state, StepState.FAILED.value)

    async def test_compensation_and_cleanup_are_planned_before_crashing_side_effect(
        self,
    ) -> None:
        recovery = ScenarioRecoveryCoordinator(
            self.repository,
            adapters={},
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        crash = _CrashingAdapter()
        self.runner = ScenarioRunner(
            self.states,
            self.evidence,
            adapters={
                **{name: self.adapter for name in _actions()},
                "action.crash": crash,
            },
            recovery=recovery,
        )
        source = _source(
            steps="""  - id: destructive
    action: action.crash
    idempotency_key: destructive-operation
    compensation: action.compensate
"""
        )

        with self.assertRaises(_RunnerCrash):
            await self._run(source)

        run = self.states.list_runs(self.project_id)[0]
        actions = self.repository.list_recovery_actions(run.id)
        by_action = {record.action: record for record in actions}
        records = {record.step_key: record for record in self.states.list_steps(run.id)}
        self.assertTrue(crash.side_effect_started)
        self.assertEqual(run.state, RunState.RUNNING.value)
        self.assertEqual(records["destructive"].state, StepState.RUNNING.value)
        self.assertEqual(
            set(by_action),
            {"action.compensate", "action.ok"},
        )
        self.assertEqual(by_action["action.compensate"].state, "PLANNED")
        self.assertEqual(by_action["action.ok"].state, "PLANNED")


if __name__ == "__main__":
    unittest.main()
