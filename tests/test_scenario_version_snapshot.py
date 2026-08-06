from __future__ import annotations

import asyncio
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import StepState
from netverify.engine import RepositoryRunStateService
from netverify.evidence import RepositoryEvidenceService, SaveScenarioVersion
from netverify.scenario import (
    ActionOutcome,
    ActionRegistration,
    RunScenario,
    ScenarioRunner,
    parse_and_compile_scenario,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7

_SOURCE = """
schema_version: "1.0"
id: immutable-snapshot
name: Immutable snapshot
run_timeout: 2s
safety:
  classes: []
steps:
  - id: inspect
    action: action.inspect
    with:
      marker: ${params.marker}
      address: ${inventory.device.address}
"""


class _Ids:
    def __init__(self) -> None:
        self.value = 0

    def __call__(self) -> str:
        self.value += 1
        return new_uuid7(unix_ms=1_730_000_000_000 + self.value, random_bits=self.value)


class _Clock:
    def __init__(self) -> None:
        self.value = 1_730_000_000_000_000_000

    def __call__(self) -> int:
        self.value += 1
        return self.value


class _GateAdapter:
    def __init__(self, response_marker: str) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.requests = []
        self.response_marker = response_marker

    async def execute(self, request):
        self.requests.append(request)
        self.started.set()
        await self.release.wait()
        return ActionOutcome(
            state=StepState.PASSED,
            reason_code="INSPECTION_COMPLETE",
            outputs={"response_marker": self.response_marker},
        )


class ScenarioVersionSnapshotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.database_path = Path(self.temp.name) / "version-snapshot.sqlite3"
        self.repository = SqliteRepository(self.database_path)
        self.ids = _Ids()
        self.clock = _Clock()
        self.project_id = self.ids()
        self.scenario_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="version-snapshot",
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
        self.actions = {
            "action.inspect": ActionRegistration(
                action="action.inspect",
                capability_id=None,
            )
        }

    def tearDown(self) -> None:
        self.repository.close()
        self.temp.cleanup()

    def _save(self, source: str):
        parsed, definition = parse_and_compile_scenario(
            source,
            actions=self.actions,
            capability_verdicts={},
        )
        record = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.scenario_id,
                schema_version=definition.schema_version,
                canonical_yaml=parsed.canonical_yaml,
                created_by="operator",
            )
        )
        return parsed, definition, record

    async def test_saves_distinct_immutable_content_hash_versions_across_reopen(self) -> None:
        first_parsed, _, first = self._save(_SOURCE)
        second_parsed, _, second = self._save(
            _SOURCE.replace("Immutable snapshot", "Immutable snapshot revision")
        )

        self.assertNotEqual(first.id, second.id)
        self.assertNotEqual(first.sha256, second.sha256)
        self.assertEqual(first.content_yaml, first_parsed.canonical_yaml)
        self.assertEqual(second.content_yaml, second_parsed.canonical_yaml)

        self.repository.close()
        self.repository = SqliteRepository(self.database_path)
        self.assertEqual(self.repository.get_scenario_version(first.id), first)
        self.assertEqual(self.repository.get_scenario_version(second.id), second)

    async def test_run_pins_mutable_inputs_and_reproduces_plan_and_oracle_hashes(self) -> None:
        _, definition, version = self._save(_SOURCE)
        results = []
        manifests = []
        observed_inputs = []

        for mutation in ("changed-one", "changed-two"):
            adapter = _GateAdapter(mutation)
            runner = ScenarioRunner(
                self.states,
                self.evidence,
                adapters={"action.inspect": adapter},
                clock_ns=self.clock,
            )
            parameters = {"marker": "fixed"}
            inventory = {"device": {"address": "192.0.2.10"}}
            effective_config = {"collector": {"window_ms": 500}}
            task = asyncio.create_task(
                runner.run(
                    definition,
                    RunScenario(
                        project_id=self.project_id,
                        scenario_version_id=version.id,
                        test_case_id="CASE-SCENARIO-VERSION-SNAPSHOT",
                        actor="operator",
                        seed=77,
                        parameters=parameters,
                        inventory_snapshot=inventory,
                        effective_config_snapshot=effective_config,
                    ),
                )
            )
            await adapter.started.wait()
            parameters["marker"] = mutation
            inventory["device"]["address"] = "203.0.113.99"
            effective_config["collector"]["window_ms"] = 9999
            adapter.release.set()
            result = await task
            results.append(result)
            manifests.append(json.loads(result.manifest.manifest_json))
            observed_inputs.append(adapter.requests[0].inputs)

        self.assertEqual(
            observed_inputs,
            [
                {"address": "192.0.2.10", "marker": "fixed"},
                {"address": "192.0.2.10", "marker": "fixed"},
            ],
        )
        for payload in manifests:
            self.assertEqual(
                payload["inputs"]["inventory_snapshot"], {"device": {"address": "192.0.2.10"}}
            )
            self.assertEqual(
                payload["inputs"]["effective_config_snapshot"], {"collector": {"window_ms": 500}}
            )
        self.assertEqual(results[0].snapshot.action_plan_hash, results[1].snapshot.action_plan_hash)
        self.assertEqual(results[0].snapshot.oracle_hash, results[1].snapshot.oracle_hash)
        self.assertEqual(
            manifests[0]["inputs"]["action_plan_hash"],
            manifests[1]["inputs"]["action_plan_hash"],
        )
        self.assertEqual(
            manifests[0]["inputs"]["oracle_hash"],
            manifests[1]["inputs"]["oracle_hash"],
        )
        self.assertNotEqual(
            manifests[0]["observations"]["response_snapshot"],
            manifests[1]["observations"]["response_snapshot"],
        )
        self.assertNotEqual(results[0].run.id, results[1].run.id)
        self.assertNotEqual(results[0].run.started_at_ns, results[1].run.started_at_ns)
        self.assertTrue(self.evidence.verify_manifest(results[0].run.id).valid)
        self.assertTrue(self.evidence.verify_manifest(results[1].run.id).valid)


if __name__ == "__main__":
    unittest.main()
