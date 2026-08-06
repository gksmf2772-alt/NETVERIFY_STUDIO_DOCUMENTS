from __future__ import annotations

import unittest

from netverify.domain import SafetyClass
from netverify.scenario import (
    ActionRegistration,
    ScenarioLimits,
    ScenarioValidationError,
    compile_scenario,
)


def _actions():
    return {
        "resource.start": ActionRegistration(
            action="resource.start",
            capability_id="CAP.SYSLOG.COLLECTOR.UDP.BASE",
            safety_classes=frozenset({SafetyClass.EXTERNAL_LISTENER}),
            idempotent=False,
        ),
        "resource.stop": ActionRegistration(
            action="resource.stop",
            capability_id="CAP.SYSLOG.COLLECTOR.UDP.BASE",
            safety_classes=frozenset({SafetyClass.EXTERNAL_LISTENER}),
        ),
        "event.await": ActionRegistration(
            action="event.await",
            capability_id="CAP.SCENARIO.EVENT.MATCHER",
            safety_classes=frozenset(),
            retryable_error_codes=frozenset({"COLLECTOR_NOT_READY"}),
        ),
        "assert.equals": ActionRegistration(
            action="assert.equals",
            capability_id=None,
        ),
    }


def _document():
    return {
        "schema_version": "1.0",
        "id": "scenario-model-fixture",
        "name": "Scenario model fixture",
        "run_timeout": "120s",
        "parameters": {"marker": {"type": "string"}},
        "safety": {"classes": ["EXTERNAL_LISTENER"]},
        "resources": [],
        "setup": [
            {
                "id": "listener-start",
                "action": "resource.start",
                "target": "${params.listener}",
                "timeout": "5s",
            }
        ],
        "steps": [
            {
                "id": "ordered",
                "action": "sequence",
                "steps": [
                    {
                        "id": "wait",
                        "action": "event.await",
                        "with": {"marker": "${params.marker}"},
                        "retry": {
                            "max_attempts": 2,
                            "backoff_ms": 10,
                            "jitter_ms": 5,
                            "error_codes": ["COLLECTOR_NOT_READY"],
                        },
                    },
                    {
                        "id": "fanout",
                        "action": "parallel",
                        "steps": [
                            {
                                "id": "assert-a",
                                "action": "assert.equals",
                            },
                            {
                                "id": "assert-b",
                                "action": "assert.equals",
                            },
                        ],
                    },
                ],
            },
            {
                "id": "choice",
                "action": "branch",
                "when": {"path": "params.enabled", "op": "eq", "value": True},
                "then": [{"id": "enabled", "action": "assert.equals"}],
                "else": [{"id": "disabled", "action": "assert.equals"}],
            },
            {
                "id": "matrix",
                "action": "for_each",
                "items": ["one", "two"],
                "steps": [
                    {
                        "id": "assert-item",
                        "action": "assert.equals",
                        "with": {"actual": "${item.value}"},
                    }
                ],
            },
        ],
        "assertions": [{"id": "final", "action": "assert.equals"}],
        "cleanup": [
            {
                "id": "listener-stop",
                "action": "resource.stop",
                "continue_on_error": True,
            }
        ],
    }


class ScenarioModelTests(unittest.TestCase):
    def test_compiler_supports_bounded_structure_and_derives_safety_union(self) -> None:
        definition = compile_scenario(
            _document(),
            actions=_actions(),
            capability_verdicts={
                "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                "CAP.SYSLOG.COLLECTOR.UDP.BASE": "interop-verified",
            },
        )

        self.assertEqual(definition.schema_version, "1.0")
        self.assertEqual(definition.run_timeout_ms, 120_000)
        self.assertEqual(
            definition.derived_safety_classes,
            frozenset({SafetyClass.EXTERNAL_LISTENER}),
        )
        self.assertEqual(definition.declared_safety_classes, definition.derived_safety_classes)
        self.assertEqual(
            [step.key for step in definition.all_steps if "assert-item" in step.key],
            ["matrix[0].assert-item", "matrix[1].assert-item"],
        )
        wait = next(step for step in definition.all_steps if step.key == "wait")
        self.assertEqual(wait.retry.max_attempts, 2)
        self.assertEqual(wait.retry.error_codes, ("COLLECTOR_NOT_READY",))

    def test_missing_derived_safety_class_is_rejected(self) -> None:
        document = _document()
        document["safety"] = {"classes": []}

        with self.assertRaises(ScenarioValidationError) as caught:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={
                    "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                    "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                },
            )

        self.assertEqual(caught.exception.code, "SCENARIO_SAFETY_CLASS_MISSING")
        self.assertEqual(caught.exception.path, "$.safety.classes")

    def test_capability_verdict_is_bound_to_each_leaf_policy(self) -> None:
        definition = compile_scenario(
            _document(),
            actions=_actions(),
            capability_verdicts={
                "CAP.SCENARIO.EVENT.MATCHER": "unsupported",
                "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
            },
        )
        wait = next(step for step in definition.all_steps if step.key == "wait")

        self.assertFalse(wait.capability_supported)
        self.assertEqual(wait.on_unsupported, "abort")

        document = _document()
        document["steps"][0]["steps"][0]["on_unsupported"] = "not_applicable"
        not_applicable = compile_scenario(
            document,
            actions=_actions(),
            capability_verdicts={
                "CAP.SCENARIO.EVENT.MATCHER": "unsupported",
                "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
            },
        )
        wait = next(step for step in not_applicable.all_steps if step.key == "wait")
        self.assertEqual(wait.on_unsupported, "not_applicable")

    def test_non_idempotent_retry_requires_binding_and_compensation(self) -> None:
        document = _document()
        document["setup"][0]["retry"] = {
            "max_attempts": 2,
            "error_codes": [],
        }

        with self.assertRaises(ScenarioValidationError) as caught:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={
                    "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                    "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                },
            )

        self.assertEqual(
            caught.exception.code,
            "SCENARIO_NON_IDEMPOTENT_RETRY_FORBIDDEN",
        )

        document["setup"][0]["idempotency_key"] = "start-listener"
        document["setup"][0]["compensation"] = "resource.stop"
        compiled = compile_scenario(
            document,
            actions=_actions(),
            capability_verdicts={
                "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
            },
        )
        self.assertEqual(compiled.setup[0].retry.max_attempts, 2)

    def test_hard_limits_fail_before_an_action_can_run(self) -> None:
        document = _document()
        document["steps"][2]["items"] = ["one", "two", "three"]

        with self.assertRaises(ScenarioValidationError) as for_each:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={
                    "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                    "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                },
                limits=ScenarioLimits(max_for_each_items=2),
            )

        self.assertEqual(for_each.exception.code, "SCENARIO_FOR_EACH_LIMIT")

        document = _document()
        document["run_timeout"] = "121s"
        with self.assertRaises(ScenarioValidationError) as timeout:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={
                    "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                    "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                },
                limits=ScenarioLimits(max_run_timeout_ms=120_000),
            )
        self.assertEqual(timeout.exception.code, "SCENARIO_TIMEOUT_LIMIT")

    def test_code_templates_and_unknown_actions_are_rejected(self) -> None:
        for value in (
            "{{ dangerous() }}",
            "${params.marker + __import__('os')}",
        ):
            with self.subTest(value=value):
                document = _document()
                document["steps"][0]["steps"][0]["with"] = {"marker": value}
                with self.assertRaises(ScenarioValidationError) as caught:
                    compile_scenario(
                        document,
                        actions=_actions(),
                        capability_verdicts={
                            "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                            "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                        },
                    )
                self.assertIn(
                    caught.exception.code,
                    {
                        "SCENARIO_CODE_EXECUTION_FORBIDDEN",
                        "SCENARIO_EXPRESSION_INVALID",
                    },
                )

        document = _document()
        document["assertions"][0]["action"] = "shell.exec"
        with self.assertRaises(ScenarioValidationError) as action:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={
                    "CAP.SCENARIO.EVENT.MATCHER": "implemented",
                    "CAP.SYSLOG.COLLECTOR.UDP.BASE": "implemented",
                },
            )
        self.assertEqual(action.exception.code, "SCENARIO_ACTION_UNKNOWN")


if __name__ == "__main__":
    unittest.main()
