from __future__ import annotations

import json
import unittest
from pathlib import Path

from netverify.scenario import (
    ActionRegistration,
    BoundedRegexError,
    ScenarioLimits,
    ScenarioValidationError,
    compile_bounded_regex,
    compile_scenario,
)

_ROOT = Path(__file__).resolve().parents[1]


def _actions() -> dict[str, ActionRegistration]:
    return {
        "action.ok": ActionRegistration(
            action="action.ok",
            capability_id=None,
        )
    }


def _document() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "id": "execution-bounds",
        "name": "Execution bounds",
        "run_timeout": "30s",
        "safety": {"classes": []},
        "steps": [
            {
                "id": "choice",
                "action": "branch",
                "when": {
                    "path": "params.marker",
                    "op": "matches",
                    "value": "^event-[0-9]{1,4}$",
                },
                "then": [{"id": "selected", "action": "action.ok"}],
                "else": [{"id": "rejected", "action": "action.ok"}],
            }
        ],
    }


class ScenarioExecutionBoundsTests(unittest.TestCase):
    def test_schema_and_semantic_limits_are_hard_bounded(self) -> None:
        schema = json.loads((_ROOT / "schemas/scenario.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$defs"]["steps"]["maxItems"], 200)
        self.assertEqual(schema["$defs"]["step"]["properties"]["items"]["maxItems"], 100)
        self.assertEqual(schema["$defs"]["retry"]["properties"]["max_attempts"]["maximum"], 5)
        self.assertIn("matches", schema["$defs"]["condition"]["properties"]["op"]["enum"])

        with self.assertRaises(ValueError):
            ScenarioLimits(max_branch_nodes=0)
        with self.assertRaises(ScenarioValidationError) as steps:
            compile_scenario(
                _document(),
                actions=_actions(),
                capability_verdicts={},
                limits=ScenarioLimits(max_steps=2),
            )
        self.assertEqual(steps.exception.code, "SCENARIO_STEP_LIMIT")

        document = _document()
        document["steps"][0]["then"].append(
            {
                "id": "nested-branch",
                "action": "branch",
                "when": {"path": "params.ok", "op": "eq", "value": True},
                "then": [],
                "else": [],
            }
        )
        with self.assertRaises(ScenarioValidationError) as branches:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={},
                limits=ScenarioLimits(max_branch_nodes=1),
            )
        self.assertEqual(branches.exception.code, "SCENARIO_BRANCH_LIMIT")

        document = _document()
        document["steps"][0]["timeout"] = "1001ms"
        with self.assertRaises(ScenarioValidationError) as timeout:
            compile_scenario(
                document,
                actions=_actions(),
                capability_verdicts={},
                limits=ScenarioLimits(max_step_timeout_ms=1000),
            )
        self.assertEqual(timeout.exception.code, "SCENARIO_TIMEOUT_LIMIT")

    def test_bounded_regex_uses_safe_subset_and_explicit_work_budget(self) -> None:
        compiled = compile_scenario(
            _document(),
            actions=_actions(),
            capability_verdicts={},
        )
        condition = compiled.steps[0].condition
        self.assertIsNotNone(condition)
        assert condition is not None and condition.regex is not None
        self.assertTrue(condition.regex.matches("event-42"))
        self.assertFalse(condition.regex.matches("prefix-event-42"))

        for pattern, expected_code in (
            ("(a+)+$", "SCENARIO_REGEX_UNSAFE"),
            ("a{1,999}", "SCENARIO_REGEX_REPEAT_LIMIT"),
            ("a" * 9, "SCENARIO_REGEX_LENGTH_LIMIT"),
        ):
            with self.subTest(pattern=pattern):
                with self.assertRaises(BoundedRegexError) as caught:
                    compile_bounded_regex(
                        pattern,
                        max_pattern_length=8,
                        max_input_length=32,
                        max_repeat=16,
                        max_steps=100,
                        max_match_ns=1_000_000_000,
                    )
                self.assertEqual(caught.exception.code, expected_code)

        bounded = compile_bounded_regex(
            "a*a*a*b",
            max_pattern_length=32,
            max_input_length=16,
            max_repeat=16,
            max_steps=3,
            max_match_ns=1_000_000_000,
        )
        with self.assertRaises(BoundedRegexError) as budget:
            bounded.matches("aaaaaaaa")
        self.assertEqual(budget.exception.code, "SCENARIO_REGEX_EXECUTION_LIMIT")

        bounded = compile_bounded_regex(
            "a+",
            max_pattern_length=32,
            max_input_length=4,
            max_repeat=16,
            max_steps=100,
            max_match_ns=1_000_000_000,
        )
        with self.assertRaises(BoundedRegexError) as input_limit:
            bounded.matches("aaaaa")
        self.assertEqual(input_limit.exception.code, "SCENARIO_REGEX_INPUT_LIMIT")


if __name__ == "__main__":
    unittest.main()
