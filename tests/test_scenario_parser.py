from __future__ import annotations

import json
import unittest
from pathlib import Path

from netverify.domain import SafetyClass
from netverify.scenario import (
    ActionRegistration,
    ScenarioValidationError,
    ScenarioYamlLimits,
    parse_and_compile_scenario,
    parse_scenario_yaml,
)

_SOURCE = """\
schema_version: "1.0"
id: yaml-parser-fixture
name: YAML parser fixture
run_timeout: 60s
safety:
  classes: [READ_ONLY]
setup: []
steps:
  - id: read
    action: netconf.get
    target: "${params.endpoint}"
    with:
      filter: "${params.filter}"
    timeout: 5s
assertions:
  - id: verify
    action: assert.equals
cleanup: []
"""
_ROOT = Path(__file__).resolve().parents[1]
_SCHEMA_PATH = _ROOT / "schemas" / "scenario.schema.json"


def _actions():
    return {
        "netconf.get": ActionRegistration(
            action="netconf.get",
            capability_id="CAP.NETCONF.CLIENT.READ",
            safety_classes=frozenset({SafetyClass.READ_ONLY}),
            retryable_error_codes=frozenset({"TRANSPORT_TIMEOUT"}),
        ),
        "assert.equals": ActionRegistration(
            action="assert.equals",
            capability_id=None,
        ),
    }


class ScenarioParserTests(unittest.TestCase):
    def test_committed_json_schema_requires_the_supported_version(self) -> None:
        schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))

        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIn("schema_version", schema["required"])
        self.assertEqual(schema["properties"]["schema_version"], {"const": "1.0"})
        self.assertFalse(schema["additionalProperties"])

    def test_yaml_is_canonical_utf8_and_round_trip_stable(self) -> None:
        parsed = parse_scenario_yaml(_SOURCE)
        reparsed = parse_scenario_yaml(parsed.canonical_yaml)

        self.assertEqual(reparsed.document, parsed.document)
        self.assertEqual(reparsed.canonical_yaml, parsed.canonical_yaml)
        self.assertEqual(reparsed.sha256, parsed.sha256)
        self.assertTrue(parsed.canonical_yaml.endswith("\n"))

        parsed_from_bytes = parse_scenario_yaml(_SOURCE.encode())
        self.assertEqual(parsed_from_bytes, parsed)

    def test_parser_and_semantic_compiler_share_one_document(self) -> None:
        parsed, definition = parse_and_compile_scenario(
            _SOURCE,
            actions=_actions(),
            capability_verdicts={"CAP.NETCONF.CLIENT.READ": "implemented"},
        )

        self.assertEqual(parsed.document["id"], definition.scenario_id)
        self.assertEqual(definition.steps[0].timeout_ms, 5000)
        self.assertEqual(
            definition.derived_safety_classes,
            frozenset({SafetyClass.READ_ONLY}),
        )

    def test_alias_anchor_tag_and_duplicate_key_are_rejected(self) -> None:
        fixtures = {
            "SCENARIO_YAML_ANCHOR_FORBIDDEN": "root: &shared {value: 1}\n",
            "SCENARIO_YAML_ALIAS_FORBIDDEN": "root: *shared\n",
            "SCENARIO_YAML_TAG_FORBIDDEN": "root: !!python/object:builtins.str {}\n",
            "SCENARIO_YAML_DUPLICATE_KEY": "root:\n  value: 1\n  value: 2\n",
        }
        for expected_code, source in fixtures.items():
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(ScenarioValidationError) as caught:
                    parse_scenario_yaml(source)
                self.assertEqual(caught.exception.code, expected_code)

    def test_encoding_size_node_nesting_and_scalar_limits_are_bounded(self) -> None:
        fixtures = (
            (
                b"\xff",
                ScenarioYamlLimits(),
                "SCENARIO_YAML_ENCODING_INVALID",
            ),
            (
                "root: 123456789\n",
                ScenarioYamlLimits(max_source_bytes=8),
                "SCENARIO_YAML_SIZE_LIMIT",
            ),
            (
                "root: [1, 2, 3]\n",
                ScenarioYamlLimits(max_nodes=3),
                "SCENARIO_YAML_NODE_LIMIT",
            ),
            (
                "root:\n  nested:\n    value: 1\n",
                ScenarioYamlLimits(max_nesting=2),
                "SCENARIO_YAML_NESTING_LIMIT",
            ),
            (
                "root: abcdef\n",
                ScenarioYamlLimits(max_scalar_bytes=5),
                "SCENARIO_YAML_SCALAR_LIMIT",
            ),
        )
        for source, limits, expected_code in fixtures:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(ScenarioValidationError) as caught:
                    parse_scenario_yaml(source, limits=limits)
                self.assertEqual(caught.exception.code, expected_code)

    def test_explicit_executable_payload_never_reaches_construction(self) -> None:
        for payload in (
            "{{ __import__('os').system('whoami') }}",
            "eval('1 + 1')",
            "exec('pass')",
            "os.system('whoami')",
            "${params.marker | shell}",
            "${params.lookup('network')}",
        ):
            with self.subTest(payload=payload):
                source = _SOURCE.replace(
                    '"${params.filter}"',
                    json.dumps(payload),
                )
                with self.assertRaises(ScenarioValidationError) as caught:
                    parse_and_compile_scenario(
                        source,
                        actions=_actions(),
                        capability_verdicts={"CAP.NETCONF.CLIENT.READ": "implemented"},
                    )
                self.assertIn(
                    caught.exception.code,
                    {
                        "SCENARIO_CODE_EXECUTION_FORBIDDEN",
                        "SCENARIO_EXPRESSION_INVALID",
                    },
                )

    def test_missing_and_unknown_schema_versions_are_rejected(self) -> None:
        fixtures = (
            (_SOURCE.replace('schema_version: "1.0"\n', ""), "SCENARIO_FIELD_REQUIRED"),
            (
                _SOURCE.replace('schema_version: "1.0"', 'schema_version: "2.0"'),
                "SCENARIO_SCHEMA_VERSION_UNSUPPORTED",
            ),
        )
        for source, expected_code in fixtures:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(ScenarioValidationError) as caught:
                    parse_and_compile_scenario(
                        source,
                        actions=_actions(),
                        capability_verdicts={"CAP.NETCONF.CLIENT.READ": "implemented"},
                    )
                self.assertEqual(caught.exception.code, expected_code)


if __name__ == "__main__":
    unittest.main()
