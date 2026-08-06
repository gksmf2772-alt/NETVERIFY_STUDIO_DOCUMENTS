from __future__ import annotations

import unittest
from dataclasses import replace

from netverify.domain import SafetyClass
from netverify.scenario import (
    ScenarioApprovalContext,
    ScenarioApprovalError,
    calculate_scenario_approval_context_hash,
    issue_scenario_approval,
    scenario_requires_approval,
    validate_scenario_approval,
)


class ScenarioSafetyApprovalTests(unittest.TestCase):
    def _context(self) -> ScenarioApprovalContext:
        return ScenarioApprovalContext(
            scenario_hash="1" * 64,
            parameter_hash="2" * 64,
            inventory_hash="3" * 64,
            policy_hash="4" * 64,
            fixture_hash="5" * 64,
            safety_classes=frozenset(
                {
                    SafetyClass.CONFIGURATION_CHANGE,
                    SafetyClass.EXTERNAL_LISTENER,
                }
            ),
        )

    def test_approval_is_invalidated_when_any_bound_hash_changes(self) -> None:
        context = self._context()
        approval = issue_scenario_approval(
            context,
            approver="operator",
            issued_at_ns=100,
            expires_at_ns=200,
        )

        self.assertEqual(
            validate_scenario_approval(context, approval, now_ns=150),
            calculate_scenario_approval_context_hash(context),
        )
        for field_name in (
            "scenario_hash",
            "parameter_hash",
            "inventory_hash",
            "policy_hash",
            "fixture_hash",
        ):
            with self.subTest(field=field_name):
                changed = replace(context, **{field_name: "f" * 64})
                with self.assertRaises(ScenarioApprovalError) as caught:
                    validate_scenario_approval(changed, approval, now_ns=150)
                self.assertEqual(
                    caught.exception.code,
                    "SCENARIO_APPROVAL_CONTEXT_CHANGED",
                )

    def test_required_and_expired_approval_fail_closed(self) -> None:
        context = self._context()
        with self.assertRaises(ScenarioApprovalError) as missing:
            validate_scenario_approval(context, None, now_ns=150)
        self.assertEqual(missing.exception.code, "SCENARIO_APPROVAL_REQUIRED")

        approval = issue_scenario_approval(
            context,
            approver="operator",
            issued_at_ns=100,
            expires_at_ns=200,
        )
        with self.assertRaises(ScenarioApprovalError) as expired:
            validate_scenario_approval(context, approval, now_ns=200)
        self.assertEqual(expired.exception.code, "SCENARIO_APPROVAL_EXPIRED")

        self.assertFalse(scenario_requires_approval(frozenset({SafetyClass.READ_ONLY})))
        self.assertTrue(scenario_requires_approval(frozenset({SafetyClass.CONFIGURATION_CHANGE})))


if __name__ == "__main__":
    unittest.main()
