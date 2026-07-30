from __future__ import annotations

import unittest

from netverify.domain import RunState, SafetyClass, StepState


class DomainVocabularyTests(unittest.TestCase):
    def test_run_states_match_the_normative_contract(self) -> None:
        self.assertEqual(
            {state.value for state in RunState},
            {
                "QUEUED",
                "PREFLIGHT",
                "AWAITING_APPROVAL",
                "RUNNING",
                "CANCELLING",
                "PASSED",
                "FAILED",
                "INCONCLUSIVE",
                "ERROR",
                "CANCELLED",
                "ABORTED",
                "ABORTED_ENGINE_CRASH",
            },
        )
        self.assertNotIn("PAUSED", RunState.__members__)

    def test_step_states_distinguish_skipped_and_not_applicable(self) -> None:
        self.assertIn(StepState.SKIPPED, StepState)
        self.assertIn(StepState.NOT_APPLICABLE, StepState)
        self.assertNotEqual(StepState.SKIPPED, StepState.NOT_APPLICABLE)

    def test_safety_classes_are_the_complete_independent_set(self) -> None:
        self.assertEqual(
            {safety_class.value for safety_class in SafetyClass},
            {
                "READ_ONLY",
                "TEST_TRAFFIC",
                "EXTERNAL_LISTENER",
                "LEGACY_PROTOCOL",
                "CONFIGURATION_CHANGE",
                "FILE_MUTATION",
                "AAA_DECISION",
                "HOST_ADMIN",
            },
        )


if __name__ == "__main__":
    unittest.main()
