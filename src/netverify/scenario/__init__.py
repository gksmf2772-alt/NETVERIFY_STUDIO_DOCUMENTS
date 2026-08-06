"""Safe Scenario DSL models and execution."""

from .bounded_regex import BoundedRegex, BoundedRegexError, compile_bounded_regex
from .event_matcher import (
    EventMatcher,
    EventMatcherAdapter,
    EventMatcherError,
    EventMatchRequest,
    EventMatchResult,
    ScenarioEvent,
)
from .model import (
    ActionRegistration,
    Condition,
    RetryPolicy,
    ScenarioDefinition,
    ScenarioLimits,
    ScenarioStep,
    ScenarioValidationError,
    compile_scenario,
)
from .parser import (
    ParsedScenario,
    ScenarioYamlLimits,
    parse_and_compile_scenario,
    parse_scenario_yaml,
)
from .runner import (
    ActionAdapter,
    ActionOutcome,
    ActionRequest,
    RunScenario,
    ScenarioRunner,
    ScenarioRunnerError,
    ScenarioRunResult,
)
from .safety import (
    ScenarioApproval,
    ScenarioApprovalContext,
    ScenarioApprovalError,
    calculate_scenario_approval_context_hash,
    issue_scenario_approval,
    scenario_requires_approval,
    validate_scenario_approval,
)
from .version_snapshot import ScenarioExecutionSnapshot, create_execution_snapshot

__all__ = [
    "ActionAdapter",
    "ActionOutcome",
    "ActionRegistration",
    "ActionRequest",
    "BoundedRegex",
    "BoundedRegexError",
    "Condition",
    "EventMatchRequest",
    "EventMatchResult",
    "EventMatcher",
    "EventMatcherAdapter",
    "EventMatcherError",
    "ParsedScenario",
    "RetryPolicy",
    "RunScenario",
    "ScenarioApproval",
    "ScenarioApprovalContext",
    "ScenarioApprovalError",
    "ScenarioDefinition",
    "ScenarioEvent",
    "ScenarioExecutionSnapshot",
    "ScenarioLimits",
    "ScenarioRunResult",
    "ScenarioRunner",
    "ScenarioRunnerError",
    "ScenarioStep",
    "ScenarioValidationError",
    "ScenarioYamlLimits",
    "calculate_scenario_approval_context_hash",
    "compile_bounded_regex",
    "compile_scenario",
    "create_execution_snapshot",
    "issue_scenario_approval",
    "parse_and_compile_scenario",
    "parse_scenario_yaml",
    "scenario_requires_approval",
    "validate_scenario_approval",
]
