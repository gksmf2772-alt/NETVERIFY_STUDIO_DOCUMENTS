"""Bounded, code-free Scenario document semantics."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from netverify.domain import SafetyClass

from .bounded_regex import BoundedRegex, BoundedRegexError, compile_bounded_regex

_SUPPORTED_VERDICTS = frozenset({"implemented", "interop-verified"})
_STRUCTURAL_ACTIONS = frozenset({"sequence", "parallel", "branch", "for_each"})
_VARIABLE = re.compile(r"\$\{(?:params|steps|inventory|item)(?:\.[A-Za-z_][A-Za-z0-9_-]*){0,15}\}")
_PATH = re.compile(r"(?:params|steps|inventory|item)(?:\.[A-Za-z_][A-Za-z0-9_-]*){0,15}")
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")
_DURATION = re.compile(r"([1-9][0-9]{0,8})(ms|s)")
_FORBIDDEN_TEXT = (
    "{{",
    "{%",
    "!!python",
    "python/object",
    "__import__",
    "subprocess",
    "eval(",
    "exec(",
    "os.system(",
)
_ROOT_FIELDS = frozenset(
    {
        "schema_version",
        "id",
        "name",
        "run_timeout",
        "parameters",
        "safety",
        "resources",
        "setup",
        "steps",
        "assertions",
        "cleanup",
    }
)
_NODE_FIELDS = frozenset(
    {
        "id",
        "action",
        "target",
        "with",
        "timeout",
        "retry",
        "on_unsupported",
        "idempotency_key",
        "compensation",
        "continue_on_error",
        "steps",
        "when",
        "then",
        "else",
        "items",
    }
)


class ScenarioValidationError(ValueError):
    def __init__(self, code: str, message: str, *, path: str) -> None:
        self.code = code
        self.path = path
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ScenarioLimits:
    max_document_nodes: int = 1000
    max_steps: int = 200
    max_nesting: int = 16
    max_parallel: int = 16
    max_for_each_items: int = 100
    max_branch_nodes: int = 64
    max_run_timeout_ms: int = 3_600_000
    max_step_timeout_ms: int = 600_000
    max_retry_attempts: int = 5
    max_backoff_ms: int = 60_000
    max_jitter_ms: int = 10_000
    max_expression_cost: int = 256
    max_regex_length: int = 512
    max_regex_input_length: int = 4096
    max_regex_repeat: int = 256
    max_regex_steps: int = 100_000
    max_regex_match_ns: int = 50_000_000

    def __post_init__(self) -> None:
        for value in (
            self.max_document_nodes,
            self.max_steps,
            self.max_nesting,
            self.max_parallel,
            self.max_for_each_items,
            self.max_branch_nodes,
            self.max_run_timeout_ms,
            self.max_step_timeout_ms,
            self.max_retry_attempts,
            self.max_backoff_ms,
            self.max_jitter_ms,
            self.max_expression_cost,
            self.max_regex_length,
            self.max_regex_input_length,
            self.max_regex_repeat,
            self.max_regex_steps,
            self.max_regex_match_ns,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("scenario limits must be positive integers")


@dataclass(frozen=True, slots=True)
class ActionRegistration:
    action: str
    capability_id: str | None
    safety_classes: frozenset[SafetyClass] = field(default_factory=frozenset)
    idempotent: bool = True
    retryable_error_codes: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        _identifier(self.action, "action", "action")
        if self.capability_id is not None:
            _identifier(self.capability_id, "capability_id", "capability_id")
        if not isinstance(self.safety_classes, frozenset) or any(
            not isinstance(item, SafetyClass) for item in self.safety_classes
        ):
            raise TypeError("safety_classes must be a frozenset of SafetyClass")
        if not isinstance(self.retryable_error_codes, frozenset) or any(
            not isinstance(item, str) or not item for item in self.retryable_error_codes
        ):
            raise TypeError("retryable_error_codes must be a frozenset of strings")


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 1
    backoff_ms: int = 0
    jitter_ms: int = 0
    error_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Condition:
    path: str
    operator: str
    value: object
    regex: BoundedRegex | None = None


@dataclass(frozen=True, slots=True)
class ScenarioStep:
    key: str
    action: str
    target: str | None
    inputs: Mapping[str, object]
    timeout_ms: int
    retry: RetryPolicy
    on_unsupported: str
    idempotency_key: str | None
    compensation: str | None
    continue_on_error: bool
    capability_id: str | None
    capability_supported: bool
    safety_classes: frozenset[SafetyClass]
    children: tuple[ScenarioStep, ...] = ()
    alternate_children: tuple[ScenarioStep, ...] = ()
    condition: Condition | None = None
    iteration_item: object | None = None
    iteration_index: int | None = None


@dataclass(frozen=True, slots=True)
class ScenarioDefinition:
    schema_version: str
    scenario_id: str
    source_sha256: str | None
    name: str
    run_timeout_ms: int
    declared_safety_classes: frozenset[SafetyClass]
    derived_safety_classes: frozenset[SafetyClass]
    setup: tuple[ScenarioStep, ...]
    steps: tuple[ScenarioStep, ...]
    assertions: tuple[ScenarioStep, ...]
    cleanup: tuple[ScenarioStep, ...]
    total_steps: int

    @property
    def all_steps(self) -> tuple[ScenarioStep, ...]:
        result: list[ScenarioStep] = []

        def append(step: ScenarioStep) -> None:
            result.append(step)
            for child in step.children:
                append(child)
            for child in step.alternate_children:
                append(child)

        for group in (self.setup, self.steps, self.assertions, self.cleanup):
            for step in group:
                append(step)
        return tuple(result)


class _Compiler:
    def __init__(
        self,
        *,
        actions: Mapping[str, ActionRegistration],
        capability_verdicts: Mapping[str, str],
        limits: ScenarioLimits,
    ) -> None:
        self.actions = dict(actions)
        self.capability_verdicts = dict(capability_verdicts)
        self.limits = limits
        self.keys: set[str] = set()
        self.total_steps = 0
        self.branch_nodes = 0
        self.derived_safety: set[SafetyClass] = set()

    def compile(self, document: Mapping[str, object]) -> ScenarioDefinition:
        _require_mapping(document, "$")
        unknown = set(document) - _ROOT_FIELDS
        if unknown:
            self.fail(
                "SCENARIO_FIELD_UNKNOWN",
                f"unknown root fields: {', '.join(sorted(unknown))}",
                "$",
            )
        if _count_nodes(document, self.limits.max_document_nodes) > self.limits.max_document_nodes:
            self.fail(
                "SCENARIO_DOCUMENT_LIMIT",
                "scenario document exceeds its structural node limit",
                "$",
            )
        schema_version = _required_string(document, "schema_version", "$")
        if schema_version != "1.0":
            self.fail(
                "SCENARIO_SCHEMA_VERSION_UNSUPPORTED",
                "scenario schema_version must be 1.0",
                "$.schema_version",
            )
        scenario_id = _required_string(document, "id", "$")
        _identifier(scenario_id, "scenario id", "$.id")
        name = _required_string(document, "name", "$")
        run_timeout_ms = _duration_ms(
            document.get("run_timeout", "3600s"),
            "$.run_timeout",
            maximum=self.limits.max_run_timeout_ms,
        )
        safety = _require_mapping(document.get("safety", {}), "$.safety")
        unknown_safety = set(safety) - {"classes"}
        if unknown_safety:
            self.fail(
                "SCENARIO_FIELD_UNKNOWN",
                f"unknown safety fields: {', '.join(sorted(unknown_safety))}",
                "$.safety",
            )
        raw_classes = safety.get("classes", [])
        if not isinstance(raw_classes, list):
            self.fail(
                "SCENARIO_SAFETY_INVALID",
                "safety.classes must be an array",
                "$.safety.classes",
            )
        try:
            declared = frozenset(SafetyClass(value) for value in raw_classes)
        except (TypeError, ValueError) as cause:
            raise ScenarioValidationError(
                "SCENARIO_SAFETY_INVALID",
                "safety.classes contains an unknown class",
                path="$.safety.classes",
            ) from cause
        groups = {
            name: self.compile_steps(
                document.get(name, []),
                path=f"$.{name}",
                depth=1,
            )
            for name in ("setup", "steps", "assertions", "cleanup")
        }
        missing = self.derived_safety - set(declared)
        if missing:
            self.fail(
                "SCENARIO_SAFETY_CLASS_MISSING",
                "declared safety classes omit derived classes: "
                + ", ".join(sorted(item.value for item in missing)),
                "$.safety.classes",
            )
        return ScenarioDefinition(
            schema_version=schema_version,
            scenario_id=scenario_id,
            source_sha256=None,
            name=name,
            run_timeout_ms=run_timeout_ms,
            declared_safety_classes=declared,
            derived_safety_classes=frozenset(self.derived_safety),
            setup=groups["setup"],
            steps=groups["steps"],
            assertions=groups["assertions"],
            cleanup=groups["cleanup"],
            total_steps=self.total_steps,
        )

    def compile_steps(
        self,
        values: object,
        *,
        path: str,
        depth: int,
        key_prefix: str = "",
        iteration_item: object | None = None,
        iteration_index: int | None = None,
    ) -> tuple[ScenarioStep, ...]:
        if depth > self.limits.max_nesting:
            self.fail(
                "SCENARIO_NESTING_LIMIT",
                "scenario nesting exceeds its hard limit",
                path,
            )
        if not isinstance(values, list):
            self.fail("SCENARIO_STEPS_INVALID", "step group must be an array", path)
        result: list[ScenarioStep] = []
        for index, value in enumerate(values):
            item_path = f"{path}[{index}]"
            node = _require_mapping(value, item_path)
            unknown = set(node) - _NODE_FIELDS
            if unknown:
                self.fail(
                    "SCENARIO_FIELD_UNKNOWN",
                    f"unknown step fields: {', '.join(sorted(unknown))}",
                    item_path,
                )
            source_key = _required_string(node, "id", item_path)
            _identifier(source_key, "step id", f"{item_path}.id")
            key = f"{key_prefix}{source_key}"
            if key in self.keys:
                self.fail(
                    "SCENARIO_STEP_DUPLICATE",
                    "step id must be unique after expansion",
                    f"{item_path}.id",
                )
            self.keys.add(key)
            self.total_steps += 1
            if self.total_steps > self.limits.max_steps:
                self.fail(
                    "SCENARIO_STEP_LIMIT",
                    "scenario exceeds its expanded step limit",
                    item_path,
                )
            action = _required_string(node, "action", item_path)
            _reject_unsafe_text(action, f"{item_path}.action")
            target = node.get("target")
            if target is not None:
                target = _required_scalar_string(target, f"{item_path}.target")
                _validate_template(target, f"{item_path}.target", self.limits)
            timeout_ms = _duration_ms(
                node.get("timeout", "30s"),
                f"{item_path}.timeout",
                maximum=self.limits.max_step_timeout_ms,
            )
            on_unsupported = node.get("on_unsupported", "abort")
            if on_unsupported not in {"abort", "not_applicable"}:
                self.fail(
                    "SCENARIO_CAPABILITY_POLICY_INVALID",
                    "on_unsupported must be abort or not_applicable",
                    f"{item_path}.on_unsupported",
                )
            continue_on_error = node.get("continue_on_error", False)
            if not isinstance(continue_on_error, bool):
                self.fail(
                    "SCENARIO_FIELD_INVALID",
                    "continue_on_error must be boolean",
                    f"{item_path}.continue_on_error",
                )
            inputs = _require_mapping(node.get("with", {}), f"{item_path}.with")
            _validate_values(inputs, f"{item_path}.with", self.limits)
            idempotency_key = _optional_string(
                node.get("idempotency_key"),
                f"{item_path}.idempotency_key",
            )
            compensation = _optional_string(
                node.get("compensation"),
                f"{item_path}.compensation",
            )
            condition: Condition | None = None
            children: tuple[ScenarioStep, ...] = ()
            alternate: tuple[ScenarioStep, ...] = ()
            capability_id: str | None = None
            capability_supported = True
            safety_classes: frozenset[SafetyClass] = frozenset()
            retry = RetryPolicy()

            if action in _STRUCTURAL_ACTIONS:
                if action == "parallel":
                    child_values = node.get("steps", [])
                    if (
                        isinstance(child_values, list)
                        and len(child_values) > self.limits.max_parallel
                    ):
                        self.fail(
                            "SCENARIO_PARALLEL_LIMIT",
                            "parallel fan-out exceeds its hard limit",
                            f"{item_path}.steps",
                        )
                    children = self.compile_steps(
                        child_values,
                        path=f"{item_path}.steps",
                        depth=depth + 1,
                    )
                elif action == "sequence":
                    children = self.compile_steps(
                        node.get("steps", []),
                        path=f"{item_path}.steps",
                        depth=depth + 1,
                    )
                elif action == "branch":
                    self.branch_nodes += 1
                    if self.branch_nodes > self.limits.max_branch_nodes:
                        self.fail(
                            "SCENARIO_BRANCH_LIMIT",
                            "branch count exceeds its hard limit",
                            item_path,
                        )
                    condition = _condition(
                        node.get("when"),
                        f"{item_path}.when",
                        self.limits,
                    )
                    children = self.compile_steps(
                        node.get("then", []),
                        path=f"{item_path}.then",
                        depth=depth + 1,
                    )
                    alternate = self.compile_steps(
                        node.get("else", []),
                        path=f"{item_path}.else",
                        depth=depth + 1,
                    )
                else:
                    items = node.get("items")
                    if not isinstance(items, list) or not items:
                        self.fail(
                            "SCENARIO_FOR_EACH_INVALID",
                            "for_each items must be a non-empty array",
                            f"{item_path}.items",
                        )
                    if len(items) > self.limits.max_for_each_items:
                        self.fail(
                            "SCENARIO_FOR_EACH_LIMIT",
                            "for_each items exceed their hard limit",
                            f"{item_path}.items",
                        )
                    expanded: list[ScenarioStep] = []
                    for item_index, for_item in enumerate(items):
                        _validate_values(
                            for_item,
                            f"{item_path}.items[{item_index}]",
                            self.limits,
                        )
                        expanded.extend(
                            self.compile_steps(
                                node.get("steps", []),
                                path=f"{item_path}.steps",
                                depth=depth + 1,
                                key_prefix=f"{key}[{item_index}].",
                                iteration_item=for_item,
                                iteration_index=item_index,
                            )
                        )
                    children = tuple(expanded)
            else:
                registration = self.actions.get(action)
                if registration is None:
                    self.fail(
                        "SCENARIO_ACTION_UNKNOWN",
                        "step action is not registered",
                        f"{item_path}.action",
                    )
                capability_id = registration.capability_id
                safety_classes = registration.safety_classes
                self.derived_safety.update(safety_classes)
                capability_supported = capability_id is None or (
                    self.capability_verdicts.get(capability_id) in _SUPPORTED_VERDICTS
                )
                retry = _retry_policy(
                    node.get("retry"),
                    registration,
                    idempotency_key=idempotency_key,
                    compensation=compensation,
                    path=f"{item_path}.retry",
                    limits=self.limits,
                )
            result.append(
                ScenarioStep(
                    key=key,
                    action=action,
                    target=target,
                    inputs=dict(inputs),
                    timeout_ms=timeout_ms,
                    retry=retry,
                    on_unsupported=str(on_unsupported),
                    idempotency_key=idempotency_key,
                    compensation=compensation,
                    continue_on_error=continue_on_error,
                    capability_id=capability_id,
                    capability_supported=capability_supported,
                    safety_classes=safety_classes,
                    children=children,
                    alternate_children=alternate,
                    condition=condition,
                    iteration_item=iteration_item,
                    iteration_index=iteration_index,
                )
            )
        return tuple(result)

    @staticmethod
    def fail(code: str, message: str, path: str) -> None:
        raise ScenarioValidationError(code, message, path=path)


def compile_scenario(
    document: Mapping[str, object],
    *,
    actions: Mapping[str, ActionRegistration],
    capability_verdicts: Mapping[str, str],
    limits: ScenarioLimits | None = None,
) -> ScenarioDefinition:
    if not isinstance(document, Mapping):
        raise ScenarioValidationError(
            "SCENARIO_ROOT_INVALID",
            "scenario root must be a mapping",
            path="$",
        )
    return _Compiler(
        actions=actions,
        capability_verdicts=capability_verdicts,
        limits=limits or ScenarioLimits(),
    ).compile(document)


def _retry_policy(
    value: object,
    registration: ActionRegistration,
    *,
    idempotency_key: str | None,
    compensation: str | None,
    path: str,
    limits: ScenarioLimits,
) -> RetryPolicy:
    if value is None:
        return RetryPolicy()
    mapping = _require_mapping(value, path)
    unknown = set(mapping) - {"max_attempts", "backoff_ms", "jitter_ms", "error_codes"}
    if unknown:
        raise ScenarioValidationError(
            "SCENARIO_FIELD_UNKNOWN",
            f"unknown retry fields: {', '.join(sorted(unknown))}",
            path=path,
        )
    max_attempts = _bounded_integer(
        mapping.get("max_attempts", 1),
        f"{path}.max_attempts",
        minimum=1,
        maximum=limits.max_retry_attempts,
    )
    backoff_ms = _bounded_integer(
        mapping.get("backoff_ms", 0),
        f"{path}.backoff_ms",
        minimum=0,
        maximum=limits.max_backoff_ms,
    )
    jitter_ms = _bounded_integer(
        mapping.get("jitter_ms", 0),
        f"{path}.jitter_ms",
        minimum=0,
        maximum=limits.max_jitter_ms,
    )
    error_codes = mapping.get("error_codes", [])
    if not isinstance(error_codes, list) or any(
        not isinstance(code, str) or not code for code in error_codes
    ):
        raise ScenarioValidationError(
            "SCENARIO_RETRY_INVALID",
            "retry error_codes must be an array of strings",
            path=f"{path}.error_codes",
        )
    if not set(error_codes).issubset(registration.retryable_error_codes):
        raise ScenarioValidationError(
            "SCENARIO_RETRY_ERROR_NOT_ALLOWED",
            "retry contains a non-allowlisted error code",
            path=f"{path}.error_codes",
        )
    if (
        max_attempts > 1
        and not registration.idempotent
        and (idempotency_key is None or compensation is None)
    ):
        raise ScenarioValidationError(
            "SCENARIO_NON_IDEMPOTENT_RETRY_FORBIDDEN",
            "non-idempotent retry requires explicit idempotency_key and compensation",
            path=path,
        )
    return RetryPolicy(
        max_attempts=max_attempts,
        backoff_ms=backoff_ms,
        jitter_ms=jitter_ms,
        error_codes=tuple(error_codes),
    )


def _condition(value: object, path: str, limits: ScenarioLimits) -> Condition:
    mapping = _require_mapping(value, path)
    if set(mapping) != {"path", "op", "value"}:
        raise ScenarioValidationError(
            "SCENARIO_CONDITION_INVALID",
            "branch condition requires exactly path, op and value",
            path=path,
        )
    selected_path = _required_string(mapping, "path", path)
    if not _PATH.fullmatch(selected_path):
        raise ScenarioValidationError(
            "SCENARIO_EXPRESSION_INVALID",
            "condition path is outside the allowed variable subset",
            path=f"{path}.path",
        )
    operator = _required_string(mapping, "op", path)
    if operator not in {"eq", "ne", "exists", "not_exists", "matches"}:
        raise ScenarioValidationError(
            "SCENARIO_EXPRESSION_INVALID",
            "condition operator is unsupported",
            path=f"{path}.op",
        )
    cost = len(selected_path) + len(operator) + selected_path.count(".") * 4
    if cost > limits.max_expression_cost:
        raise ScenarioValidationError(
            "SCENARIO_EXPRESSION_COST_LIMIT",
            "condition exceeds its expression cost limit",
            path=path,
        )
    _validate_values(mapping["value"], f"{path}.value", limits)
    bounded_regex = None
    if operator == "matches":
        if not isinstance(mapping["value"], str):
            raise ScenarioValidationError(
                "SCENARIO_REGEX_INVALID",
                "matches condition requires a string regex pattern",
                path=f"{path}.value",
            )
        try:
            bounded_regex = compile_bounded_regex(
                mapping["value"],
                max_pattern_length=limits.max_regex_length,
                max_input_length=limits.max_regex_input_length,
                max_repeat=limits.max_regex_repeat,
                max_steps=limits.max_regex_steps,
                max_match_ns=limits.max_regex_match_ns,
            )
        except BoundedRegexError as cause:
            raise ScenarioValidationError(
                cause.code,
                str(cause),
                path=f"{path}.value",
            ) from cause
    return Condition(
        path=selected_path,
        operator=operator,
        value=mapping["value"],
        regex=bounded_regex,
    )


def _validate_values(value: object, path: str, limits: ScenarioLimits, depth: int = 0) -> None:
    if depth > limits.max_nesting:
        raise ScenarioValidationError(
            "SCENARIO_NESTING_LIMIT",
            "scenario value nesting exceeds its hard limit",
            path=path,
        )
    if isinstance(value, str):
        _reject_unsafe_text(value, path)
        _validate_template(value, path, limits)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise ScenarioValidationError(
                    "SCENARIO_FIELD_INVALID",
                    "scenario object keys must be non-empty strings",
                    path=path,
                )
            _reject_unsafe_text(key, path)
            _validate_values(item, f"{path}.{key}", limits, depth + 1)
    elif isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        for index, item in enumerate(value):
            _validate_values(item, f"{path}[{index}]", limits, depth + 1)
    elif value is not None and not isinstance(value, bool | int | float):
        raise ScenarioValidationError(
            "SCENARIO_VALUE_INVALID",
            "scenario values must be JSON-compatible",
            path=path,
        )


def _validate_template(value: str, path: str, limits: ScenarioLimits) -> None:
    if "${" in value and not _VARIABLE.fullmatch(value):
        raise ScenarioValidationError(
            "SCENARIO_EXPRESSION_INVALID",
            "templates must be one complete allowed variable path",
            path=path,
        )
    if len(value) + value.count(".") * 4 > limits.max_expression_cost * 4:
        raise ScenarioValidationError(
            "SCENARIO_EXPRESSION_COST_LIMIT",
            "scenario string exceeds its expression cost limit",
            path=path,
        )


def _reject_unsafe_text(value: str, path: str) -> None:
    lowered = value.lower()
    if any(marker in lowered for marker in _FORBIDDEN_TEXT):
        raise ScenarioValidationError(
            "SCENARIO_CODE_EXECUTION_FORBIDDEN",
            "scenario text contains a forbidden executable construct",
            path=path,
        )


def _duration_ms(value: object, path: str, *, maximum: int) -> int:
    if isinstance(value, bool):
        match = None
    elif isinstance(value, int):
        if 1 <= value <= maximum:
            return value
        match = None
    elif isinstance(value, str):
        match = _DURATION.fullmatch(value)
    else:
        match = None
    if match is None:
        raise ScenarioValidationError(
            "SCENARIO_TIMEOUT_INVALID",
            "timeout must be a positive bounded integer milliseconds or duration",
            path=path,
        )
    amount = int(match.group(1))
    milliseconds = amount if match.group(2) == "ms" else amount * 1000
    if milliseconds > maximum:
        raise ScenarioValidationError(
            "SCENARIO_TIMEOUT_LIMIT",
            "timeout exceeds its hard limit",
            path=path,
        )
    return milliseconds


def _bounded_integer(
    value: object,
    path: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise ScenarioValidationError(
            "SCENARIO_INTEGER_LIMIT",
            "integer is outside its hard limit",
            path=path,
        )
    return value


def _required_string(value: Mapping[str, object], key: str, path: str) -> str:
    selected = value.get(key)
    return _required_scalar_string(selected, f"{path}.{key}")


def _required_scalar_string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ScenarioValidationError(
            "SCENARIO_FIELD_REQUIRED",
            "field must be a non-empty trimmed string",
            path=path,
        )
    return value


def _optional_string(value: object, path: str) -> str | None:
    if value is None:
        return None
    return _required_scalar_string(value, path)


def _identifier(value: str, label: str, path: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise ScenarioValidationError(
            "SCENARIO_IDENTIFIER_INVALID",
            f"{label} is invalid",
            path=path,
        )
    return value


def _require_mapping(value: object, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise ScenarioValidationError(
            "SCENARIO_MAPPING_REQUIRED",
            "value must be a string-keyed mapping",
            path=path,
        )
    return value


def _count_nodes(value: object, limit: int) -> int:
    count = 1
    pending = [value]
    while pending and count <= limit:
        current = pending.pop()
        if isinstance(current, Mapping):
            children = list(current.values())
        elif isinstance(current, Sequence) and not isinstance(
            current,
            str | bytes | bytearray,
        ):
            children = list(current)
        else:
            children = []
        count += len(children)
        pending.extend(children)
    return count
