"""Strict YAML input boundary for Scenario documents."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
from yaml.tokens import AliasToken, AnchorToken, TagToken

from .model import (
    ActionRegistration,
    ScenarioDefinition,
    ScenarioLimits,
    ScenarioValidationError,
    compile_scenario,
)

_ALLOWED_TAGS = frozenset(
    {
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:map",
        "tag:yaml.org,2002:null",
        "tag:yaml.org,2002:seq",
        "tag:yaml.org,2002:str",
    }
)


@dataclass(frozen=True, slots=True)
class ScenarioYamlLimits:
    max_source_bytes: int = 1024 * 1024
    max_nodes: int = 1000
    max_nesting: int = 16
    max_scalar_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        for value in (
            self.max_source_bytes,
            self.max_nodes,
            self.max_nesting,
            self.max_scalar_bytes,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("scenario YAML limits must be positive integers")


@dataclass(frozen=True, slots=True)
class ParsedScenario:
    document: dict[str, object]
    canonical_yaml: str
    sha256: str


def parse_scenario_yaml(
    source: str | bytes,
    *,
    limits: ScenarioYamlLimits | None = None,
) -> ParsedScenario:
    active_limits = limits or ScenarioYamlLimits()
    if isinstance(source, bytes):
        try:
            text = source.decode("utf-8")
        except UnicodeDecodeError as cause:
            raise ScenarioValidationError(
                "SCENARIO_YAML_ENCODING_INVALID",
                "scenario YAML must be UTF-8",
                path="$",
            ) from cause
    elif isinstance(source, str):
        text = source
    else:
        raise TypeError("scenario YAML source must be str or bytes")
    if not text or len(text.encode()) > active_limits.max_source_bytes:
        raise ScenarioValidationError(
            "SCENARIO_YAML_SIZE_LIMIT",
            "scenario YAML must be non-empty and within its byte limit",
            path="$",
        )
    try:
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, AnchorToken):
                raise ScenarioValidationError(
                    "SCENARIO_YAML_ANCHOR_FORBIDDEN",
                    "YAML anchors are forbidden",
                    path=_mark_path(token.start_mark),
                )
            if isinstance(token, AliasToken):
                raise ScenarioValidationError(
                    "SCENARIO_YAML_ALIAS_FORBIDDEN",
                    "YAML aliases are forbidden",
                    path=_mark_path(token.start_mark),
                )
            if isinstance(token, TagToken):
                raise ScenarioValidationError(
                    "SCENARIO_YAML_TAG_FORBIDDEN",
                    "explicit YAML tags are forbidden",
                    path=_mark_path(token.start_mark),
                )
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except ScenarioValidationError:
        raise
    except yaml.YAMLError as cause:
        raise ScenarioValidationError(
            "SCENARIO_YAML_INVALID",
            "scenario YAML is malformed",
            path=_yaml_error_path(cause),
        ) from cause
    if node is None:
        raise ScenarioValidationError(
            "SCENARIO_YAML_EMPTY",
            "scenario YAML document is empty",
            path="$",
        )
    _validate_node(node, active_limits)
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as cause:
        raise ScenarioValidationError(
            "SCENARIO_YAML_INVALID",
            "scenario YAML could not be safely constructed",
            path=_yaml_error_path(cause),
        ) from cause
    if not isinstance(loaded, dict) or not all(isinstance(key, str) for key in loaded):
        raise ScenarioValidationError(
            "SCENARIO_ROOT_INVALID",
            "scenario YAML root must be a string-keyed mapping",
            path="$",
        )
    _require_json_values(loaded, "$", active_limits.max_nesting)
    canonical = yaml.safe_dump(
        loaded,
        allow_unicode=True,
        default_flow_style=False,
        explicit_end=False,
        explicit_start=False,
        line_break="\n",
        sort_keys=True,
        width=1_000_000,
    )
    try:
        canonical_loaded = yaml.safe_load(canonical)
        canonical_again = yaml.safe_dump(
            canonical_loaded,
            allow_unicode=True,
            default_flow_style=False,
            explicit_end=False,
            explicit_start=False,
            line_break="\n",
            sort_keys=True,
            width=1_000_000,
        )
    except yaml.YAMLError as cause:
        raise ScenarioValidationError(
            "SCENARIO_CANONICALIZATION_FAILED",
            "canonical scenario YAML did not round-trip",
            path="$",
        ) from cause
    if canonical_loaded != loaded or canonical_again != canonical:
        raise ScenarioValidationError(
            "SCENARIO_CANONICALIZATION_FAILED",
            "canonical scenario YAML is not stable",
            path="$",
        )
    return ParsedScenario(
        document=dict(loaded),
        canonical_yaml=canonical,
        sha256=hashlib.sha256(canonical.encode()).hexdigest(),
    )


def parse_and_compile_scenario(
    source: str | bytes,
    *,
    actions: dict[str, ActionRegistration],
    capability_verdicts: dict[str, str],
    yaml_limits: ScenarioYamlLimits | None = None,
    scenario_limits: ScenarioLimits | None = None,
) -> tuple[ParsedScenario, ScenarioDefinition]:
    parsed = parse_scenario_yaml(source, limits=yaml_limits)
    definition = compile_scenario(
        parsed.document,
        actions=actions,
        capability_verdicts=capability_verdicts,
        limits=scenario_limits,
    )
    return parsed, replace(definition, source_sha256=parsed.sha256)


def _validate_node(root: Node, limits: ScenarioYamlLimits) -> None:
    count = 0
    pending: list[tuple[Node, int, str]] = [(root, 1, "$")]
    while pending:
        node, depth, path = pending.pop()
        count += 1
        if count > limits.max_nodes:
            raise ScenarioValidationError(
                "SCENARIO_YAML_NODE_LIMIT",
                "scenario YAML exceeds its node limit",
                path=path,
            )
        if depth > limits.max_nesting:
            raise ScenarioValidationError(
                "SCENARIO_YAML_NESTING_LIMIT",
                "scenario YAML exceeds its nesting limit",
                path=path,
            )
        if node.tag not in _ALLOWED_TAGS:
            raise ScenarioValidationError(
                "SCENARIO_YAML_TAG_FORBIDDEN",
                "scenario YAML resolved to a forbidden tag",
                path=path,
            )
        if isinstance(node, ScalarNode):
            if len(node.value.encode()) > limits.max_scalar_bytes:
                raise ScenarioValidationError(
                    "SCENARIO_YAML_SCALAR_LIMIT",
                    "scenario YAML scalar exceeds its byte limit",
                    path=path,
                )
            continue
        if isinstance(node, SequenceNode):
            for index, child in reversed(tuple(enumerate(node.value))):
                pending.append((child, depth + 1, f"{path}[{index}]"))
            continue
        if not isinstance(node, MappingNode):
            raise ScenarioValidationError(
                "SCENARIO_YAML_NODE_INVALID",
                "scenario YAML contains an unsupported node",
                path=path,
            )
        keys: set[str] = set()
        for key_node, value_node in reversed(node.value):
            if not isinstance(key_node, ScalarNode) or key_node.tag != "tag:yaml.org,2002:str":
                raise ScenarioValidationError(
                    "SCENARIO_YAML_KEY_INVALID",
                    "scenario YAML mapping keys must be strings",
                    path=path,
                )
            key = key_node.value
            if key in keys:
                raise ScenarioValidationError(
                    "SCENARIO_YAML_DUPLICATE_KEY",
                    "scenario YAML contains a duplicate mapping key",
                    path=f"{path}.{key}",
                )
            keys.add(key)
            pending.append((value_node, depth + 1, f"{path}.{key}"))


def _require_json_values(value: object, path: str, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        raise ScenarioValidationError(
            "SCENARIO_YAML_NESTING_LIMIT",
            "scenario YAML exceeds its nesting limit",
            path=path,
        )
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ScenarioValidationError(
                "SCENARIO_YAML_KEY_INVALID",
                "scenario YAML mapping keys must be strings",
                path=path,
            )
        for key, item in value.items():
            _require_json_values(item, f"{path}.{key}", max_depth, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _require_json_values(item, f"{path}[{index}]", max_depth, depth + 1)
    elif value is not None and not isinstance(value, str | bool | int | float):
        raise ScenarioValidationError(
            "SCENARIO_YAML_VALUE_INVALID",
            "scenario YAML values must be JSON-compatible",
            path=path,
        )


def _mark_path(mark: Any) -> str:
    return f"$@{mark.line + 1}:{mark.column + 1}"


def _yaml_error_path(error: yaml.YAMLError) -> str:
    mark = getattr(error, "problem_mark", None)
    return "$" if mark is None else _mark_path(mark)
