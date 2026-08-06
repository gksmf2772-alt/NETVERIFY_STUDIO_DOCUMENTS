"""Immutable inputs and deterministic hashes for one Scenario execution."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass

from netverify.storage import canonical_json

from .model import Condition, ScenarioDefinition, ScenarioStep


@dataclass(frozen=True, slots=True)
class ScenarioExecutionSnapshot:
    parameters: Mapping[str, object]
    inventory: Mapping[str, object]
    effective_config: Mapping[str, object]
    parameter_hash: str
    inventory_hash: str
    effective_config_hash: str
    action_plan_hash: str
    oracle_hash: str


def create_execution_snapshot(
    definition: ScenarioDefinition,
    *,
    scenario_version_id: str,
    scenario_hash: str,
    seed: int,
    parameters: Mapping[str, object],
    inventory: Mapping[str, object],
    effective_config: Mapping[str, object],
) -> ScenarioExecutionSnapshot:
    """Detach mutable inputs and bind the deterministic part of execution."""

    parameter_snapshot, parameter_json = _snapshot(parameters, "parameters")
    inventory_snapshot, inventory_json = _snapshot(inventory, "inventory_snapshot")
    config_snapshot, config_json = _snapshot(
        effective_config,
        "effective_config_snapshot",
    )
    parameter_hash = _hash(parameter_json)
    inventory_hash = _hash(inventory_json)
    config_hash = _hash(config_json)
    action_plan_hash = _hash(
        canonical_json(
            {
                "definition": _definition_payload(definition),
                "effective_config_hash": config_hash,
                "inventory_hash": inventory_hash,
                "parameter_hash": parameter_hash,
                "scenario_hash": scenario_hash,
                "scenario_version_id": scenario_version_id,
                "seed": seed,
                "type": "scenario-action-plan/v1",
            }
        )
    )
    oracle_hash = _hash(
        canonical_json(
            {
                "action_plan_hash": action_plan_hash,
                "effective_config_hash": config_hash,
                "inventory_hash": inventory_hash,
                "parameter_hash": parameter_hash,
                "scenario_hash": scenario_hash,
                "seed": seed,
                "type": "scenario-oracle/v1",
            }
        )
    )
    return ScenarioExecutionSnapshot(
        parameters=parameter_snapshot,
        inventory=inventory_snapshot,
        effective_config=config_snapshot,
        parameter_hash=parameter_hash,
        inventory_hash=inventory_hash,
        effective_config_hash=config_hash,
        action_plan_hash=action_plan_hash,
        oracle_hash=oracle_hash,
    )


def _snapshot(
    value: Mapping[str, object],
    label: str,
) -> tuple[dict[str, object], str]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be a mapping")
    serialized = canonical_json(dict(value))
    snapshot = json.loads(serialized)
    if not isinstance(snapshot, dict):
        raise TypeError(f"{label} must be a mapping")
    return snapshot, serialized


def _definition_payload(definition: ScenarioDefinition) -> dict[str, object]:
    return {
        "assertions": [_step_payload(step) for step in definition.assertions],
        "cleanup": [_step_payload(step) for step in definition.cleanup],
        "declared_safety_classes": sorted(
            item.value for item in definition.declared_safety_classes
        ),
        "derived_safety_classes": sorted(item.value for item in definition.derived_safety_classes),
        "run_timeout_ms": definition.run_timeout_ms,
        "scenario_id": definition.scenario_id,
        "schema_version": definition.schema_version,
        "setup": [_step_payload(step) for step in definition.setup],
        "steps": [_step_payload(step) for step in definition.steps],
    }


def _step_payload(step: ScenarioStep) -> dict[str, object]:
    return {
        "action": step.action,
        "alternate_children": [_step_payload(child) for child in step.alternate_children],
        "capability_id": step.capability_id,
        "capability_supported": step.capability_supported,
        "children": [_step_payload(child) for child in step.children],
        "compensation": step.compensation,
        "condition": _condition_payload(step.condition),
        "continue_on_error": step.continue_on_error,
        "idempotency_key": step.idempotency_key,
        "inputs": dict(step.inputs),
        "iteration_index": step.iteration_index,
        "iteration_item": step.iteration_item,
        "key": step.key,
        "on_unsupported": step.on_unsupported,
        "retry": {
            "backoff_ms": step.retry.backoff_ms,
            "error_codes": list(step.retry.error_codes),
            "jitter_ms": step.retry.jitter_ms,
            "max_attempts": step.retry.max_attempts,
        },
        "safety_classes": sorted(item.value for item in step.safety_classes),
        "target": step.target,
        "timeout_ms": step.timeout_ms,
    }


def _condition_payload(condition: Condition | None) -> dict[str, object] | None:
    if condition is None:
        return None
    return {
        "operator": condition.operator,
        "path": condition.path,
        "regex": condition.regex.pattern if condition.regex is not None else None,
        "value": condition.value,
    }


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
