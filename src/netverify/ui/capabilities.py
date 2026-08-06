"""Capability-manifest-backed UI exposure model."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .exposure import HiddenCommand, HiddenProfile, V1ExposurePolicy

_GROUPS = (
    ("프로젝트", frozenset({"CORE", "PLATFORM", "WIN", "WORKER", "STORE"})),
    ("관찰", frozenset({"SYSLOG", "SNMP", "FLOW", "NTP"})),
    ("장비 검증", frozenset({"CLI", "NETCONF", "FILE", "RADIUS", "TACACS"})),
    ("자동화", frozenset({"SCENARIO"})),
    ("결과", frozenset({"EVIDENCE", "QUALITY", "SECURITY", "SUPPLY"})),
    ("NMS", frozenset({"NMS"})),
)


class CapabilityUiError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class CapabilityRow:
    capability_id: str
    role: str
    target_release: str
    support_verdict: str
    action_profile_id: str
    group: str
    ui_commands: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    build_id: str
    rows: tuple[CapabilityRow, ...]
    hidden_profiles: tuple[HiddenProfile, ...] = ()
    hidden_commands: tuple[HiddenCommand, ...] = ()

    @property
    def groups(self) -> tuple[str, ...]:
        present = {row.group for row in self.rows}
        return tuple(name for name, _ in _GROUPS if name in present)

    def rows_for_group(self, group: str) -> tuple[CapabilityRow, ...]:
        if group == "전체":
            return self.rows
        return tuple(row for row in self.rows if row.group == group)

    def commands_for_group(self, group: str) -> tuple[str, ...]:
        rows = self.rows_for_group(group)
        return tuple(command for row in rows for command in row.ui_commands)


def load_capability_snapshot(path: Path) -> CapabilitySnapshot:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as cause:
        raise CapabilityUiError("capability manifest를 읽을 수 없습니다") from cause
    if not isinstance(payload, dict):
        raise CapabilityUiError("capability manifest 형식이 올바르지 않습니다")
    build_id = payload.get("build_id")
    profiles = payload.get("capability_profiles")
    if not isinstance(build_id, str) or not build_id or not isinstance(profiles, list):
        raise CapabilityUiError("capability manifest 필수 필드가 없습니다")
    rows: list[CapabilityRow] = []
    hidden_profiles: list[HiddenProfile] = []
    hidden_commands: list[HiddenCommand] = []
    seen: set[tuple[str, str]] = set()
    seen_commands: set[str] = set()
    policy = V1ExposurePolicy()
    for item in profiles:
        if not isinstance(item, dict):
            raise CapabilityUiError("capability profile 형식이 올바르지 않습니다")
        fields = (
            item.get("capability_id"),
            item.get("role"),
            item.get("target_release"),
            item.get("support_verdict"),
            item.get("action_profile_id"),
        )
        if any(not isinstance(value, str) or not value for value in fields):
            raise CapabilityUiError("capability profile 필수 필드가 없습니다")
        capability_id, role, target, verdict, action_profile = fields
        raw_commands = item.get("ui_commands")
        if not isinstance(raw_commands, list):
            raise CapabilityUiError("capability profile ui_commands 형식이 올바르지 않습니다")
        try:
            for command_id in raw_commands:
                policy.validate_command_id(command_id)
            if len(raw_commands) != len(set(raw_commands)):
                raise ValueError("duplicate UI command identifier")
            decision = policy.evaluate(
                capability_id=capability_id,
                action_profile_id=action_profile,
                target_release=target,
                support_verdict=verdict,
                commands=tuple(raw_commands),
            )
        except (TypeError, ValueError) as cause:
            raise CapabilityUiError("capability 노출 정책 필드가 올바르지 않습니다") from cause
        key = (capability_id, action_profile)
        if key in seen:
            raise CapabilityUiError("capability profile 식별자가 중복되었습니다")
        seen.add(key)
        if not decision.visible:
            assert decision.reason is not None
            hidden_profiles.append(HiddenProfile(capability_id, action_profile, decision.reason))
            continue
        domain = _domain(capability_id)
        group = next((name for name, domains in _GROUPS if domain in domains), None)
        if group is None:
            raise CapabilityUiError("capability domain의 UI 작업군이 정의되지 않았습니다")
        duplicates = seen_commands.intersection(decision.commands)
        if duplicates:
            raise CapabilityUiError("UI command 소유 capability가 중복되었습니다")
        seen_commands.update(decision.commands)
        hidden_commands.extend(decision.hidden_commands)
        rows.append(
            CapabilityRow(
                capability_id,
                role,
                target,
                verdict,
                action_profile,
                group,
                decision.commands,
            )
        )
    return CapabilitySnapshot(
        build_id,
        tuple(sorted(rows, key=lambda row: (row.group, row.capability_id, row.action_profile_id))),
        tuple(hidden_profiles),
        tuple(hidden_commands),
    )


def _domain(capability_id: str) -> str:
    parts = capability_id.split(".")
    if len(parts) < 3 or parts[0] != "CAP" or not parts[1]:
        raise CapabilityUiError("capability ID 형식이 올바르지 않습니다")
    return parts[1]
