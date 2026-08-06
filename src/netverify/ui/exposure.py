"""Fail-closed V1 UI exposure policy for capabilities and commands."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class ExposureReason(str, Enum):
    NOT_IMPLEMENTED = "not_implemented"
    POST_V1 = "post_v1"
    OUTSIDE_NMS_V1 = "outside_nms_v1"
    FORBIDDEN_COMMAND = "forbidden_command"


@dataclass(frozen=True, slots=True)
class HiddenProfile:
    capability_id: str
    action_profile_id: str
    reason: ExposureReason


@dataclass(frozen=True, slots=True)
class HiddenCommand:
    capability_id: str
    action_profile_id: str
    command_id: str
    reason: ExposureReason = ExposureReason.FORBIDDEN_COMMAND


@dataclass(frozen=True, slots=True)
class ExposureDecision:
    visible: bool
    commands: tuple[str, ...]
    reason: ExposureReason | None
    hidden_commands: tuple[HiddenCommand, ...]


class V1ExposurePolicy:
    """Keeps roadmap, unsupported, and explicitly forbidden surfaces out of V1."""

    _KNOWN_VERDICTS = frozenset(
        {"planned", "implemented", "interop-verified", "experimental", "unsupported"}
    )
    _VISIBLE_VERDICTS = frozenset({"implemented", "interop-verified"})
    _KNOWN_TARGETS = frozenset({"E1-PROTOTYPE", "V0.5-INTERNAL", "V1.0", "POST-V1"})
    _NMS_V1_CAPABILITIES = frozenset(
        {
            "CAP.NMS.INVENTORY",
            "CAP.NMS.STATUS",
            "CAP.NMS.ALARM",
            "CAP.NMS.TIMELINE",
        }
    )
    _COMMAND_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._:/-][a-z0-9]+)*$")

    def evaluate(
        self,
        *,
        capability_id: str,
        action_profile_id: str,
        target_release: str,
        support_verdict: str,
        commands: tuple[str, ...],
    ) -> ExposureDecision:
        if support_verdict not in self._KNOWN_VERDICTS:
            raise ValueError("unknown capability support verdict")
        if target_release not in self._KNOWN_TARGETS:
            raise ValueError("unknown capability target release")
        if support_verdict not in self._VISIBLE_VERDICTS:
            return ExposureDecision(False, (), ExposureReason.NOT_IMPLEMENTED, ())
        if target_release == "POST-V1":
            return ExposureDecision(False, (), ExposureReason.POST_V1, ())
        if capability_id.startswith("CAP.NMS.") and (
            capability_id not in self._NMS_V1_CAPABILITIES
        ):
            return ExposureDecision(False, (), ExposureReason.OUTSIDE_NMS_V1, ())

        visible: list[str] = []
        hidden: list[HiddenCommand] = []
        for command_id in commands:
            if self._is_forbidden_command(command_id):
                hidden.append(HiddenCommand(capability_id, action_profile_id, command_id))
            else:
                visible.append(command_id)
        return ExposureDecision(True, tuple(visible), None, tuple(hidden))

    def validate_command_id(self, command_id: str) -> None:
        if (
            not isinstance(command_id, str)
            or not command_id
            or command_id != command_id.strip()
            or len(command_id) > 128
            or self._COMMAND_PATTERN.fullmatch(command_id) is None
        ):
            raise ValueError("invalid UI command identifier")

    @staticmethod
    def _is_forbidden_command(command_id: str) -> bool:
        tokens = tuple(filter(None, re.split(r"[._:/-]+", command_id)))
        token_set = set(tokens)
        if token_set & {"topology", "assign", "assignment", "compare", "comparison"}:
            return True
        if token_set & {"junit", "csv", "pdf", "html", "watchdog"}:
            return True
        if "export" in token_set and command_id != "evidence.bundle.export":
            return True
        if "run" in token_set and token_set & {"pause", "resume"}:
            return True
        if "netconf" in token_set and "regular" in token_set:
            return True
        return "netconf" in token_set and (
            "writable" in token_set
            or ({"write", "running"} <= token_set)
            or ({"running", "commit"} <= token_set)
        )
