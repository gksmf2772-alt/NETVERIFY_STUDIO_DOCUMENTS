"""Explicitly approved, exactly-one-hop SSH routes for device CLIs."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass
from enum import Enum

CLI_SSH_JUMP_RESULT_KEY = "cli.ssh.jump"


class CliSshJumpError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CliSshRouteKind(str, Enum):
    DIRECT = "direct"
    ONE_HOP = "one-hop"


class CliSshRouteRole(str, Enum):
    JUMP = "jump"
    TARGET = "target"


def _validate_endpoint(endpoint_id: str, host: str, port: int, *, label: str) -> None:
    if not endpoint_id.strip() or len(endpoint_id) > 256:
        raise CliSshJumpError("CLI_SSH_JUMP_APPROVAL_INVALID", f"{label} endpoint_id is invalid.")
    if not host.strip() or len(host) > 253:
        raise CliSshJumpError("CLI_SSH_JUMP_APPROVAL_INVALID", f"{label} host is invalid.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise CliSshJumpError("CLI_SSH_JUMP_APPROVAL_INVALID", f"{label} port is invalid.")


def _approval_id(payload: dict[str, object]) -> str:
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    return "jump-sha256:" + hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class CliSshJumpApproval:
    approval_id: str
    jump_endpoint_id: str
    jump_host: str
    jump_port: int
    target_endpoint_id: str
    target_host: str
    target_port: int
    approved_by: str
    approved_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        _validate_endpoint(self.jump_endpoint_id, self.jump_host, self.jump_port, label="Jump")
        _validate_endpoint(
            self.target_endpoint_id, self.target_host, self.target_port, label="Target"
        )
        if self.jump_endpoint_id == self.target_endpoint_id:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_APPROVAL_INVALID",
                "Jump and target endpoint identities must be different.",
            )
        if not self.approved_by.strip() or len(self.approved_by) > 256:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_APPROVAL_INVALID", "Jump approver identity is invalid."
            )
        if (
            isinstance(self.approved_at_ns, bool)
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.approved_at_ns, int)
            or not isinstance(self.expires_at_ns, int)
            or self.approved_at_ns <= 0
            or self.expires_at_ns <= self.approved_at_ns
        ):
            raise CliSshJumpError(
                "CLI_SSH_JUMP_APPROVAL_INVALID", "Jump approval time range is invalid."
            )
        payload = self._payload()
        if not hmac.compare_digest(self.approval_id, _approval_id(payload)):
            raise CliSshJumpError(
                "CLI_SSH_JUMP_APPROVAL_INVALID", "Jump approval content hash is invalid."
            )

    def _payload(self) -> dict[str, object]:
        return {
            "approved_at_ns": self.approved_at_ns,
            "approved_by": self.approved_by,
            "expires_at_ns": self.expires_at_ns,
            "jump_endpoint_id": self.jump_endpoint_id,
            "jump_host": self.jump_host,
            "jump_port": self.jump_port,
            "target_endpoint_id": self.target_endpoint_id,
            "target_host": self.target_host,
            "target_port": self.target_port,
        }


def approve_cli_ssh_jump(
    *,
    jump_endpoint_id: str,
    jump_host: str,
    jump_port: int,
    target_endpoint_id: str,
    target_host: str,
    target_port: int,
    approved_by: str,
    validity_seconds: float,
    approved_at_ns: int | None = None,
) -> CliSshJumpApproval:
    """Create an exact jump→target receipt; it grants no other route."""

    if (
        isinstance(validity_seconds, bool)
        or not isinstance(validity_seconds, int | float)
        or not math.isfinite(validity_seconds)
        or not 0 < validity_seconds <= 365 * 24 * 60 * 60
    ):
        raise CliSshJumpError(
            "CLI_SSH_JUMP_APPROVAL_INVALID",
            "Jump approval validity must be positive and at most one year.",
        )
    approved = time.time_ns() if approved_at_ns is None else approved_at_ns
    payload: dict[str, object] = {
        "jump_endpoint_id": jump_endpoint_id,
        "jump_host": jump_host,
        "jump_port": jump_port,
        "target_endpoint_id": target_endpoint_id,
        "target_host": target_host,
        "target_port": target_port,
        "approved_by": approved_by,
        "approved_at_ns": approved,
        "expires_at_ns": approved + int(validity_seconds * 1_000_000_000),
    }
    return CliSshJumpApproval(approval_id=_approval_id(payload), **payload)


@dataclass(frozen=True, slots=True)
class CliSshJumpPolicy:
    policy_id: str
    version: int
    approval: CliSshJumpApproval
    hop_count: int = 1
    allow_direct_fallback: bool = False

    def __post_init__(self) -> None:
        if not self.policy_id.strip() or len(self.policy_id) > 128:
            raise CliSshJumpError("CLI_SSH_JUMP_POLICY_INVALID", "SSH jump policy_id is invalid.")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_POLICY_INVALID", "SSH jump policy version is invalid."
            )
        if self.hop_count != 1:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_CHAIN_REJECTED", "Exactly one SSH jump hop is permitted."
            )
        if self.allow_direct_fallback is not False:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_DIRECT_FALLBACK_REJECTED",
                "Direct fallback is prohibited for approved jump routes.",
            )


@dataclass(frozen=True, slots=True)
class ResolvedCliSshJumpRoute:
    policy_id: str
    policy_version: int
    policy_sha256: str
    approval_id: str
    jump_endpoint_id: str
    target_endpoint_id: str
    hop_count: int = 1
    direct_fallback_allowed: bool = False


def resolve_cli_ssh_jump(
    policy: CliSshJumpPolicy,
    *,
    jump_endpoint_id: str,
    jump_host: str,
    jump_port: int,
    target_endpoint_id: str,
    target_host: str,
    target_port: int,
    now_ns: int | None = None,
) -> ResolvedCliSshJumpRoute:
    approval = policy.approval
    actual = (
        jump_endpoint_id,
        jump_host,
        jump_port,
        target_endpoint_id,
        target_host,
        target_port,
    )
    expected = (
        approval.jump_endpoint_id,
        approval.jump_host,
        approval.jump_port,
        approval.target_endpoint_id,
        approval.target_host,
        approval.target_port,
    )
    if actual != expected:
        raise CliSshJumpError(
            "CLI_SSH_JUMP_ROUTE_MISMATCH",
            "The requested jump and target do not match the approval receipt.",
        )
    current = time.time_ns() if now_ns is None else now_ns
    if not approval.approved_at_ns <= current < approval.expires_at_ns:
        raise CliSshJumpError(
            "CLI_SSH_JUMP_APPROVAL_EXPIRED", "The SSH jump approval is not valid now."
        )
    payload = {
        "allow_direct_fallback": policy.allow_direct_fallback,
        "approval_id": approval.approval_id,
        "hop_count": policy.hop_count,
        "policy_id": policy.policy_id,
        "version": policy.version,
    }
    policy_sha256 = hashlib.sha256(
        json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    ).hexdigest()
    return ResolvedCliSshJumpRoute(
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_sha256=policy_sha256,
        approval_id=approval.approval_id,
        jump_endpoint_id=jump_endpoint_id,
        target_endpoint_id=target_endpoint_id,
    )


@dataclass(frozen=True, slots=True)
class CliSshHopProvenance:
    role: CliSshRouteRole
    endpoint_id: str
    remote_host: str
    remote_port: int
    username: str
    auth_method: str
    host_key_fingerprint: str
    host_key_type: str
    trust_mode: str
    trust_policy_id: str
    trust_policy_sha256: str
    algorithm_policy_id: str
    algorithm_policy_version: int
    algorithm_policy_sha256: str
    send_cipher: str
    recv_cipher: str
    send_mac: str
    recv_mac: str


@dataclass(frozen=True, slots=True)
class CliSshJumpEvidence:
    result_key: str
    route_kind: CliSshRouteKind
    policy_id: str
    policy_version: int
    policy_sha256: str
    approval_id: str
    hop_count: int
    direct_fallback_allowed: bool
    jump: CliSshHopProvenance
    target: CliSshHopProvenance

    def __post_init__(self) -> None:
        if self.result_key != CLI_SSH_JUMP_RESULT_KEY:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_EVIDENCE_INVALID", "SSH jump result key is invalid."
            )
        if self.route_kind is not CliSshRouteKind.ONE_HOP or self.hop_count != 1:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_EVIDENCE_INVALID", "SSH jump evidence must contain one hop."
            )
        if self.direct_fallback_allowed:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_EVIDENCE_INVALID", "SSH jump evidence cannot allow fallback."
            )
        if self.jump.role is not CliSshRouteRole.JUMP:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_EVIDENCE_INVALID", "Jump provenance role is invalid."
            )
        if self.target.role is not CliSshRouteRole.TARGET:
            raise CliSshJumpError(
                "CLI_SSH_JUMP_EVIDENCE_INVALID", "Target provenance role is invalid."
            )
