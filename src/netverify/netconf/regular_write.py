"""Candidate regular-commit path guarded by an independent Recovery Watchdog."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum

from netverify.domain import SafetyClass

from .recovery_watchdog import SqliteRecoveryWatchdog, WatchdogReceipt, WatchdogState
from .session import NetconfRpcReply, NetconfSession, NetconfSessionError, NetconfSessionState
from .write_executor import (
    NetconfWriteCheckResult,
    NetconfWriteExecutorLimits,
    NetconfWriteStepEvidence,
    _discard_changes_rpc,
    _edit_config_rpc,
    _lock_rpc,
    _unlock_rpc,
    _validate_approved_config,
    _validate_rpc,
    calculate_capabilities_hash,
    derive_netconf_write_capabilities,
)
from .write_policy import NetconfCapabilities, PreflightIssue


def _hash_payload(value: object) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def _is_hash(value: str | None) -> bool:
    return bool(value and len(value) == 64 and set(value) <= set("0123456789abcdef"))


@dataclass(frozen=True, slots=True)
class CandidateRegularWriteRequest:
    target_device_id: str
    target_allowed: bool
    lab_opt_in: bool
    advanced_policy_approved: bool
    schema_hash: str | None
    fixture_hash: str | None
    before_snapshot_hash: str | None
    rollback_plan_hash: str | None
    rollback_fixture_hash: str | None
    oob_reachability_hash: str | None
    inventory_hash: str | None
    policy_hash: str | None
    watchdog_arm_id: str
    watchdog_record_hash: str | None
    approval_binding_hash: str | None
    approval_expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class CandidateRegularWritePlan:
    target_device_id: str
    capabilities: NetconfCapabilities
    safety_classes: frozenset[SafetyClass]
    operation_sequence: tuple[str, ...]
    failure_cleanup_sequence: tuple[str, ...]
    execution_context_hash: str
    schema_hash: str
    fixture_hash: str
    before_snapshot_hash: str
    rollback_plan_hash: str
    rollback_fixture_hash: str
    oob_reachability_hash: str
    inventory_hash: str
    policy_hash: str
    watchdog_arm_id: str
    watchdog_record_hash: str
    approval_expires_at: datetime


class CandidateRegularWriteRejected(ValueError):
    def __init__(self, issues: tuple[PreflightIssue, ...]) -> None:
        self.issues = issues
        super().__init__(", ".join(issue.code for issue in issues))


def calculate_regular_write_context_hash(request: CandidateRegularWriteRequest) -> str:
    return _hash_payload(
        {
            "before_snapshot_hash": request.before_snapshot_hash,
            "fixture_hash": request.fixture_hash,
            "inventory_hash": request.inventory_hash,
            "oob_reachability_hash": request.oob_reachability_hash,
            "path": "candidate.regular",
            "policy_hash": request.policy_hash,
            "rollback_fixture_hash": request.rollback_fixture_hash,
            "rollback_plan_hash": request.rollback_plan_hash,
            "schema_hash": request.schema_hash,
            "target_device_id": request.target_device_id,
            "watchdog_arm_id": request.watchdog_arm_id,
            "watchdog_record_hash": request.watchdog_record_hash,
        }
    )


def calculate_regular_write_plan_context_hash(plan: CandidateRegularWritePlan) -> str:
    """Recompute the immutable approval context retained by a regular plan."""

    return _hash_payload(
        {
            "before_snapshot_hash": plan.before_snapshot_hash,
            "fixture_hash": plan.fixture_hash,
            "inventory_hash": plan.inventory_hash,
            "oob_reachability_hash": plan.oob_reachability_hash,
            "path": "candidate.regular",
            "policy_hash": plan.policy_hash,
            "rollback_fixture_hash": plan.rollback_fixture_hash,
            "rollback_plan_hash": plan.rollback_plan_hash,
            "schema_hash": plan.schema_hash,
            "target_device_id": plan.target_device_id,
            "watchdog_arm_id": plan.watchdog_arm_id,
            "watchdog_record_hash": plan.watchdog_record_hash,
        }
    )


def build_candidate_regular_write_plan(
    request: CandidateRegularWriteRequest,
    capabilities: NetconfCapabilities,
    *,
    now: datetime,
) -> CandidateRegularWritePlan:
    """Apply every FR-NCF-016 gate before an executor can send an RPC."""

    issues: list[PreflightIssue] = []
    if not request.target_device_id.strip() or not request.watchdog_arm_id.strip():
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_IDENTITY_REQUIRED", "Target and watchdog arm ids are required."
            )
        )
    if not request.target_allowed or not request.lab_opt_in:
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_LAB_AUTHORITY_REQUIRED",
                "The target requires allowlist and Lab opt-in.",
            )
        )
    if not request.advanced_policy_approved:
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_ADVANCED_POLICY_REQUIRED",
                "Separate advanced operating policy approval is required.",
            )
        )
    hashes = (
        request.schema_hash,
        request.fixture_hash,
        request.before_snapshot_hash,
        request.rollback_plan_hash,
        request.rollback_fixture_hash,
        request.oob_reachability_hash,
        request.inventory_hash,
        request.policy_hash,
        request.watchdog_record_hash,
    )
    if not all(_is_hash(value) for value in hashes):
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_EVIDENCE_HASH_INVALID",
                "Exact before, rollback, OOB, policy, and inventory hashes are required.",
            )
        )
    context_hash = calculate_regular_write_context_hash(request)
    if request.approval_binding_hash != context_hash:
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_APPROVAL_CONTEXT_CHANGED",
                "Approval does not bind the regular-commit context.",
            )
        )
    if now.tzinfo is None or now.utcoffset() is None or request.approval_expires_at is None:
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_CLOCK_INVALID", "Aware approval and execution times are required."
            )
        )
    elif (
        request.approval_expires_at.tzinfo is None
        or request.approval_expires_at.utcoffset() is None
        or request.approval_expires_at <= now
    ):
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_APPROVAL_EXPIRED", "Regular-commit approval has expired."
            )
        )
    if not capabilities.candidate:
        issues.append(
            PreflightIssue(
                "NETCONF_CANDIDATE_NOT_SUPPORTED", "The server must advertise candidate."
            )
        )
    if capabilities.confirmed_commit:
        issues.append(
            PreflightIssue(
                "NETCONF_REGULAR_PATH_NOT_NEEDED",
                "Use candidate confirmed-commit when the server supports it.",
            )
        )
    if issues:
        raise CandidateRegularWriteRejected(tuple(issues))
    assert all(value is not None for value in hashes)
    assert request.approval_expires_at is not None
    operations = ["lock(candidate)", "edit-config(candidate)"]
    if capabilities.validate:
        operations.append("validate(candidate)")
    operations.extend(
        (
            "watchdog-heartbeat(pre-commit)",
            "commit",
            "post-check",
            "watchdog-confirm",
            "unlock(candidate)",
        )
    )
    return CandidateRegularWritePlan(
        request.target_device_id,
        capabilities,
        frozenset({SafetyClass.CONFIGURATION_CHANGE}),
        tuple(operations),
        ("discard-changes(candidate)", "unlock(candidate)"),
        context_hash,
        request.schema_hash,  # type: ignore[arg-type]
        request.fixture_hash,  # type: ignore[arg-type]
        request.before_snapshot_hash,  # type: ignore[arg-type]
        request.rollback_plan_hash,  # type: ignore[arg-type]
        request.rollback_fixture_hash,  # type: ignore[arg-type]
        request.oob_reachability_hash,  # type: ignore[arg-type]
        request.inventory_hash,  # type: ignore[arg-type]
        request.policy_hash,  # type: ignore[arg-type]
        request.watchdog_arm_id,
        request.watchdog_record_hash,  # type: ignore[arg-type]
        request.approval_expires_at,
    )


class CandidateRegularWriteStatus(str, Enum):
    CONFIRMED = "confirmed"
    CONFIRMED_CLEANUP_FAILED = "confirmed-cleanup-failed"
    FAILED_BEFORE_COMMIT = "failed-before-commit"
    WATCHDOG_ARMED = "watchdog-armed"


@dataclass(frozen=True, slots=True)
class CandidateRegularWriteResult:
    status: CandidateRegularWriteStatus
    execution_context_hash: str
    watchdog_arm_id: str
    watchdog_terminal_state: WatchdogState
    server_capabilities_hash: str
    config_sha256: str
    steps: tuple[NetconfWriteStepEvidence, ...]
    postcheck_hash: str | None
    session_terminated: bool
    failure_code: str | None


class CandidateRegularWriteError(RuntimeError):
    def __init__(self, code: str, *, result: CandidateRegularWriteResult | None = None) -> None:
        self.code = code
        self.result = result
        super().__init__(code)


class _RegularStepError(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


RegularPostCheck = Callable[[], Awaitable[NetconfWriteCheckResult]]


class NetconfCandidateRegularWriteExecutor:
    """Execute regular commit only while an independent watchdog stays armed."""

    def __init__(
        self,
        session: NetconfSession,
        *,
        limits: NetconfWriteExecutorLimits | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._limits = limits or NetconfWriteExecutorLimits()
        self._clock = clock or (lambda: datetime.now(UTC))

    async def execute(
        self,
        plan: CandidateRegularWritePlan,
        approved_config: bytes,
        *,
        watchdog: SqliteRecoveryWatchdog,
        armed_receipt: WatchdogReceipt,
        engine_certificate_fingerprint: str,
        post_check: RegularPostCheck,
        confirm_nonce: str,
        cancel_event: asyncio.Event | None = None,
    ) -> CandidateRegularWriteResult:
        server_hash, config = self._prepare(plan, approved_config, watchdog, armed_receipt)
        steps: list[NetconfWriteStepEvidence] = []
        locked = False
        commit_started = False
        postcheck_hash: str | None = None
        failure_code: str | None = None
        session_terminated = False
        sequence = 0
        try:
            self._cancel(cancel_event)
            sequence = await self._send(plan, steps, sequence, "lock(candidate)", "lock", _lock_rpc)
            locked = True
            self._cancel(cancel_event)
            sequence = await self._send(
                plan,
                steps,
                sequence,
                "edit-config(candidate)",
                "edit-config",
                lambda message_id: _edit_config_rpc(message_id, config, plan.capabilities),
            )
            if plan.capabilities.validate:
                self._cancel(cancel_event)
                sequence = await self._send(
                    plan, steps, sequence, "validate(candidate)", "validate", _validate_rpc
                )
            watchdog.heartbeat(
                plan.watchdog_arm_id,
                sequence=1,
                action_phase="pre-commit",
                engine_certificate_fingerprint=engine_certificate_fingerprint,
            )
            self._cancel(cancel_event)
            commit_started = True
            sequence = await self._send(
                plan, steps, sequence, "commit", "commit", _regular_commit_rpc
            )
            self._cancel(cancel_event)
            checked = await post_check()
            if (
                not isinstance(checked, NetconfWriteCheckResult)
                or not checked.passed
                or not _is_hash(checked.evidence_hash)
            ):
                raise _RegularStepError("NETCONF_REGULAR_POSTCHECK_REJECTED")
            postcheck_hash = checked.evidence_hash
            receipt = watchdog.confirm(
                plan.watchdog_arm_id,
                postcheck_hash=postcheck_hash,
                confirm_nonce=confirm_nonce,
                engine_certificate_fingerprint=engine_certificate_fingerprint,
            )
            if not watchdog.verify_receipt(receipt) or receipt.state is not WatchdogState.DISARMED:
                raise _RegularStepError("NETCONF_REGULAR_WATCHDOG_CONFIRM_INVALID")
            sequence = await self._send(
                plan, steps, sequence, "unlock(candidate)", "unlock", _unlock_rpc, cleanup=True
            )
            locked = False
        except asyncio.CancelledError:
            failure_code = "NETCONF_REGULAR_TASK_CANCELLED"
        except _RegularStepError as exc:
            failure_code = exc.code
        except Exception:
            failure_code = "NETCONF_REGULAR_EXECUTION_FAILED"
        finally:
            if failure_code and not commit_started and locked:
                try:
                    sequence = await self._send(
                        plan,
                        steps,
                        sequence,
                        "discard-changes(candidate)",
                        "discard-changes",
                        _discard_changes_rpc,
                        cleanup=True,
                    )
                except _RegularStepError:
                    pass
                try:
                    await self._send(
                        plan,
                        steps,
                        sequence,
                        "unlock(candidate)",
                        "unlock",
                        _unlock_rpc,
                        cleanup=True,
                    )
                    locked = False
                except _RegularStepError:
                    pass
            if failure_code and commit_started:
                try:
                    await self._session.close()
                finally:
                    session_terminated = self._session.state in {
                        NetconfSessionState.CLOSED,
                        NetconfSessionState.FAILED,
                    }

        watchdog_state = watchdog.state(plan.watchdog_arm_id)
        status = (
            CandidateRegularWriteStatus.CONFIRMED
            if failure_code is None
            else CandidateRegularWriteStatus.CONFIRMED_CLEANUP_FAILED
            if watchdog_state is WatchdogState.DISARMED
            else CandidateRegularWriteStatus.WATCHDOG_ARMED
            if commit_started
            else CandidateRegularWriteStatus.FAILED_BEFORE_COMMIT
        )
        result = CandidateRegularWriteResult(
            status,
            plan.execution_context_hash,
            plan.watchdog_arm_id,
            watchdog_state,
            server_hash,
            hashlib.sha256(config).hexdigest(),
            tuple(steps),
            postcheck_hash,
            session_terminated,
            failure_code,
        )
        if failure_code:
            raise CandidateRegularWriteError(failure_code, result=result)
        return result

    def _prepare(
        self,
        plan: CandidateRegularWritePlan,
        approved_config: bytes,
        watchdog: SqliteRecoveryWatchdog,
        receipt: WatchdogReceipt,
    ) -> tuple[str, bytes]:
        if self._session.state is not NetconfSessionState.OPEN:
            raise CandidateRegularWriteError("NETCONF_REGULAR_SESSION_NOT_OPEN")
        if self._session.transport_context.endpoint_id != plan.target_device_id:
            raise CandidateRegularWriteError("NETCONF_REGULAR_TARGET_MISMATCH")
        if SafetyClass.CONFIGURATION_CHANGE not in plan.safety_classes:
            raise CandidateRegularWriteError("NETCONF_REGULAR_SAFETY_CLASS_MISSING")
        expected_operations = ["lock(candidate)", "edit-config(candidate)"]
        if plan.capabilities.validate:
            expected_operations.append("validate(candidate)")
        expected_operations.extend(
            (
                "watchdog-heartbeat(pre-commit)",
                "commit",
                "post-check",
                "watchdog-confirm",
                "unlock(candidate)",
            )
        )
        if (
            plan.operation_sequence != tuple(expected_operations)
            or plan.failure_cleanup_sequence != ("discard-changes(candidate)", "unlock(candidate)")
            or calculate_regular_write_plan_context_hash(plan) != plan.execution_context_hash
        ):
            raise CandidateRegularWriteError("NETCONF_REGULAR_PLAN_CONTEXT_CHANGED")
        if not watchdog.verify_receipt(receipt) or receipt.state is not WatchdogState.ARMED:
            raise CandidateRegularWriteError("NETCONF_REGULAR_ARMED_RECEIPT_INVALID")
        if (
            receipt.arm_id != plan.watchdog_arm_id
            or receipt.record_hash != plan.watchdog_record_hash
        ):
            raise CandidateRegularWriteError("NETCONF_REGULAR_WATCHDOG_BINDING_MISMATCH")
        if watchdog.state(plan.watchdog_arm_id) is not WatchdogState.ARMED:
            raise CandidateRegularWriteError("NETCONF_REGULAR_WATCHDOG_NOT_ARMED")
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None or plan.approval_expires_at <= now:
            raise CandidateRegularWriteError("NETCONF_REGULAR_APPROVAL_EXPIRED")
        hello = self._session.peer_hello
        if hello is None or not hello.supports_base_1_1:
            raise CandidateRegularWriteError("NETCONF_REGULAR_BASE_1_1_REQUIRED")
        live = derive_netconf_write_capabilities(hello)
        if live != plan.capabilities or not live.candidate or live.confirmed_commit:
            raise CandidateRegularWriteError("NETCONF_REGULAR_CAPABILITIES_CHANGED")
        config = _validate_approved_config(
            approved_config, fixture_hash=plan.fixture_hash, limits=self._limits
        )
        return calculate_capabilities_hash(hello.capabilities), config

    @staticmethod
    def _cancel(event: asyncio.Event | None) -> None:
        if event is not None and event.is_set():
            raise _RegularStepError("NETCONF_REGULAR_CANCELLED")

    async def _send(
        self,
        plan: CandidateRegularWritePlan,
        steps: list[NetconfWriteStepEvidence],
        sequence: int,
        evidence_operation: str,
        rpc_operation: str,
        builder: Callable[[str], bytes],
        *,
        cleanup: bool = False,
    ) -> int:
        sequence += 1
        message_id = f"nvr-{plan.execution_context_hash[:12]}-{sequence:02d}"
        request = builder(message_id)
        request_hash = hashlib.sha256(request).hexdigest()
        if len(request) > self._limits.max_rpc_bytes:
            raise _RegularStepError("NETCONF_REGULAR_RPC_SIZE_LIMIT")
        try:
            reply = await self._session._rpc_for_write_executor(
                request,
                expected_operation=rpc_operation,
                timeout_seconds=self._limits.rpc_timeout_seconds,
            )
        except asyncio.CancelledError:
            raise
        except NetconfSessionError as exc:
            steps.append(
                NetconfWriteStepEvidence(
                    evidence_operation,
                    message_id,
                    request_hash,
                    None,
                    "session-error",
                    cleanup,
                    (exc.code,),
                )
            )
            raise _RegularStepError(exc.code) from exc
        self._record(steps, evidence_operation, message_id, request_hash, reply, cleanup)
        return sequence

    @staticmethod
    def _record(
        steps: list[NetconfWriteStepEvidence],
        operation: str,
        message_id: str,
        request_hash: str,
        reply: NetconfRpcReply,
        cleanup: bool,
    ) -> None:
        reply_hash = hashlib.sha256(reply.message.payload).hexdigest()
        errors = tuple(error.error_tag for error in reply.errors if error.error_tag)
        if not reply.successful or not reply.has_ok:
            steps.append(
                NetconfWriteStepEvidence(
                    operation,
                    message_id,
                    request_hash,
                    reply_hash,
                    "rpc-error",
                    cleanup,
                    errors or ("NETCONF_REGULAR_RPC_REJECTED",),
                )
            )
            raise _RegularStepError("NETCONF_REGULAR_RPC_REJECTED")
        steps.append(
            NetconfWriteStepEvidence(operation, message_id, request_hash, reply_hash, "ok", cleanup)
        )


def _regular_commit_rpc(message_id: str) -> bytes:
    from .write_executor import _rpc

    return _rpc(message_id, b"<commit/>")
