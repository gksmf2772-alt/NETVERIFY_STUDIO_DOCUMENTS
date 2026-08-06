"""Writable-running NETCONF writes guarded by the independent Watchdog."""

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
    NetconfWriteExecutionError,
    NetconfWriteExecutorLimits,
    NetconfWriteStepEvidence,
    _rpc,
    _validate_approved_config,
    calculate_capabilities_hash,
    derive_netconf_write_capabilities,
)
from .write_policy import NetconfCapabilities, PreflightIssue


def _hash_payload(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _is_hash(value: str | None) -> bool:
    return bool(value and len(value) == 64 and set(value) <= set("0123456789abcdef"))


@dataclass(frozen=True, slots=True)
class WritableRunningWriteRequest:
    target_device_id: str
    target_allowed: bool
    lab_opt_in: bool
    operating_policy_approved: bool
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
class WritableRunningWritePlan:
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


class WritableRunningWriteRejected(ValueError):
    def __init__(self, issues: tuple[PreflightIssue, ...]) -> None:
        self.issues = issues
        super().__init__(", ".join(issue.code for issue in issues))


def _context_values(
    value: WritableRunningWriteRequest | WritableRunningWritePlan,
) -> dict[str, object]:
    return {
        "before_snapshot_hash": value.before_snapshot_hash,
        "fixture_hash": value.fixture_hash,
        "inventory_hash": value.inventory_hash,
        "oob_reachability_hash": value.oob_reachability_hash,
        "path": "running.watchdog",
        "policy_hash": value.policy_hash,
        "rollback_fixture_hash": value.rollback_fixture_hash,
        "rollback_plan_hash": value.rollback_plan_hash,
        "schema_hash": value.schema_hash,
        "target_device_id": value.target_device_id,
        "watchdog_arm_id": value.watchdog_arm_id,
        "watchdog_record_hash": value.watchdog_record_hash,
    }


def calculate_writable_running_context_hash(request: WritableRunningWriteRequest) -> str:
    return _hash_payload(_context_values(request))


def calculate_writable_running_plan_context_hash(plan: WritableRunningWritePlan) -> str:
    return _hash_payload(_context_values(plan))


def build_writable_running_write_plan(
    request: WritableRunningWriteRequest,
    capabilities: NetconfCapabilities,
    *,
    now: datetime,
) -> WritableRunningWritePlan:
    """Build the only writable-running sequence after every safety gate passes."""

    issues: list[PreflightIssue] = []
    if not request.target_device_id.strip() or not request.watchdog_arm_id.strip():
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_IDENTITY_REQUIRED", "Target and watchdog arm ids are required."
            )
        )
    if not request.target_allowed or not request.lab_opt_in:
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_LAB_AUTHORITY_REQUIRED",
                "The target requires allowlist and Lab opt-in.",
            )
        )
    if not request.operating_policy_approved:
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_POLICY_REQUIRED", "Operating policy approval is required."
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
                "NETCONF_RUNNING_EVIDENCE_HASH_INVALID",
                "Exact before, rollback, OOB, policy, and inventory hashes are required.",
            )
        )
    context_hash = calculate_writable_running_context_hash(request)
    if request.approval_binding_hash != context_hash:
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_APPROVAL_CONTEXT_CHANGED",
                "Approval does not bind the writable-running context.",
            )
        )
    if now.tzinfo is None or now.utcoffset() is None or request.approval_expires_at is None:
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_CLOCK_INVALID", "Aware approval and execution times are required."
            )
        )
    elif (
        request.approval_expires_at.tzinfo is None
        or request.approval_expires_at.utcoffset() is None
        or request.approval_expires_at <= now
    ):
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_APPROVAL_EXPIRED", "Writable-running approval has expired."
            )
        )
    if capabilities.candidate:
        issues.append(
            PreflightIssue(
                "NETCONF_RUNNING_CANDIDATE_PRESENT",
                "Writable-running is allowed only when candidate is absent.",
            )
        )
    if not capabilities.writable_running:
        issues.append(
            PreflightIssue(
                "NETCONF_WRITABLE_RUNNING_NOT_SUPPORTED",
                "The server must advertise writable-running.",
            )
        )
    if issues:
        raise WritableRunningWriteRejected(tuple(issues))
    assert all(value is not None for value in hashes)
    assert request.approval_expires_at is not None
    return WritableRunningWritePlan(
        target_device_id=request.target_device_id,
        capabilities=capabilities,
        safety_classes=frozenset({SafetyClass.CONFIGURATION_CHANGE}),
        operation_sequence=(
            "lock(running)",
            "watchdog-heartbeat(pre-edit)",
            "edit-config(running)",
            "post-check",
            "watchdog-confirm",
            "unlock(running)",
        ),
        failure_cleanup_sequence=("unlock(running)",),
        execution_context_hash=context_hash,
        schema_hash=request.schema_hash,  # type: ignore[arg-type]
        fixture_hash=request.fixture_hash,  # type: ignore[arg-type]
        before_snapshot_hash=request.before_snapshot_hash,  # type: ignore[arg-type]
        rollback_plan_hash=request.rollback_plan_hash,  # type: ignore[arg-type]
        rollback_fixture_hash=request.rollback_fixture_hash,  # type: ignore[arg-type]
        oob_reachability_hash=request.oob_reachability_hash,  # type: ignore[arg-type]
        inventory_hash=request.inventory_hash,  # type: ignore[arg-type]
        policy_hash=request.policy_hash,  # type: ignore[arg-type]
        watchdog_arm_id=request.watchdog_arm_id,
        watchdog_record_hash=request.watchdog_record_hash,  # type: ignore[arg-type]
        approval_expires_at=request.approval_expires_at,
    )


class WritableRunningWriteStatus(str, Enum):
    CONFIRMED = "confirmed"
    CONFIRMED_CLEANUP_FAILED = "confirmed-cleanup-failed"
    FAILED_BEFORE_MUTATION = "failed-before-mutation"
    WATCHDOG_ARMED = "watchdog-armed"


@dataclass(frozen=True, slots=True)
class WritableRunningWriteResult:
    status: WritableRunningWriteStatus
    execution_context_hash: str
    watchdog_arm_id: str
    watchdog_terminal_state: WatchdogState
    server_capabilities_hash: str
    config_sha256: str
    steps: tuple[NetconfWriteStepEvidence, ...]
    postcheck_hash: str | None
    session_terminated: bool
    failure_code: str | None


class WritableRunningWriteError(RuntimeError):
    def __init__(self, code: str, *, result: WritableRunningWriteResult | None = None) -> None:
        self.code = code
        self.result = result
        super().__init__(code)


class _RunningStepError(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


RunningPostCheck = Callable[[], Awaitable[NetconfWriteCheckResult]]


class NetconfWritableRunningWriteExecutor:
    """Mutate running directly while a separately journaled watchdog is armed."""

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
        plan: WritableRunningWritePlan,
        approved_config: bytes,
        *,
        watchdog: SqliteRecoveryWatchdog,
        armed_receipt: WatchdogReceipt,
        engine_certificate_fingerprint: str,
        post_check: RunningPostCheck,
        confirm_nonce: str,
        cancel_event: asyncio.Event | None = None,
    ) -> WritableRunningWriteResult:
        server_hash, config = self._prepare(plan, approved_config, watchdog, armed_receipt)
        steps: list[NetconfWriteStepEvidence] = []
        locked = False
        mutation_started = False
        postcheck_hash: str | None = None
        failure_code: str | None = None
        session_terminated = False
        sequence = 0
        try:
            self._cancel(cancel_event)
            sequence = await self._send(
                plan, steps, sequence, "lock(running)", "lock", _lock_running_rpc
            )
            locked = True
            watchdog.heartbeat(
                plan.watchdog_arm_id,
                sequence=1,
                action_phase="pre-edit-running",
                engine_certificate_fingerprint=engine_certificate_fingerprint,
            )
            self._cancel(cancel_event)
            mutation_started = True
            sequence = await self._send(
                plan,
                steps,
                sequence,
                "edit-config(running)",
                "edit-config",
                lambda message_id: _edit_running_rpc(message_id, config, plan.capabilities),
            )
            self._cancel(cancel_event)
            checked = await post_check()
            if (
                not isinstance(checked, NetconfWriteCheckResult)
                or not checked.passed
                or not _is_hash(checked.evidence_hash)
            ):
                raise _RunningStepError("NETCONF_RUNNING_POSTCHECK_REJECTED")
            postcheck_hash = checked.evidence_hash
            receipt = watchdog.confirm(
                plan.watchdog_arm_id,
                postcheck_hash=postcheck_hash,
                confirm_nonce=confirm_nonce,
                engine_certificate_fingerprint=engine_certificate_fingerprint,
            )
            if not watchdog.verify_receipt(receipt) or receipt.state is not WatchdogState.DISARMED:
                raise _RunningStepError("NETCONF_RUNNING_WATCHDOG_CONFIRM_INVALID")
            sequence = await self._send(
                plan,
                steps,
                sequence,
                "unlock(running)",
                "unlock",
                _unlock_running_rpc,
                cleanup=True,
            )
            locked = False
        except asyncio.CancelledError:
            failure_code = "NETCONF_RUNNING_TASK_CANCELLED"
        except _RunningStepError as exc:
            failure_code = exc.code
        except Exception:
            failure_code = "NETCONF_RUNNING_EXECUTION_FAILED"
        finally:
            if failure_code and not mutation_started and locked:
                try:
                    await self._send(
                        plan,
                        steps,
                        sequence,
                        "unlock(running)",
                        "unlock",
                        _unlock_running_rpc,
                        cleanup=True,
                    )
                    locked = False
                except _RunningStepError:
                    pass
            if failure_code and mutation_started:
                try:
                    await self._session.close()
                finally:
                    session_terminated = self._session.state in {
                        NetconfSessionState.CLOSED,
                        NetconfSessionState.FAILED,
                    }

        watchdog_state = watchdog.state(plan.watchdog_arm_id)
        status = (
            WritableRunningWriteStatus.CONFIRMED
            if failure_code is None
            else WritableRunningWriteStatus.CONFIRMED_CLEANUP_FAILED
            if watchdog_state is WatchdogState.DISARMED
            else WritableRunningWriteStatus.WATCHDOG_ARMED
            if mutation_started
            else WritableRunningWriteStatus.FAILED_BEFORE_MUTATION
        )
        result = WritableRunningWriteResult(
            status=status,
            execution_context_hash=plan.execution_context_hash,
            watchdog_arm_id=plan.watchdog_arm_id,
            watchdog_terminal_state=watchdog_state,
            server_capabilities_hash=server_hash,
            config_sha256=hashlib.sha256(config).hexdigest(),
            steps=tuple(steps),
            postcheck_hash=postcheck_hash,
            session_terminated=session_terminated,
            failure_code=failure_code,
        )
        if failure_code:
            raise WritableRunningWriteError(failure_code, result=result)
        return result

    def _prepare(
        self,
        plan: WritableRunningWritePlan,
        approved_config: bytes,
        watchdog: SqliteRecoveryWatchdog,
        receipt: WatchdogReceipt,
    ) -> tuple[str, bytes]:
        if self._session.state is not NetconfSessionState.OPEN:
            raise WritableRunningWriteError("NETCONF_RUNNING_SESSION_NOT_OPEN")
        if self._session.transport_context.endpoint_id != plan.target_device_id:
            raise WritableRunningWriteError("NETCONF_RUNNING_TARGET_MISMATCH")
        if SafetyClass.CONFIGURATION_CHANGE not in plan.safety_classes:
            raise WritableRunningWriteError("NETCONF_RUNNING_SAFETY_CLASS_MISSING")
        if (
            plan.operation_sequence
            != (
                "lock(running)",
                "watchdog-heartbeat(pre-edit)",
                "edit-config(running)",
                "post-check",
                "watchdog-confirm",
                "unlock(running)",
            )
            or plan.failure_cleanup_sequence != ("unlock(running)",)
            or calculate_writable_running_plan_context_hash(plan) != plan.execution_context_hash
        ):
            raise WritableRunningWriteError("NETCONF_RUNNING_PLAN_CONTEXT_CHANGED")
        if not watchdog.verify_receipt(receipt) or receipt.state is not WatchdogState.ARMED:
            raise WritableRunningWriteError("NETCONF_RUNNING_ARMED_RECEIPT_INVALID")
        if (
            receipt.arm_id != plan.watchdog_arm_id
            or receipt.record_hash != plan.watchdog_record_hash
        ):
            raise WritableRunningWriteError("NETCONF_RUNNING_WATCHDOG_BINDING_MISMATCH")
        if watchdog.state(plan.watchdog_arm_id) is not WatchdogState.ARMED:
            raise WritableRunningWriteError("NETCONF_RUNNING_WATCHDOG_NOT_ARMED")
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None or plan.approval_expires_at <= now:
            raise WritableRunningWriteError("NETCONF_RUNNING_APPROVAL_EXPIRED")
        hello = self._session.peer_hello
        if hello is None or not hello.supports_base_1_1:
            raise WritableRunningWriteError("NETCONF_RUNNING_BASE_1_1_REQUIRED")
        live = derive_netconf_write_capabilities(hello)
        if live != plan.capabilities or live.candidate or not live.writable_running:
            raise WritableRunningWriteError("NETCONF_RUNNING_CAPABILITIES_CHANGED")
        try:
            config = _validate_approved_config(
                approved_config,
                fixture_hash=plan.fixture_hash,
                limits=self._limits,
            )
        except NetconfWriteExecutionError as exc:
            raise WritableRunningWriteError(exc.code) from exc
        return calculate_capabilities_hash(hello.capabilities), config

    @staticmethod
    def _cancel(event: asyncio.Event | None) -> None:
        if event is not None and event.is_set():
            raise _RunningStepError("NETCONF_RUNNING_CANCELLED")

    async def _send(
        self,
        plan: WritableRunningWritePlan,
        steps: list[NetconfWriteStepEvidence],
        sequence: int,
        operation: str,
        rpc_operation: str,
        builder: Callable[[str], bytes],
        *,
        cleanup: bool = False,
    ) -> int:
        sequence += 1
        message_id = f"nwr-{plan.execution_context_hash[:12]}-{sequence:02d}"
        request = builder(message_id)
        request_hash = hashlib.sha256(request).hexdigest()
        if len(request) > self._limits.max_rpc_bytes:
            raise _RunningStepError("NETCONF_RUNNING_RPC_SIZE_LIMIT")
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
                    operation,
                    message_id,
                    request_hash,
                    None,
                    "session-error",
                    cleanup,
                    (exc.code,),
                )
            )
            raise _RunningStepError(exc.code) from exc
        self._record(steps, operation, message_id, request_hash, reply, cleanup)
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
                    errors or ("NETCONF_RUNNING_RPC_REJECTED",),
                )
            )
            raise _RunningStepError("NETCONF_RUNNING_RPC_REJECTED")
        steps.append(
            NetconfWriteStepEvidence(
                operation,
                message_id,
                request_hash,
                reply_hash,
                "ok",
                cleanup,
            )
        )


def _lock_running_rpc(message_id: str) -> bytes:
    return _rpc(message_id, b"<lock><target><running/></target></lock>")


def _edit_running_rpc(
    message_id: str,
    approved_config: bytes,
    capabilities: NetconfCapabilities,
) -> bytes:
    test_option = b"<test-option>test-then-set</test-option>" if capabilities.validate else b""
    error_option = b"rollback-on-error" if capabilities.rollback_on_error else b"stop-on-error"
    return _rpc(
        message_id,
        b"<edit-config><target><running/></target>"
        b"<default-operation>merge</default-operation>"
        + test_option
        + b"<error-option>"
        + error_option
        + b"</error-option><config>"
        + approved_config
        + b"</config></edit-config>",
    )


def _unlock_running_rpc(message_id: str) -> bytes:
    return _rpc(message_id, b"<unlock><target><running/></target></unlock>")
