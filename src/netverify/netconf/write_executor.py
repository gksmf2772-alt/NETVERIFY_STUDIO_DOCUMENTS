"""Fail-closed NETCONF candidate confirmed-commit execution.

Only plans produced by :mod:`netverify.netconf.write_policy` are admitted.
The executor binds the approved exact XML fixture to the wire bytes, verifies
the live peer capabilities and target identity, and records hash-only evidence
for normal, cleanup, cancellation, and timeout-rollback paths.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from xml.etree import ElementTree as ET

from netverify.domain import SafetyClass

from .codec import NETCONF_XML_NAMESPACE, NetconfHello
from .session import NetconfRpcReply, NetconfSession, NetconfSessionError, NetconfSessionState
from .write_policy import (
    NetconfCapabilities,
    NetconfWritePath,
    NetconfWritePlan,
    calculate_write_plan_context_hash,
)

NETCONF_CANDIDATE_CAPABILITY = "urn:ietf:params:netconf:capability:candidate:1.0"
NETCONF_CONFIRMED_COMMIT_CAPABILITY = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"
NETCONF_VALIDATE_CAPABILITY = "urn:ietf:params:netconf:capability:validate:1.1"
NETCONF_ROLLBACK_ON_ERROR_CAPABILITY = "urn:ietf:params:netconf:capability:rollback-on-error:1.0"
NETCONF_WRITABLE_RUNNING_CAPABILITY = "urn:ietf:params:netconf:capability:writable-running:1.0"

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_MIN_CONFIRMED_TIMEOUT_SECONDS = 30
_MAX_CONFIRMED_TIMEOUT_SECONDS = 600
class NetconfWriteExecutionStatus(str, Enum):
    """Terminal status retained in redaction-safe execution evidence."""

    CONFIRMED = "confirmed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT_ROLLBACK_VERIFIED = "timeout-rollback-verified"


@dataclass(frozen=True, slots=True)
class NetconfWriteExecutorLimits:
    """Hard bounds applied before approved XML reaches session framing."""

    max_rpc_bytes: int = 2 * 1024 * 1024
    max_config_bytes: int = 1024 * 1024
    max_config_nodes: int = 10_000
    max_config_depth: int = 64
    max_attributes_per_node: int = 64
    max_text_bytes: int = 256 * 1024
    rpc_timeout_seconds: float = 30.0
    rollback_grace_seconds: float = 5.0

    def __post_init__(self) -> None:
        integer_bounds = (
            self.max_rpc_bytes,
            self.max_config_bytes,
            self.max_config_nodes,
            self.max_config_depth,
            self.max_attributes_per_node,
            self.max_text_bytes,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in integer_bounds
        ):
            raise ValueError("NETCONF write bounds must be positive integers")
        durations = (self.rpc_timeout_seconds, self.rollback_grace_seconds)
        if any(
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not math.isfinite(value)
            or value < 0
            for value in durations
        ):
            raise ValueError("NETCONF write durations must be finite and non-negative")
        if self.rpc_timeout_seconds == 0:
            raise ValueError("NETCONF write RPC timeout must be positive")


@dataclass(frozen=True, slots=True)
class NetconfWriteCheckResult:
    """Caller-owned post-check verdict represented only by evidence hash."""

    passed: bool
    evidence_hash: str


@dataclass(frozen=True, slots=True)
class NetconfRollbackCheckResult:
    """Observed timeout-rollback state and independently stored evidence hash."""

    observed_snapshot_hash: str
    evidence_hash: str


@dataclass(frozen=True, slots=True)
class NetconfWriteStepEvidence:
    """Hash-only evidence for one attempted NETCONF operation."""

    operation: str
    message_id: str
    request_sha256: str
    reply_sha256: str | None
    outcome: str
    cleanup: bool
    error_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NetconfWriteExecutionResult:
    """Redaction-safe terminal evidence without configuration or reply plaintext."""

    status: NetconfWriteExecutionStatus
    execution_context_hash: str
    target_device_id: str
    server_capabilities_hash: str
    config_sha256: str
    persist_id: str
    lock_candidate: bool
    steps: tuple[NetconfWriteStepEvidence, ...]
    post_check_evidence_hash: str | None
    observed_rollback_snapshot_hash: str | None
    rollback_verified: bool
    unlock_attempted: bool
    unlock_succeeded: bool
    lock_release_mechanism: str | None
    confirmed_commit_active: bool
    confirmed_commit_outcome_unknown: bool
    session_terminated: bool
    failure_code: str | None


class NetconfWriteExecutionError(RuntimeError):
    """Stable execution failure with optional hash-only terminal evidence."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        result: NetconfWriteExecutionResult | None = None,
    ) -> None:
        self.code = code
        self.result = result
        super().__init__(message)


class NetconfWriteTaskCancelled(asyncio.CancelledError):
    """Task cancellation which retains best-effort cleanup evidence."""

    def __init__(self, result: NetconfWriteExecutionResult) -> None:
        self.result = result
        super().__init__("NETCONF write execution was cancelled.")


@dataclass(slots=True)
class _ExecutionState:
    steps: list[NetconfWriteStepEvidence]
    locked: bool = False
    confirmed_active: bool = False
    confirmed_outcome_unknown: bool = False
    unlock_attempted: bool = False
    unlock_succeeded: bool = False
    lock_release_mechanism: str | None = None
    session_terminated: bool = False
    post_check_evidence_hash: str | None = None
    observed_rollback_snapshot_hash: str | None = None
    rollback_verified: bool = False
    failure_code: str | None = None
    message_sequence: int = 0


class _StepFailed(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _ExecutionAborted(RuntimeError):
    def __init__(self, code: str, *, cancelled: bool = False) -> None:
        self.code = code
        self.cancelled = cancelled
        super().__init__(code)


type NetconfPostCheck = Callable[[], Awaitable[NetconfWriteCheckResult]]
type NetconfRollbackCheck = Callable[[str], Awaitable[NetconfRollbackCheckResult]]
type AsyncSleeper = Callable[[float], Awaitable[None]]
type Clock = Callable[[], datetime]


def _has_capability(capabilities: Collection[str], expected: str) -> bool:
    return any(value == expected or value.startswith(f"{expected}?") for value in capabilities)


def derive_netconf_write_capabilities(hello: NetconfHello) -> NetconfCapabilities:
    """Derive the exact RFC 6241 write gates from a parsed peer hello."""

    confirmed_commit = _has_capability(
        hello.capabilities,
        NETCONF_CONFIRMED_COMMIT_CAPABILITY,
    )
    return NetconfCapabilities(
        candidate=_has_capability(hello.capabilities, NETCONF_CANDIDATE_CAPABILITY),
        confirmed_commit=confirmed_commit,
        cancel_commit=confirmed_commit,
        validate=_has_capability(hello.capabilities, NETCONF_VALIDATE_CAPABILITY),
        rollback_on_error=_has_capability(
            hello.capabilities,
            NETCONF_ROLLBACK_ON_ERROR_CAPABILITY,
        ),
        writable_running=_has_capability(
            hello.capabilities,
            NETCONF_WRITABLE_RUNNING_CAPABILITY,
        ),
    )


def calculate_capabilities_hash(capabilities: Collection[str]) -> str:
    """Hash the sorted exact capability strings advertised by the peer."""

    payload = json.dumps(
        sorted(capabilities),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _is_sha256(value: str | None) -> bool:
    return bool(value and _SHA256_PATTERN.fullmatch(value))


def _expected_operations(
    capabilities: NetconfCapabilities, lock_candidate: bool
) -> tuple[str, ...]:
    operations = []
    if lock_candidate:
        operations.append("lock(candidate)")
    operations.append("edit-config(candidate)")
    if capabilities.validate:
        operations.append("validate(candidate)")
    operations.extend(
        (
            "confirmed-commit",
            "post-check(candidate)",
            "confirm-commit",
        )
    )
    if lock_candidate:
        operations.append("unlock(candidate)")
    return tuple(operations)


def _expected_cleanup(lock_candidate: bool) -> tuple[str, ...]:
    operations = ["cancel-commit(if-active)"]
    if lock_candidate:
        operations.extend(("discard-changes(candidate)", "unlock(candidate)"))
    return tuple(operations)


def _validate_approved_config(
    approved_config: bytes,
    *,
    fixture_hash: str,
    limits: NetconfWriteExecutorLimits,
) -> bytes:
    if not isinstance(approved_config, bytes):
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_BYTES_REQUIRED",
            "Approved NETCONF configuration must be exact bytes.",
        )
    actual_hash = hashlib.sha256(approved_config).hexdigest()
    if actual_hash != fixture_hash:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_FIXTURE_HASH_MISMATCH",
            "Approved NETCONF configuration bytes do not match the bound fixture hash.",
        )
    if not approved_config:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_EMPTY",
            "Approved NETCONF configuration cannot be empty.",
        )
    if len(approved_config) > limits.max_config_bytes:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_SIZE_LIMIT",
            "Approved NETCONF configuration exceeds its byte limit.",
        )
    try:
        decoded = approved_config.decode("utf-8")
    except UnicodeDecodeError as cause:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_ENCODING_INVALID",
            "Approved NETCONF configuration must be valid UTF-8.",
        ) from cause
    lowered = decoded.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_DTD_FORBIDDEN",
            "DTD and entity declarations are forbidden in approved NETCONF configuration.",
        )
    if "<!--" in decoded or "<?" in decoded:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_MARKUP_FORBIDDEN",
            "Comments and processing instructions are forbidden in approved NETCONF configuration.",
        )
    try:
        root = ET.fromstring(
            b"<netverify-config-validation-root>"
            + approved_config
            + b"</netverify-config-validation-root>"
        )
    except ET.ParseError as cause:
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_XML_INVALID",
            "Approved NETCONF configuration must be a self-contained XML fragment.",
        ) from cause
    if not list(root):
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_ROOT_REQUIRED",
            "Approved NETCONF configuration requires at least one data-model element.",
        )
    if (root.text or "").strip() or any((child.tail or "").strip() for child in root):
        raise NetconfWriteExecutionError(
            "NETCONF_WRITE_CONFIG_TOP_LEVEL_TEXT",
            "Approved NETCONF configuration cannot contain top-level text.",
        )

    node_count = 0
    text_bytes = 0
    stack = [(child, 1) for child in reversed(root)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count > limits.max_config_nodes:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CONFIG_NODE_LIMIT",
                "Approved NETCONF configuration exceeds its node limit.",
            )
        if depth > limits.max_config_depth:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CONFIG_DEPTH_LIMIT",
                "Approved NETCONF configuration exceeds its depth limit.",
            )
        if len(node.attrib) > limits.max_attributes_per_node:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CONFIG_ATTRIBUTE_LIMIT",
                "Approved NETCONF configuration exceeds its per-node attribute limit.",
            )
        if isinstance(node.tag, str):
            namespace = (
                node.tag[1:].split("}", 1)[0]
                if node.tag.startswith("{") and "}" in node.tag
                else ""
            )
            if namespace == NETCONF_XML_NAMESPACE:
                raise NetconfWriteExecutionError(
                    "NETCONF_WRITE_CONFIG_PROTOCOL_ELEMENT_FORBIDDEN",
                    "NETCONF protocol elements are forbidden inside approved configuration data.",
                )
        for text in (node.text, node.tail):
            if text:
                text_bytes += len(text.encode("utf-8"))
                if text_bytes > limits.max_text_bytes:
                    raise NetconfWriteExecutionError(
                        "NETCONF_WRITE_CONFIG_TEXT_LIMIT",
                        "Approved NETCONF configuration exceeds its text limit.",
                    )
        stack.extend((child, depth + 1) for child in reversed(node))

    for child in root:
        namespace = (
            child.tag[1:].split("}", 1)[0]
            if isinstance(child.tag, str) and child.tag.startswith("{") and "}" in child.tag
            else ""
        )
        if not namespace:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CONFIG_NAMESPACE_REQUIRED",
                "Each top-level configuration data element requires a model namespace.",
            )
    return approved_config


def _rpc(message_id: str, operation: bytes) -> bytes:
    return (
        f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">'.encode()
        + operation
        + b"</rpc>"
    )


def _lock_rpc(message_id: str) -> bytes:
    return _rpc(
        message_id,
        b"<lock><target><candidate/></target></lock>",
    )


def _edit_config_rpc(
    message_id: str,
    approved_config: bytes,
    capabilities: NetconfCapabilities,
) -> bytes:
    test_option = b"<test-option>test-then-set</test-option>" if capabilities.validate else b""
    error_option = b"rollback-on-error" if capabilities.rollback_on_error else b"stop-on-error"
    return _rpc(
        message_id,
        b"<edit-config><target><candidate/></target>"
        b"<default-operation>merge</default-operation>"
        + test_option
        + b"<error-option>"
        + error_option
        + b"</error-option><config>"
        + approved_config
        + b"</config></edit-config>",
    )


def _validate_rpc(message_id: str) -> bytes:
    return _rpc(
        message_id,
        b"<validate><source><candidate/></source></validate>",
    )


def _confirmed_commit_rpc(message_id: str, timeout_seconds: int, persist_id: str) -> bytes:
    return _rpc(
        message_id,
        (
            "<commit><confirmed/>"
            f"<confirm-timeout>{timeout_seconds}</confirm-timeout>"
            f"<persist>{persist_id}</persist>"
            "</commit>"
        ).encode(),
    )


def _confirm_commit_rpc(message_id: str, persist_id: str) -> bytes:
    return _rpc(
        message_id,
        f"<commit><persist-id>{persist_id}</persist-id></commit>".encode(),
    )


def _cancel_commit_rpc(message_id: str, persist_id: str) -> bytes:
    return _rpc(
        message_id,
        f"<cancel-commit><persist-id>{persist_id}</persist-id></cancel-commit>".encode(),
    )


def _discard_changes_rpc(message_id: str) -> bytes:
    return _rpc(message_id, b"<discard-changes/>")


def _unlock_rpc(message_id: str) -> bytes:
    return _rpc(
        message_id,
        b"<unlock><target><candidate/></target></unlock>",
    )


class NetconfCandidateWriteExecutor:
    """Execute one approved candidate confirmed-commit plan on an open session."""

    def __init__(
        self,
        session: NetconfSession,
        *,
        limits: NetconfWriteExecutorLimits | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._session = session
        self._limits = limits or NetconfWriteExecutorLimits()
        self._clock = clock or (lambda: datetime.now(UTC))

    async def execute(
        self,
        plan: NetconfWritePlan,
        approved_config: bytes,
        *,
        post_check: NetconfPostCheck,
        cancel_event: asyncio.Event | None = None,
    ) -> NetconfWriteExecutionResult:
        """Apply, post-check, confirm, and unlock or raise with cleanup evidence."""

        server_hash, config = self._prepare(plan, approved_config)
        state = _ExecutionState(steps=[])
        terminal_status = NetconfWriteExecutionStatus.CONFIRMED
        externally_cancelled = False

        try:
            if plan.lock_candidate:
                self._raise_if_cancelled(cancel_event)
                await self._send(
                    plan,
                    state,
                    "lock(candidate)",
                    "lock",
                    _lock_rpc,
                )
                state.locked = True

            self._raise_if_cancelled(cancel_event)
            await self._send(
                plan,
                state,
                "edit-config(candidate)",
                "edit-config",
                lambda message_id: _edit_config_rpc(
                    message_id,
                    config,
                    plan.capabilities,
                ),
            )

            if plan.capabilities.validate:
                self._raise_if_cancelled(cancel_event)
                await self._send(
                    plan,
                    state,
                    "validate(candidate)",
                    "validate",
                    _validate_rpc,
                )

            self._raise_if_cancelled(cancel_event)
            await self._send_confirmed_commit(plan, state)
            state.confirmed_active = True

            self._raise_if_cancelled(cancel_event)
            state.post_check_evidence_hash = await self._run_post_check(post_check)
            self._raise_if_cancelled(cancel_event)

            await self._send(
                plan,
                state,
                "confirm-commit",
                "commit",
                lambda message_id: _confirm_commit_rpc(message_id, plan.persist_id),
            )
            state.confirmed_active = False
        except _ExecutionAborted as error:
            terminal_status = (
                NetconfWriteExecutionStatus.CANCELLED
                if error.cancelled
                else NetconfWriteExecutionStatus.FAILED
            )
            state.failure_code = error.code
        except _StepFailed as error:
            terminal_status = NetconfWriteExecutionStatus.FAILED
            state.failure_code = error.code
        except asyncio.CancelledError:
            terminal_status = NetconfWriteExecutionStatus.CANCELLED
            state.failure_code = "NETCONF_WRITE_TASK_CANCELLED"
            externally_cancelled = True
        finally:
            if terminal_status is not NetconfWriteExecutionStatus.CONFIRMED:
                await self._cleanup(plan, state)
            if state.locked:
                await self._release_lock(plan, state)
            self._sync_session_termination(state)

        result = self._result(
            plan,
            state,
            status=terminal_status,
            server_capabilities_hash=server_hash,
            config_sha256=hashlib.sha256(config).hexdigest(),
        )
        if externally_cancelled:
            raise NetconfWriteTaskCancelled(result)
        if terminal_status is not NetconfWriteExecutionStatus.CONFIRMED:
            raise NetconfWriteExecutionError(
                state.failure_code or "NETCONF_WRITE_FAILED",
                "NETCONF candidate confirmed-commit execution failed.",
                result=result,
            )
        if plan.lock_candidate and not state.unlock_succeeded:
            result = self._result(
                plan,
                state,
                status=NetconfWriteExecutionStatus.FAILED,
                server_capabilities_hash=server_hash,
                config_sha256=hashlib.sha256(config).hexdigest(),
            )
            raise NetconfWriteExecutionError(
                state.failure_code or "NETCONF_WRITE_UNLOCK_FAILED",
                "NETCONF write completed but candidate unlock did not succeed.",
                result=result,
            )
        return result

    async def verify_timeout_rollback(
        self,
        plan: NetconfWritePlan,
        approved_config: bytes,
        *,
        rollback_check: NetconfRollbackCheck,
        sleeper: AsyncSleeper = asyncio.sleep,
    ) -> NetconfWriteExecutionResult:
        """Terminate after persisted confirmed-commit and verify before-state later."""

        server_hash, config = self._prepare(plan, approved_config)
        state = _ExecutionState(steps=[])
        terminal_status = NetconfWriteExecutionStatus.TIMEOUT_ROLLBACK_VERIFIED
        externally_cancelled = False
        intentionally_terminated = False

        try:
            if plan.lock_candidate:
                await self._send(plan, state, "lock(candidate)", "lock", _lock_rpc)
                state.locked = True
            await self._send(
                plan,
                state,
                "edit-config(candidate)",
                "edit-config",
                lambda message_id: _edit_config_rpc(
                    message_id,
                    config,
                    plan.capabilities,
                ),
            )
            if plan.capabilities.validate:
                await self._send(
                    plan,
                    state,
                    "validate(candidate)",
                    "validate",
                    _validate_rpc,
                )
            await self._send_confirmed_commit(plan, state)
            state.confirmed_active = True

            await self._session.close()
            intentionally_terminated = True
            state.session_terminated = True
            state.locked = False
            state.lock_release_mechanism = "session-termination"
            await sleeper(plan.confirmed_timeout_seconds + self._limits.rollback_grace_seconds)
            rollback_result = await rollback_check(plan.before_snapshot_hash)
            if isinstance(rollback_result, NetconfRollbackCheckResult):
                state.observed_rollback_snapshot_hash = rollback_result.observed_snapshot_hash
                state.post_check_evidence_hash = rollback_result.evidence_hash
            self._validate_rollback_check(plan, rollback_result)
            state.rollback_verified = True
            state.confirmed_active = False
        except _StepFailed as error:
            terminal_status = NetconfWriteExecutionStatus.FAILED
            state.failure_code = error.code
        except _ExecutionAborted as error:
            terminal_status = NetconfWriteExecutionStatus.FAILED
            state.failure_code = error.code
        except asyncio.CancelledError:
            terminal_status = NetconfWriteExecutionStatus.CANCELLED
            state.failure_code = "NETCONF_WRITE_TASK_CANCELLED"
            externally_cancelled = True
        except Exception:
            terminal_status = NetconfWriteExecutionStatus.FAILED
            state.failure_code = "NETCONF_TIMEOUT_ROLLBACK_CHECK_FAILED"
        finally:
            if not intentionally_terminated and terminal_status in {
                NetconfWriteExecutionStatus.FAILED,
                NetconfWriteExecutionStatus.CANCELLED,
            }:
                await self._cleanup(plan, state)
                if state.locked:
                    await self._release_lock(plan, state)
            self._sync_session_termination(state)

        result = self._result(
            plan,
            state,
            status=terminal_status,
            server_capabilities_hash=server_hash,
            config_sha256=hashlib.sha256(config).hexdigest(),
        )
        if externally_cancelled:
            raise NetconfWriteTaskCancelled(result)
        if terminal_status is not NetconfWriteExecutionStatus.TIMEOUT_ROLLBACK_VERIFIED:
            raise NetconfWriteExecutionError(
                state.failure_code or "NETCONF_TIMEOUT_ROLLBACK_CHECK_FAILED",
                "NETCONF confirmed-commit timeout rollback was not verified.",
                result=result,
            )
        return result

    def _prepare(
        self,
        plan: NetconfWritePlan,
        approved_config: bytes,
    ) -> tuple[str, bytes]:
        if self._session.state is not NetconfSessionState.OPEN:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_SESSION_NOT_OPEN",
                "NETCONF writes require an open verified session.",
            )
        if self._session.transport_context.endpoint_id != plan.target_device_id:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_TARGET_MISMATCH",
                "The open NETCONF session does not match the approved target.",
            )
        if plan.path is not NetconfWritePath.CANDIDATE_CONFIRMED:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_PATH_INVALID",
                "The executor only admits candidate confirmed-commit plans.",
            )
        if SafetyClass.CONFIGURATION_CHANGE not in plan.safety_classes:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_SAFETY_CLASS_MISSING",
                "The approved write plan lacks CONFIGURATION_CHANGE safety.",
            )
        if not (
            plan.capabilities.candidate
            and plan.capabilities.confirmed_commit
            and plan.capabilities.cancel_commit
        ):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_CAPABILITIES_INVALID",
                "The approved write plan lacks required candidate rollback capabilities.",
            )
        if plan.operation_sequence != _expected_operations(
            plan.capabilities, plan.lock_candidate
        ):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_SEQUENCE_INVALID",
                "The approved write operation sequence is not the V1 sequence.",
            )
        if plan.failure_cleanup_sequence != _expected_cleanup(plan.lock_candidate):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_CLEANUP_INVALID",
                "The approved write cleanup sequence is not the V1 sequence.",
            )
        if (
            isinstance(plan.confirmed_timeout_seconds, bool)
            or not isinstance(plan.confirmed_timeout_seconds, int)
            or not (
                _MIN_CONFIRMED_TIMEOUT_SECONDS
                <= plan.confirmed_timeout_seconds
                <= _MAX_CONFIRMED_TIMEOUT_SECONDS
            )
        ):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_TIMEOUT_INVALID",
                "The approved confirmed timeout is outside the V1 range.",
            )
        if not all(
            _is_sha256(value)
            for value in (
                plan.execution_context_hash,
                plan.schema_hash,
                plan.fixture_hash,
                plan.before_snapshot_hash,
                plan.scenario_hash,
                plan.parameter_hash,
                plan.inventory_hash,
                plan.policy_hash,
            )
        ):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_HASH_INVALID",
                "The approved write plan contains an invalid SHA-256 binding.",
            )
        if calculate_write_plan_context_hash(plan) != plan.execution_context_hash:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PLAN_CONTEXT_CHANGED",
                "The immutable write plan no longer matches its approved context.",
            )
        if plan.persist_id != f"netverify-{plan.execution_context_hash[:32]}":
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PERSIST_ID_INVALID",
                "The confirmed-commit persist identifier is not context-bound.",
            )

        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CLOCK_CONTEXT_INVALID",
                "NETCONF write execution time must include a timezone.",
            )
        if (
            not isinstance(plan.approval_expires_at, datetime)
            or plan.approval_expires_at.tzinfo is None
            or plan.approval_expires_at.utcoffset() is None
        ):
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_APPROVAL_EXPIRY_INVALID",
                "NETCONF write approval expiry must include a timezone.",
            )
        if plan.approval_expires_at <= now:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_APPROVAL_EXPIRED",
                "NETCONF write approval expired before wire execution.",
            )

        hello = self._session.peer_hello
        if hello is None:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_PEER_HELLO_REQUIRED",
                "NETCONF write execution requires a parsed peer hello.",
            )
        if not hello.supports_base_1_1:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_BASE_1_1_REQUIRED",
                "NETCONF confirmed-commit execution requires base:1.1.",
            )
        live_capabilities = derive_netconf_write_capabilities(hello)
        if live_capabilities != plan.capabilities:
            raise NetconfWriteExecutionError(
                "NETCONF_WRITE_CAPABILITIES_CHANGED",
                "Live NETCONF write capabilities differ from the approved plan.",
            )

        config = _validate_approved_config(
            approved_config,
            fixture_hash=plan.fixture_hash,
            limits=self._limits,
        )
        return calculate_capabilities_hash(hello.capabilities), config

    @staticmethod
    def _raise_if_cancelled(cancel_event: asyncio.Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise _ExecutionAborted("NETCONF_WRITE_CANCELLED", cancelled=True)

    async def _run_post_check(self, post_check: NetconfPostCheck) -> str:
        try:
            result = await post_check()
        except asyncio.CancelledError:
            raise
        except Exception as cause:
            raise _ExecutionAborted("NETCONF_WRITE_POST_CHECK_FAILED") from cause
        if (
            not isinstance(result, NetconfWriteCheckResult)
            or not isinstance(result.passed, bool)
            or not _is_sha256(result.evidence_hash)
        ):
            raise _ExecutionAborted("NETCONF_WRITE_POST_CHECK_EVIDENCE_INVALID")
        if not result.passed:
            raise _ExecutionAborted("NETCONF_WRITE_POST_CHECK_REJECTED")
        return result.evidence_hash

    @staticmethod
    def _validate_rollback_check(
        plan: NetconfWritePlan,
        result: NetconfRollbackCheckResult,
    ) -> None:
        if not isinstance(result, NetconfRollbackCheckResult) or not all(
            _is_sha256(value) for value in (result.observed_snapshot_hash, result.evidence_hash)
        ):
            raise _ExecutionAborted("NETCONF_TIMEOUT_ROLLBACK_EVIDENCE_INVALID")
        if result.observed_snapshot_hash != plan.before_snapshot_hash:
            raise _ExecutionAborted("NETCONF_TIMEOUT_ROLLBACK_STATE_MISMATCH")

    async def _send(
        self,
        plan: NetconfWritePlan,
        state: _ExecutionState,
        evidence_operation: str,
        rpc_operation: str,
        request_builder: Callable[[str], bytes],
        *,
        cleanup: bool = False,
    ) -> None:
        state.message_sequence += 1
        message_id = f"nvw-{plan.execution_context_hash[:12]}-{state.message_sequence:02d}"
        request = request_builder(message_id)
        request_hash = hashlib.sha256(request).hexdigest()
        if len(request) > self._limits.max_rpc_bytes:
            state.steps.append(
                NetconfWriteStepEvidence(
                    operation=evidence_operation,
                    message_id=message_id,
                    request_sha256=request_hash,
                    reply_sha256=None,
                    outcome="request-size-limit",
                    cleanup=cleanup,
                    error_codes=("NETCONF_WRITE_RPC_SIZE_LIMIT",),
                )
            )
            raise _StepFailed("NETCONF_WRITE_RPC_SIZE_LIMIT")
        try:
            reply = await self._session._rpc_for_write_executor(
                request,
                expected_operation=rpc_operation,
                timeout_seconds=self._limits.rpc_timeout_seconds,
            )
        except asyncio.CancelledError:
            raise
        except NetconfSessionError as error:
            state.steps.append(
                NetconfWriteStepEvidence(
                    operation=evidence_operation,
                    message_id=message_id,
                    request_sha256=request_hash,
                    reply_sha256=None,
                    outcome="session-error",
                    cleanup=cleanup,
                    error_codes=(error.code,),
                )
            )
            raise _StepFailed(error.code) from error
        except Exception as cause:
            state.steps.append(
                NetconfWriteStepEvidence(
                    operation=evidence_operation,
                    message_id=message_id,
                    request_sha256=request_hash,
                    reply_sha256=None,
                    outcome="unexpected-error",
                    cleanup=cleanup,
                    error_codes=("NETCONF_WRITE_RPC_UNEXPECTED",),
                )
            )
            raise _StepFailed("NETCONF_WRITE_RPC_UNEXPECTED") from cause

        self._record_reply(
            state,
            evidence_operation=evidence_operation,
            message_id=message_id,
            request_hash=request_hash,
            reply=reply,
            cleanup=cleanup,
        )

    async def _send_confirmed_commit(
        self,
        plan: NetconfWritePlan,
        state: _ExecutionState,
    ) -> None:
        state.confirmed_outcome_unknown = True
        try:
            await self._send(
                plan,
                state,
                "confirmed-commit",
                "commit",
                lambda message_id: _confirmed_commit_rpc(
                    message_id,
                    plan.confirmed_timeout_seconds,
                    plan.persist_id,
                ),
            )
        except _StepFailed:
            if state.steps[-1].outcome in {"request-size-limit", "rpc-error"}:
                state.confirmed_outcome_unknown = False
            raise
        else:
            state.confirmed_outcome_unknown = False

    @staticmethod
    def _record_reply(
        state: _ExecutionState,
        *,
        evidence_operation: str,
        message_id: str,
        request_hash: str,
        reply: NetconfRpcReply,
        cleanup: bool,
    ) -> None:
        reply_hash = hashlib.sha256(reply.message.payload).hexdigest()
        error_tags = tuple(error.error_tag for error in reply.errors if error.error_tag)
        if not reply.successful:
            state.steps.append(
                NetconfWriteStepEvidence(
                    operation=evidence_operation,
                    message_id=message_id,
                    request_sha256=request_hash,
                    reply_sha256=reply_hash,
                    outcome="rpc-error",
                    cleanup=cleanup,
                    error_codes=error_tags or ("NETCONF_WRITE_RPC_REJECTED",),
                )
            )
            raise _StepFailed("NETCONF_WRITE_RPC_REJECTED")
        if not reply.has_ok:
            state.steps.append(
                NetconfWriteStepEvidence(
                    operation=evidence_operation,
                    message_id=message_id,
                    request_sha256=request_hash,
                    reply_sha256=reply_hash,
                    outcome="ok-required",
                    cleanup=cleanup,
                    error_codes=("NETCONF_WRITE_OK_REQUIRED",),
                )
            )
            raise _StepFailed("NETCONF_WRITE_OK_REQUIRED")
        state.steps.append(
            NetconfWriteStepEvidence(
                operation=evidence_operation,
                message_id=message_id,
                request_sha256=request_hash,
                reply_sha256=reply_hash,
                outcome="ok",
                cleanup=cleanup,
            )
        )

    async def _cleanup(self, plan: NetconfWritePlan, state: _ExecutionState) -> None:
        if state.confirmed_active or state.confirmed_outcome_unknown:
            try:
                await self._send(
                    plan,
                    state,
                    "cancel-commit",
                    "cancel-commit",
                    lambda message_id: _cancel_commit_rpc(message_id, plan.persist_id),
                    cleanup=True,
                )
                state.confirmed_active = False
                state.confirmed_outcome_unknown = False
            except _StepFailed:
                pass
        if state.locked:
            try:
                await self._send(
                    plan,
                    state,
                    "discard-changes(candidate)",
                    "discard-changes",
                    _discard_changes_rpc,
                    cleanup=True,
                )
            except _StepFailed:
                pass

    async def _release_lock(self, plan: NetconfWritePlan, state: _ExecutionState) -> None:
        state.unlock_attempted = True
        try:
            await self._send(
                plan,
                state,
                "unlock(candidate)",
                "unlock",
                _unlock_rpc,
                cleanup=True,
            )
            state.unlock_succeeded = True
            state.locked = False
            state.lock_release_mechanism = "unlock-rpc"
            return
        except _StepFailed:
            if state.failure_code is None:
                state.failure_code = "NETCONF_WRITE_UNLOCK_FAILED"

        try:
            await self._session.close()
        except Exception:
            state.session_terminated = self._session.state in {
                NetconfSessionState.CLOSED,
                NetconfSessionState.FAILED,
            }
        else:
            state.session_terminated = True
        if state.session_terminated:
            state.locked = False
            state.lock_release_mechanism = "session-termination"

    def _sync_session_termination(self, state: _ExecutionState) -> None:
        if self._session.state in {
            NetconfSessionState.CLOSED,
            NetconfSessionState.FAILED,
        }:
            state.session_terminated = True
            if state.locked:
                state.locked = False
                state.lock_release_mechanism = "session-termination"

    @staticmethod
    def _result(
        plan: NetconfWritePlan,
        state: _ExecutionState,
        *,
        status: NetconfWriteExecutionStatus,
        server_capabilities_hash: str,
        config_sha256: str,
    ) -> NetconfWriteExecutionResult:
        return NetconfWriteExecutionResult(
            status=status,
            execution_context_hash=plan.execution_context_hash,
            target_device_id=plan.target_device_id,
            server_capabilities_hash=server_capabilities_hash,
            config_sha256=config_sha256,
            persist_id=plan.persist_id,
            lock_candidate=plan.lock_candidate,
            steps=tuple(state.steps),
            post_check_evidence_hash=state.post_check_evidence_hash,
            observed_rollback_snapshot_hash=state.observed_rollback_snapshot_hash,
            rollback_verified=state.rollback_verified,
            unlock_attempted=state.unlock_attempted,
            unlock_succeeded=state.unlock_succeeded,
            lock_release_mechanism=state.lock_release_mechanism,
            confirmed_commit_active=state.confirmed_active,
            confirmed_commit_outcome_unknown=state.confirmed_outcome_unknown,
            session_terminated=state.session_terminated,
            failure_code=state.failure_code,
        )
