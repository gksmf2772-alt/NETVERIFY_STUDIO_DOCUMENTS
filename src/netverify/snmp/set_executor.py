"""Approved SNMP SET executor with readback, rollback, and no auto-retry."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import SnmpVarBind, SnmpVersion
from .manager import SnmpExchange, SnmpManager, SnmpManagerError
from .set_policy import (
    SnmpLegacyPolicy,
    SnmpSetApproval,
    SnmpSetPlan,
    SnmpSetPolicyError,
    validate_set_preflight,
)
from .v3_manager import SnmpV3Exchange, SnmpV3Manager


@dataclass(frozen=True, slots=True)
class SnmpSetResult:
    outcome: str
    plan_hash: str
    before: tuple[SnmpVarBind, ...]
    after: tuple[SnmpVarBind, ...]
    primary_set_attempts: int
    rollback_attempts: int
    rollback_verified: bool
    response_lost: bool
    original_error_code: str | None


class SnmpSetExecutionError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        result: SnmpSetResult | None = None,
        cause_code: str | None = None,
    ) -> None:
        self.code = code
        self.result = result
        self.cause_code = cause_code
        super().__init__(message)


class SnmpSetExecutor:
    def __init__(
        self,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        legacy_policy_public_key: Ed25519PublicKey | None = None,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("clock_ns must be callable")
        if legacy_policy_public_key is not None and not isinstance(
            legacy_policy_public_key,
            Ed25519PublicKey,
        ):
            raise TypeError("legacy policy public key must be Ed25519PublicKey")
        self._clock_ns = clock_ns
        self._legacy_policy_public_key = legacy_policy_public_key

    async def execute(
        self,
        plan: SnmpSetPlan,
        approval: SnmpSetApproval,
        manager: SnmpManager | SnmpV3Manager,
        *,
        legacy_policy: SnmpLegacyPolicy | None = None,
    ) -> SnmpSetResult:
        version, host, port = self._manager_identity(manager)
        try:
            validate_set_preflight(
                plan,
                approval,
                now_ns=self._clock_ns(),
                actual_host=host,
                actual_port=port,
                version=version,
                legacy_policy=legacy_policy,
                legacy_policy_public_key=self._legacy_policy_public_key,
            )
        except SnmpSetPolicyError as cause:
            raise SnmpSetExecutionError(
                cause.code,
                "SNMP SET preflight rejected the operation",
                cause_code=cause.code,
            ) from cause

        oids = tuple(change.oid for change in plan.changes)
        try:
            before = self._response_varbinds(await manager.get(oids))
            self._require_exact_readback(before, oids, label="before")
        except (SnmpManagerError, SnmpSetExecutionError) as cause:
            raise SnmpSetExecutionError(
                "SNMP_SET_BEFORE_READ_FAILED",
                "SNMP SET before-state read failed",
                cause_code=cause.code,
            ) from cause
        if self._same_values(before, plan.changes):
            raise SnmpSetExecutionError(
                "SNMP_SET_NO_CHANGE",
                "SNMP SET desired values already match before-state",
            )

        set_error: SnmpManagerError | None = None
        try:
            await manager._set_once(plan.changes)
        except SnmpManagerError as cause:
            set_error = cause

        after: tuple[SnmpVarBind, ...] = ()
        after_error: SnmpManagerError | SnmpSetExecutionError | None = None
        try:
            after = self._response_varbinds(await manager.get(oids))
            self._require_exact_readback(after, oids, label="after")
        except (SnmpManagerError, SnmpSetExecutionError) as cause:
            after_error = cause

        if after_error is None and self._same_values(after, plan.changes):
            return SnmpSetResult(
                outcome="APPLIED_RESPONSE_LOST" if set_error is not None else "APPLIED",
                plan_hash=plan.plan_hash,
                before=before,
                after=after,
                primary_set_attempts=1,
                rollback_attempts=0,
                rollback_verified=False,
                response_lost=set_error is not None,
                original_error_code=set_error.code if set_error is not None else None,
            )

        if after_error is None and self._same_values(after, before) and set_error is not None:
            result = SnmpSetResult(
                outcome="NOT_APPLIED",
                plan_hash=plan.plan_hash,
                before=before,
                after=after,
                primary_set_attempts=1,
                rollback_attempts=0,
                rollback_verified=True,
                response_lost=set_error.code == "SNMP_TIMEOUT",
                original_error_code=set_error.code,
            )
            raise SnmpSetExecutionError(
                "SNMP_SET_NOT_APPLIED",
                "SNMP SET failed and before-state remains intact",
                result=result,
                cause_code=set_error.code,
            )

        rollback_error: SnmpManagerError | None = None
        try:
            await manager._set_once(before)
        except SnmpManagerError as cause:
            rollback_error = cause
        restored: tuple[SnmpVarBind, ...] = ()
        restore_read_error: SnmpManagerError | SnmpSetExecutionError | None = None
        try:
            restored = self._response_varbinds(await manager.get(oids))
            self._require_exact_readback(restored, oids, label="rollback")
        except (SnmpManagerError, SnmpSetExecutionError) as cause:
            restore_read_error = cause

        rollback_verified = restore_read_error is None and self._same_values(restored, before)
        result = SnmpSetResult(
            outcome="ROLLED_BACK" if rollback_verified else "RECOVERY_FAILED",
            plan_hash=plan.plan_hash,
            before=before,
            after=restored if restored else after,
            primary_set_attempts=1,
            rollback_attempts=1,
            rollback_verified=rollback_verified,
            response_lost=set_error is not None and set_error.code == "SNMP_TIMEOUT",
            original_error_code=(
                set_error.code
                if set_error is not None
                else (
                    after_error.code if after_error is not None else "SNMP_SET_POSTCHECK_MISMATCH"
                )
            ),
        )
        if rollback_verified:
            raise SnmpSetExecutionError(
                "SNMP_SET_ROLLED_BACK",
                "SNMP SET post-check failed and approved rollback restored before-state",
                result=result,
                cause_code=(
                    set_error.code
                    if set_error is not None
                    else (
                        after_error.code
                        if after_error is not None
                        else "SNMP_SET_POSTCHECK_MISMATCH"
                    )
                ),
            )
        raise SnmpSetExecutionError(
            "SNMP_SET_RECOVERY_FAILED",
            "SNMP SET rollback could not be verified",
            result=result,
            cause_code=(
                rollback_error.code
                if rollback_error is not None
                else (
                    restore_read_error.code
                    if restore_read_error is not None
                    else "SNMP_SET_ROLLBACK_MISMATCH"
                )
            ),
        )

    @staticmethod
    def _manager_identity(
        manager: SnmpManager | SnmpV3Manager,
    ) -> tuple[str, str, int]:
        if isinstance(manager, SnmpV3Manager):
            return "v3", manager.target.host, manager.target.port
        if isinstance(manager, SnmpManager):
            version = "v1" if manager.target.version is SnmpVersion.V1 else "v2c"
            return version, manager.target.host, manager.target.port
        raise TypeError("SNMP SET requires SnmpManager or SnmpV3Manager")

    @staticmethod
    def _response_varbinds(
        exchange: SnmpExchange | SnmpV3Exchange,
    ) -> tuple[SnmpVarBind, ...]:
        if isinstance(exchange, SnmpV3Exchange):
            return exchange.response.pdu.varbinds
        if isinstance(exchange, SnmpExchange):
            return exchange.response.varbinds
        raise TypeError("unexpected SNMP exchange type")

    @staticmethod
    def _require_exact_readback(
        varbinds: tuple[SnmpVarBind, ...],
        expected_oids: tuple[tuple[int, ...], ...],
        *,
        label: str,
    ) -> None:
        if tuple(varbind.oid for varbind in varbinds) != expected_oids or any(
            varbind.value.exception is not None for varbind in varbinds
        ):
            raise SnmpSetExecutionError(
                "SNMP_SET_READBACK_INVALID",
                f"SNMP SET {label} readback did not return exact values",
            )

    @staticmethod
    def _same_values(
        actual: tuple[SnmpVarBind, ...],
        expected: tuple[SnmpVarBind, ...],
    ) -> bool:
        return len(actual) == len(expected) and all(
            left.oid == right.oid
            and left.value.tag == right.value.tag
            and left.value.raw == right.value.raw
            for left, right in zip(actual, expected, strict=True)
        )
