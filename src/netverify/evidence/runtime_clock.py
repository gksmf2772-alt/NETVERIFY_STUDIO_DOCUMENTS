"""Runtime clock identity and monotonic interval evidence."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass


class RuntimeClockError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class RuntimeClockIdentity:
    engine_instance_id: str
    boot_id: str
    worker_generation: int
    wall_clock_source: str
    wall_clock_offset_ns: int
    monotonic_source: str
    monotonic_epoch_id: str

    def __post_init__(self) -> None:
        _required_text(self.engine_instance_id, "engine_instance_id")
        _required_text(self.boot_id, "boot_id")
        _nonnegative_integer(self.worker_generation, "worker_generation")
        _required_text(self.wall_clock_source, "wall_clock_source")
        _integer(self.wall_clock_offset_ns, "wall_clock_offset_ns")
        _required_text(self.monotonic_source, "monotonic_source")
        _required_text(self.monotonic_epoch_id, "monotonic_epoch_id")


@dataclass(frozen=True, slots=True)
class RuntimeTick:
    monotonic_epoch_id: str
    tick_ns: int

    def __post_init__(self) -> None:
        _required_text(self.monotonic_epoch_id, "monotonic_epoch_id")
        _nonnegative_integer(self.tick_ns, "tick_ns")


@dataclass(frozen=True, slots=True)
class RuntimeClockEvidence:
    identity: RuntimeClockIdentity
    start_tick_ns: int
    end_tick_ns: int

    def __post_init__(self) -> None:
        if not isinstance(self.identity, RuntimeClockIdentity):
            raise TypeError("identity must be RuntimeClockIdentity")
        _nonnegative_integer(self.start_tick_ns, "start_tick_ns")
        _nonnegative_integer(self.end_tick_ns, "end_tick_ns")
        if self.end_tick_ns < self.start_tick_ns:
            raise RuntimeClockError(
                "CLOCK_TICK_ORDER_INVALID",
                "end_tick_ns must not precede start_tick_ns",
            )

    @property
    def start_tick(self) -> RuntimeTick:
        return RuntimeTick(self.identity.monotonic_epoch_id, self.start_tick_ns)

    @property
    def end_tick(self) -> RuntimeTick:
        return RuntimeTick(self.identity.monotonic_epoch_id, self.end_tick_ns)

    @property
    def duration_ns(self) -> int:
        return self.end_tick_ns - self.start_tick_ns


@dataclass(frozen=True, slots=True)
class StartedRuntimeClock:
    identity: RuntimeClockIdentity
    start_tick_ns: int
    tick_source: Callable[[], int]

    def finish(self) -> RuntimeClockEvidence:
        return RuntimeClockEvidence(
            identity=self.identity,
            start_tick_ns=self.start_tick_ns,
            end_tick_ns=self.tick_source(),
        )


def start_runtime_clock(
    identity: RuntimeClockIdentity,
    *,
    tick_source: Callable[[], int] = time.monotonic_ns,
) -> StartedRuntimeClock:
    if not isinstance(identity, RuntimeClockIdentity):
        raise TypeError("identity must be RuntimeClockIdentity")
    if not callable(tick_source):
        raise TypeError("tick_source must be callable")
    return StartedRuntimeClock(
        identity=identity,
        start_tick_ns=tick_source(),
        tick_source=tick_source,
    )


def compare_runtime_ticks(left: RuntimeTick, right: RuntimeTick) -> int:
    if not isinstance(left, RuntimeTick) or not isinstance(right, RuntimeTick):
        raise TypeError("left and right must be RuntimeTick")
    if left.monotonic_epoch_id != right.monotonic_epoch_id:
        raise RuntimeClockError(
            "CLOCK_EPOCH_MISMATCH",
            "monotonic ticks from different epochs cannot be compared directly",
        )
    return (left.tick_ns > right.tick_ns) - (left.tick_ns < right.tick_ns)


def runtime_clock_to_payload(evidence: RuntimeClockEvidence) -> dict[str, object]:
    if not isinstance(evidence, RuntimeClockEvidence):
        raise TypeError("evidence must be RuntimeClockEvidence")
    identity = evidence.identity
    return {
        "boot_id": identity.boot_id,
        "end_tick_ns": evidence.end_tick_ns,
        "engine_instance_id": identity.engine_instance_id,
        "monotonic_epoch_id": identity.monotonic_epoch_id,
        "monotonic_source": identity.monotonic_source,
        "start_tick_ns": evidence.start_tick_ns,
        "wall_clock_offset_ns": identity.wall_clock_offset_ns,
        "wall_clock_source": identity.wall_clock_source,
        "worker_generation": identity.worker_generation,
    }


def runtime_clock_from_payload(payload: object) -> RuntimeClockEvidence:
    if not isinstance(payload, Mapping):
        raise RuntimeClockError(
            "CLOCK_PAYLOAD_INVALID",
            "runtime clock payload must be a mapping",
        )
    expected = {
        "boot_id",
        "end_tick_ns",
        "engine_instance_id",
        "monotonic_epoch_id",
        "monotonic_source",
        "start_tick_ns",
        "wall_clock_offset_ns",
        "wall_clock_source",
        "worker_generation",
    }
    if set(payload) != expected:
        raise RuntimeClockError(
            "CLOCK_PAYLOAD_INVALID",
            "runtime clock payload fields are incomplete or unknown",
        )
    return RuntimeClockEvidence(
        identity=RuntimeClockIdentity(
            engine_instance_id=payload["engine_instance_id"],
            boot_id=payload["boot_id"],
            worker_generation=payload["worker_generation"],
            wall_clock_source=payload["wall_clock_source"],
            wall_clock_offset_ns=payload["wall_clock_offset_ns"],
            monotonic_source=payload["monotonic_source"],
            monotonic_epoch_id=payload["monotonic_epoch_id"],
        ),
        start_tick_ns=payload["start_tick_ns"],
        end_tick_ns=payload["end_tick_ns"],
    )


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise RuntimeClockError("CLOCK_IDENTITY_INVALID", f"{label} is required")
    return value


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeClockError("CLOCK_VALUE_INVALID", f"{label} must be an integer")
    return value


def _nonnegative_integer(value: object, label: str) -> int:
    integer = _integer(value, label)
    if integer < 0:
        raise RuntimeClockError(
            "CLOCK_VALUE_INVALID",
            f"{label} must be nonnegative",
        )
    return integer
