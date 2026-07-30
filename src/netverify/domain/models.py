"""Normative state vocabularies from the project specification."""

from __future__ import annotations

from enum import Enum


class RunState(str, Enum):
    """Persisted run states. Viewer pause is intentionally absent."""

    QUEUED = "QUEUED"
    PREFLIGHT = "PREFLIGHT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    RUNNING = "RUNNING"
    CANCELLING = "CANCELLING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    CANCELLED = "CANCELLED"
    ABORTED = "ABORTED"
    ABORTED_ENGINE_CRASH = "ABORTED_ENGINE_CRASH"


class StepState(str, Enum):
    """Persisted step states from the execution contract."""

    PENDING = "PENDING"
    READY = "READY"
    RUNNING = "RUNNING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    TIMED_OUT = "TIMED_OUT"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    CANCELLED = "CANCELLED"


class SafetyClass(str, Enum):
    """Independent safety classes. They compose as a set, not a severity."""

    READ_ONLY = "READ_ONLY"
    TEST_TRAFFIC = "TEST_TRAFFIC"
    EXTERNAL_LISTENER = "EXTERNAL_LISTENER"
    LEGACY_PROTOCOL = "LEGACY_PROTOCOL"
    CONFIGURATION_CHANGE = "CONFIGURATION_CHANGE"
    FILE_MUTATION = "FILE_MUTATION"
    AAA_DECISION = "AAA_DECISION"
    HOST_ADMIN = "HOST_ADMIN"
