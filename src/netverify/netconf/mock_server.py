"""In-process stateful NETCONF fixture runtime.

The runtime intentionally exposes no socket listener. It consumes and emits
NETCONF wire bytes through the shared framing codec so tests can exercise
hello negotiation, datastores, locks, candidate confirmed-commit, faults, and
RFC 5277 notifications without presenting an operational server.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from .codec import (
    NETCONF_BASE_1_0,
    NETCONF_NOTIFICATION_1_0,
    NETCONF_XML_NAMESPACE,
    NetconfFramingCodec,
    NetconfMessage,
)

NETCONF_MOCK_SYSTEM_NAMESPACE = "urn:netverify:fixture:system"
NETCONF_MOCK_NOTIFICATION_NAMESPACE = "urn:netverify:fixture:notification"
NETCONF_MOCK_MANAGEMENT_NAMESPACE = "urn:ietf:params:xml:ns:netmod:notification"

type MockClock = Callable[[], float]
type MockSleeper = Callable[[float], Awaitable[None]]


class NetconfMockServerError(RuntimeError):
    """Stable fixture profile, state, or lifecycle failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class NetconfMockServerLimits:
    """Bounds for fixture profiles and generated state."""

    max_profile_bytes: int = 1024 * 1024
    max_hostname_bytes: int = 256
    max_delay_ms: int = 10_000
    max_dropped_messages: int = 16
    max_notification_content_bytes: int = 1024 * 1024

    def __post_init__(self) -> None:
        for value in (
            self.max_profile_bytes,
            self.max_hostname_bytes,
            self.max_delay_ms,
            self.max_dropped_messages,
            self.max_notification_content_bytes,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("NETCONF mock server limits must be positive integers")


@dataclass(frozen=True, slots=True)
class NetconfMockFaultRule:
    """One deterministic message-id response fault."""

    message_id: str
    action: str
    delay_ms: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.message_id, str) or not self.message_id.strip():
            raise ValueError("NETCONF mock fault message-id must be non-empty")
        if self.action not in {"delay", "drop"}:
            raise ValueError("NETCONF mock fault action must be delay or drop")
        if isinstance(self.delay_ms, bool) or not isinstance(self.delay_ms, int):
            raise TypeError("NETCONF mock fault delay must be int")
        if self.action == "delay" and self.delay_ms < 1:
            raise ValueError("NETCONF mock delay rule requires a positive delay")
        if self.action == "drop" and self.delay_ms != 0:
            raise ValueError("NETCONF mock drop rule cannot specify a delay")


@dataclass(frozen=True, slots=True)
class NetconfMockServerProfile:
    """Validated state and fault profile used to initialize one session."""

    capabilities: tuple[str, ...]
    session_id: str
    running_hostname: str
    candidate_hostname: str
    candidate_lock_owner: str | None
    running_lock_owner: str | None
    confirmed_timeout_seconds: int
    fault_rules: tuple[NetconfMockFaultRule, ...] = ()
    maximum_delay_ms: int = 500
    maximum_dropped_messages: int = 1

    def __post_init__(self) -> None:
        if NETCONF_BASE_1_0 not in self.capabilities:
            raise ValueError("NETCONF mock profile must advertise base:1.0")
        if any(not isinstance(value, str) or not value.strip() for value in self.capabilities):
            raise ValueError("NETCONF mock capabilities must be non-empty strings")
        if len(set(self.capabilities)) != len(self.capabilities):
            raise ValueError("NETCONF mock capabilities must be unique")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ValueError("NETCONF mock session-id must be non-empty")
        for value in (self.running_hostname, self.candidate_hostname):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("NETCONF mock hostname must be non-empty")
        for owner in (self.candidate_lock_owner, self.running_lock_owner):
            if owner is not None and (not isinstance(owner, str) or not owner.strip()):
                raise ValueError("NETCONF mock lock owner must be non-empty or None")
        for value in (
            self.confirmed_timeout_seconds,
            self.maximum_delay_ms,
            self.maximum_dropped_messages,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("NETCONF mock profile bounds must be positive integers")
        if len({rule.message_id for rule in self.fault_rules}) != len(self.fault_rules):
            raise ValueError("NETCONF mock fault message-ids must be unique")

    @classmethod
    def from_fixture_files(
        cls,
        state_path: Path | str,
        fault_path: Path | str | None = None,
        *,
        session_id: str = "101",
        limits: NetconfMockServerLimits | None = None,
    ) -> NetconfMockServerProfile:
        """Load the committed JSON fixture profiles with strict bounds."""

        active_limits = limits or NetconfMockServerLimits()
        state = _load_profile(state_path, active_limits)
        if state.get("profile_type") != "netconf-state":
            raise NetconfMockServerError(
                "NETCONF_MOCK_STATE_PROFILE_INVALID",
                "NETCONF mock state profile has the wrong profile_type.",
            )
        try:
            capabilities = tuple(state["capabilities"])
            datastores = state["datastores"]
            lock_state = state["lock_state"]
            confirmed = state["confirmed_commit"]
            running_hostname = datastores["running"]["system"]["hostname"]
            candidate_hostname = datastores["candidate"]["system"]["hostname"]
            candidate_owner = lock_state["candidate"]["owner_session_id"]
            running_owner = lock_state["running"]["owner_session_id"]
            timeout_seconds = confirmed["timeout_seconds"]
        except (KeyError, TypeError) as cause:
            raise NetconfMockServerError(
                "NETCONF_MOCK_STATE_PROFILE_INVALID",
                "NETCONF mock state profile is missing required fields.",
            ) from cause

        fault_rules: tuple[NetconfMockFaultRule, ...] = ()
        maximum_delay_ms = 500
        maximum_dropped_messages = 1
        if fault_path is not None:
            fault = _load_profile(fault_path, active_limits)
            if fault.get("profile_type") != "netconf-transport-fault":
                raise NetconfMockServerError(
                    "NETCONF_MOCK_FAULT_PROFILE_INVALID",
                    "NETCONF mock fault profile has the wrong profile_type.",
                )
            try:
                bounds = fault["bounds"]
                maximum_delay_ms = bounds["maximum_delay_ms"]
                maximum_dropped_messages = bounds["maximum_dropped_messages_per_session"]
                fault_rules = tuple(
                    NetconfMockFaultRule(
                        message_id=rule["message_id"],
                        action=rule["action"],
                        delay_ms=rule.get("delay_ms", 0),
                    )
                    for rule in fault["rules"]
                )
            except (KeyError, TypeError) as cause:
                raise NetconfMockServerError(
                    "NETCONF_MOCK_FAULT_PROFILE_INVALID",
                    "NETCONF mock fault profile is missing required fields.",
                ) from cause

        profile = cls(
            capabilities=capabilities,
            session_id=session_id,
            running_hostname=running_hostname,
            candidate_hostname=candidate_hostname,
            candidate_lock_owner=candidate_owner,
            running_lock_owner=running_owner,
            confirmed_timeout_seconds=timeout_seconds,
            fault_rules=fault_rules,
            maximum_delay_ms=maximum_delay_ms,
            maximum_dropped_messages=maximum_dropped_messages,
        )
        _validate_profile_bounds(profile, active_limits)
        return profile


@dataclass(frozen=True, slots=True)
class NetconfMockServerSnapshot:
    """Observable state for deterministic fixture assertions."""

    running_hostname: str
    candidate_hostname: str
    candidate_lock_owner: str | None
    running_lock_owner: str | None
    confirmed_commit_pending: bool
    subscription_active: bool
    dropped_messages: int
    closed: bool


@dataclass(slots=True)
class _PendingConfirmedCommit:
    rollback_hostname: str
    deadline: float


def _load_profile(
    path: Path | str,
    limits: NetconfMockServerLimits,
) -> Mapping[str, object]:
    profile_path = Path(path)
    payload = profile_path.read_bytes()
    if len(payload) > limits.max_profile_bytes:
        raise NetconfMockServerError(
            "NETCONF_MOCK_PROFILE_SIZE_LIMIT",
            "NETCONF mock profile exceeds its configured byte limit.",
        )
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise NetconfMockServerError(
            "NETCONF_MOCK_PROFILE_JSON_INVALID",
            "NETCONF mock profile must be valid UTF-8 JSON.",
        ) from cause
    if not isinstance(value, dict):
        raise NetconfMockServerError(
            "NETCONF_MOCK_PROFILE_OBJECT_REQUIRED",
            "NETCONF mock profile must contain a JSON object.",
        )
    return value


def _validate_profile_bounds(
    profile: NetconfMockServerProfile,
    limits: NetconfMockServerLimits,
) -> None:
    if any(
        len(value.encode("utf-8")) > limits.max_hostname_bytes
        for value in (profile.running_hostname, profile.candidate_hostname)
    ):
        raise NetconfMockServerError(
            "NETCONF_MOCK_HOSTNAME_SIZE_LIMIT",
            "NETCONF mock hostname exceeds its configured byte limit.",
        )
    if profile.maximum_delay_ms > limits.max_delay_ms or any(
        rule.delay_ms > profile.maximum_delay_ms for rule in profile.fault_rules
    ):
        raise NetconfMockServerError(
            "NETCONF_MOCK_DELAY_LIMIT",
            "NETCONF mock fault delay exceeds its configured limit.",
        )
    if profile.maximum_dropped_messages > limits.max_dropped_messages:
        raise NetconfMockServerError(
            "NETCONF_MOCK_DROP_LIMIT",
            "NETCONF mock drop bound exceeds its configured limit.",
        )


def _namespace(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") and "}" in tag else ""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _direct_child(parent: ET.Element, name: str) -> ET.Element | None:
    return next(
        (child for child in parent if child.tag == f"{{{NETCONF_XML_NAMESPACE}}}{name}"),
        None,
    )


def _hostname_config(hostname: str) -> bytes:
    return (
        f'<system xmlns="{NETCONF_MOCK_SYSTEM_NAMESPACE}"><hostname>'
        f"{escape(hostname)}</hostname></system>"
    ).encode()


def _validated_hostname(config: ET.Element, max_bytes: int) -> str:
    if config.tag != f"{{{NETCONF_MOCK_SYSTEM_NAMESPACE}}}system":
        raise NetconfMockServerError(
            "NETCONF_MOCK_SCHEMA_INVALID",
            "NETCONF mock config requires the fixture system container.",
        )
    children = tuple(config)
    hostname_tag = f"{{{NETCONF_MOCK_SYSTEM_NAMESPACE}}}hostname"
    if (
        config.attrib
        or (config.text or "").strip()
        or len(children) != 1
        or children[0].tag != hostname_tag
    ):
        raise NetconfMockServerError(
            "NETCONF_MOCK_SCHEMA_INVALID",
            "NETCONF mock system config requires exactly one hostname leaf.",
        )
    hostname = children[0]
    value = (hostname.text or "").strip()
    if hostname.attrib or tuple(hostname) or not value:
        raise NetconfMockServerError(
            "NETCONF_MOCK_SCHEMA_INVALID",
            "NETCONF mock hostname must contain non-empty text only.",
        )
    if len(value.encode("utf-8")) > max_bytes:
        raise NetconfMockServerError(
            "NETCONF_MOCK_HOSTNAME_SIZE_LIMIT",
            "NETCONF mock hostname exceeds its configured byte limit.",
        )
    return value


class NetconfMockServer:
    """Single-session, in-process stateful NETCONF fixture."""

    def __init__(
        self,
        profile: NetconfMockServerProfile,
        *,
        limits: NetconfMockServerLimits | None = None,
        clock: MockClock | None = None,
        sleeper: MockSleeper | None = None,
    ) -> None:
        if not isinstance(profile, NetconfMockServerProfile):
            raise TypeError("NETCONF mock server requires NetconfMockServerProfile")
        self._limits = limits or NetconfMockServerLimits()
        _validate_profile_bounds(profile, self._limits)
        self._profile = profile
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or asyncio.sleep
        self._codec = NetconfFramingCodec()
        self._running_hostname = profile.running_hostname
        self._candidate_hostname = profile.candidate_hostname
        self._lock_owners = {
            "candidate": profile.candidate_lock_owner,
            "running": profile.running_lock_owner,
        }
        self._pending_confirmed: _PendingConfirmedCommit | None = None
        self._subscription_active = False
        self._dropped_messages = 0
        self._started = False
        self._closed = False

    @property
    def profile(self) -> NetconfMockServerProfile:
        return self._profile

    @property
    def snapshot(self) -> NetconfMockServerSnapshot:
        self._expire_confirmed_commit()
        return NetconfMockServerSnapshot(
            running_hostname=self._running_hostname,
            candidate_hostname=self._candidate_hostname,
            candidate_lock_owner=self._lock_owners["candidate"],
            running_lock_owner=self._lock_owners["running"],
            confirmed_commit_pending=self._pending_confirmed is not None,
            subscription_active=self._subscription_active,
            dropped_messages=self._dropped_messages,
            closed=self._closed,
        )

    def start(self) -> bytes:
        """Return the server hello using mandatory base:1.0 EOM framing."""

        if self._started:
            raise NetconfMockServerError(
                "NETCONF_MOCK_ALREADY_STARTED",
                "NETCONF mock server hello was already emitted.",
            )
        self._started = True
        capability_xml = "".join(
            f"<capability>{escape(capability)}</capability>"
            for capability in self._profile.capabilities
        )
        hello = (
            f'<hello xmlns="{NETCONF_XML_NAMESPACE}"><capabilities>{capability_xml}'
            f"</capabilities><session-id>{escape(self._profile.session_id)}</session-id></hello>"
        ).encode()
        return self._codec.encode_hello(hello)

    async def receive(self, data: bytes | bytearray | memoryview) -> tuple[bytes, ...]:
        """Consume client wire bytes and return zero or more framed server messages."""

        if not self._started:
            raise NetconfMockServerError(
                "NETCONF_MOCK_NOT_STARTED",
                "NETCONF mock server hello must be emitted before receiving data.",
            )
        if self._closed:
            raise NetconfMockServerError(
                "NETCONF_MOCK_CLOSED",
                "NETCONF mock server session is closed.",
            )
        responses: list[bytes] = []
        for message in self._codec.feed(data):
            if message.is_hello:
                continue
            if message.root_name != "rpc":
                raise NetconfMockServerError(
                    "NETCONF_MOCK_RPC_REQUIRED",
                    "NETCONF mock server accepts rpc messages only.",
                )
            self._expire_confirmed_commit()
            reply = self._handle_rpc(message)
            rule = next(
                (
                    candidate
                    for candidate in self._profile.fault_rules
                    if candidate.message_id == message.message_id
                ),
                None,
            )
            if rule is not None and rule.action == "delay":
                await self._sleeper(rule.delay_ms / 1000)
            if rule is not None and rule.action == "drop":
                if self._dropped_messages >= self._profile.maximum_dropped_messages:
                    raise NetconfMockServerError(
                        "NETCONF_MOCK_DROP_BUDGET_EXHAUSTED",
                        "NETCONF mock session exceeded its configured drop budget.",
                    )
                self._dropped_messages += 1
                continue
            responses.append(self._codec.encode_message(reply))
        return tuple(responses)

    def emit_notification(self, content_xml: bytes, *, event_time: str) -> bytes:
        """Frame one RFC 5277 event for an accepted subscription."""

        if not self._subscription_active:
            raise NetconfMockServerError(
                "NETCONF_MOCK_SUBSCRIPTION_REQUIRED",
                "NETCONF mock notification requires an active subscription.",
            )
        content = bytes(content_xml)
        if not content or len(content) > self._limits.max_notification_content_bytes:
            raise NetconfMockServerError(
                "NETCONF_MOCK_NOTIFICATION_SIZE_LIMIT",
                "NETCONF mock notification content is empty or over limit.",
            )
        if not isinstance(event_time, str) or not event_time.strip():
            raise NetconfMockServerError(
                "NETCONF_MOCK_EVENT_TIME_INVALID",
                "NETCONF mock notification event time must be non-empty.",
            )
        try:
            element = ET.fromstring(content)
        except ET.ParseError as cause:
            raise NetconfMockServerError(
                "NETCONF_MOCK_NOTIFICATION_XML_INVALID",
                "NETCONF mock notification content must be one XML element.",
            ) from cause
        if _local_name(element.tag) in {"notification", "eventTime"}:
            raise NetconfMockServerError(
                "NETCONF_MOCK_NOTIFICATION_CONTENT_INVALID",
                "NETCONF mock event content cannot replace the RFC 5277 envelope.",
            )
        payload = (
            (
                f'<notification xmlns="{NETCONF_NOTIFICATION_1_0}"><eventTime>'
                f"{escape(event_time)}</eventTime>"
            ).encode()
            + content
            + b"</notification>"
        )
        return self._codec.encode_message(payload)

    def _handle_rpc(self, message: NetconfMessage) -> bytes:
        root = ET.fromstring(message.payload)
        operations = tuple(root)
        assert message.message_id is not None
        if len(operations) != 1:
            return self._rpc_error(
                message.message_id,
                "malformed-message",
                "RPC requires exactly one operation.",
            )
        operation = operations[0]
        name = _local_name(operation.tag)
        namespace = _namespace(operation.tag)
        if name == "create-subscription":
            if namespace != NETCONF_NOTIFICATION_1_0:
                return self._rpc_error(
                    message.message_id,
                    "unknown-namespace",
                    "create-subscription uses the wrong namespace.",
                )
            return self._create_subscription(message.message_id)
        if namespace != NETCONF_XML_NAMESPACE:
            return self._rpc_error(
                message.message_id,
                "unknown-namespace",
                f"{name} uses the wrong namespace.",
            )
        handler = {
            "get": self._get,
            "get-config": self._get_config,
            "lock": self._lock,
            "unlock": self._unlock,
            "edit-config": self._edit_config,
            "validate": self._validate,
            "commit": self._commit,
            "cancel-commit": self._cancel_commit,
            "discard-changes": self._discard_changes,
            "close-session": self._close_session,
        }.get(name)
        if handler is None:
            return self._rpc_error(
                message.message_id,
                "operation-not-supported",
                f"NETCONF mock operation {name!r} is not supported.",
            )
        return handler(message.message_id, operation)

    def _get(self, message_id: str, operation: ET.Element) -> bytes:
        streams_tag = f"{{{NETCONF_MOCK_MANAGEMENT_NAMESPACE}}}streams"
        if any(element.tag == streams_tag for element in operation.iter()):
            management = NETCONF_MOCK_MANAGEMENT_NAMESPACE
            data = (
                f'<data><netconf xmlns="{management}"><streams><stream>'
                "<name>NETCONF</name><description>NETCONF mock default stream</description>"
                "<replaySupport>true</replaySupport>"
                "<replayLogCreationTime>1970-01-01T00:00:00Z</replayLogCreationTime>"
                "</stream></streams></netconf></data>"
            ).encode()
            return self._rpc_reply(message_id, data)
        return self._data_reply(message_id, self._running_hostname)

    def _get_config(self, message_id: str, operation: ET.Element) -> bytes:
        source = _direct_child(operation, "source")
        datastore = self._datastore_name(source)
        if datastore is None:
            return self._rpc_error(
                message_id,
                "invalid-value",
                "get-config source must be running or candidate.",
            )
        hostname = self._candidate_hostname if datastore == "candidate" else self._running_hostname
        return self._data_reply(message_id, hostname)

    def _lock(self, message_id: str, operation: ET.Element) -> bytes:
        datastore = self._datastore_name(_direct_child(operation, "target"))
        if datastore is None:
            return self._rpc_error(
                message_id,
                "invalid-value",
                "lock target must be running or candidate.",
            )
        owner = self._lock_owners[datastore]
        if owner not in {None, self._profile.session_id}:
            return self._rpc_error(
                message_id,
                "lock-denied",
                f"{datastore} is locked by another session.",
            )
        self._lock_owners[datastore] = self._profile.session_id
        return self._ok_reply(message_id)

    def _unlock(self, message_id: str, operation: ET.Element) -> bytes:
        datastore = self._datastore_name(_direct_child(operation, "target"))
        if datastore is None:
            return self._rpc_error(
                message_id,
                "invalid-value",
                "unlock target must be running or candidate.",
            )
        if self._lock_owners[datastore] != self._profile.session_id:
            return self._rpc_error(
                message_id,
                "lock-denied",
                f"{datastore} is not locked by this session.",
            )
        self._lock_owners[datastore] = None
        return self._ok_reply(message_id)

    def _edit_config(self, message_id: str, operation: ET.Element) -> bytes:
        datastore = self._datastore_name(_direct_child(operation, "target"))
        config = _direct_child(operation, "config")
        if datastore != "candidate" or config is None or len(tuple(config)) != 1:
            return self._rpc_error(
                message_id,
                "invalid-value",
                "edit-config requires one candidate config subtree.",
            )
        try:
            hostname = _validated_hostname(
                next(iter(config)),
                self._limits.max_hostname_bytes,
            )
        except NetconfMockServerError as cause:
            return self._rpc_error(message_id, "invalid-value", str(cause))
        self._candidate_hostname = hostname
        return self._ok_reply(message_id)

    def _validate(self, message_id: str, operation: ET.Element) -> bytes:
        datastore = self._datastore_name(_direct_child(operation, "source"))
        if datastore != "candidate":
            return self._rpc_error(
                message_id,
                "invalid-value",
                "validate source must be candidate.",
            )
        return self._ok_reply(message_id)

    def _commit(self, message_id: str, operation: ET.Element) -> bytes:
        confirmed = _direct_child(operation, "confirmed")
        if confirmed is not None:
            if self._pending_confirmed is not None:
                return self._rpc_error(
                    message_id,
                    "operation-failed",
                    "A confirmed commit is already pending.",
                )
            timeout = self._profile.confirmed_timeout_seconds
            timeout_element = _direct_child(operation, "confirm-timeout")
            if timeout_element is not None:
                try:
                    timeout = int((timeout_element.text or "").strip())
                except ValueError:
                    timeout = 0
            if timeout < 1:
                return self._rpc_error(
                    message_id,
                    "invalid-value",
                    "confirm-timeout must be a positive integer.",
                )
            self._pending_confirmed = _PendingConfirmedCommit(
                rollback_hostname=self._running_hostname,
                deadline=self._now() + timeout,
            )
            self._running_hostname = self._candidate_hostname
            return self._ok_reply(message_id)
        if self._pending_confirmed is None:
            return self._rpc_error(
                message_id,
                "operation-not-supported",
                "Regular candidate commit is outside the V1 mock profile.",
            )
        self._pending_confirmed = None
        self._candidate_hostname = self._running_hostname
        return self._ok_reply(message_id)

    def _cancel_commit(self, message_id: str, operation: ET.Element) -> bytes:
        if tuple(operation) or (operation.text or "").strip():
            return self._rpc_error(
                message_id,
                "invalid-value",
                "cancel-commit must be empty.",
            )
        if self._pending_confirmed is None:
            return self._rpc_error(
                message_id,
                "operation-failed",
                "No confirmed commit is pending.",
            )
        self._running_hostname = self._pending_confirmed.rollback_hostname
        self._pending_confirmed = None
        return self._ok_reply(message_id)

    def _discard_changes(self, message_id: str, operation: ET.Element) -> bytes:
        if tuple(operation) or (operation.text or "").strip():
            return self._rpc_error(
                message_id,
                "invalid-value",
                "discard-changes must be empty.",
            )
        self._candidate_hostname = self._running_hostname
        return self._ok_reply(message_id)

    def _close_session(self, message_id: str, operation: ET.Element) -> bytes:
        if tuple(operation) or (operation.text or "").strip():
            return self._rpc_error(
                message_id,
                "invalid-value",
                "close-session must be empty.",
            )
        self._closed = True
        self._lock_owners = {"candidate": None, "running": None}
        return self._ok_reply(message_id)

    def _create_subscription(self, message_id: str) -> bytes:
        if self._subscription_active:
            return self._rpc_error(
                message_id,
                "operation-failed",
                "Only one NETCONF mock subscription is supported.",
            )
        self._subscription_active = True
        return self._ok_reply(message_id)

    def _datastore_name(self, container: ET.Element | None) -> str | None:
        if container is None or len(tuple(container)) != 1:
            return None
        child = next(iter(container))
        if _namespace(child.tag) != NETCONF_XML_NAMESPACE:
            return None
        name = _local_name(child.tag)
        return name if name in {"running", "candidate"} else None

    def _expire_confirmed_commit(self) -> None:
        if self._pending_confirmed is not None and self._now() >= self._pending_confirmed.deadline:
            self._running_hostname = self._pending_confirmed.rollback_hostname
            self._candidate_hostname = self._running_hostname
            self._pending_confirmed = None

    def _now(self) -> float:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise NetconfMockServerError(
                "NETCONF_MOCK_CLOCK_INVALID",
                "NETCONF mock clock must return a finite number.",
            )
        result = float(value)
        if not math.isfinite(result):
            raise NetconfMockServerError(
                "NETCONF_MOCK_CLOCK_INVALID",
                "NETCONF mock clock must return a finite number.",
            )
        return result

    @staticmethod
    def _rpc_reply(message_id: str, content: bytes) -> bytes:
        return (
            (
                f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{escape(message_id)}">'
            ).encode()
            + content
            + b"</rpc-reply>"
        )

    def _data_reply(self, message_id: str, hostname: str) -> bytes:
        return self._rpc_reply(
            message_id,
            b"<data>" + _hostname_config(hostname) + b"</data>",
        )

    def _ok_reply(self, message_id: str) -> bytes:
        return self._rpc_reply(message_id, b"<ok/>")

    def _rpc_error(self, message_id: str, error_tag: str, message: str) -> bytes:
        content = (
            "<rpc-error><error-type>protocol</error-type>"
            f"<error-tag>{escape(error_tag)}</error-tag>"
            "<error-severity>error</error-severity>"
            f"<error-message>{escape(message)}</error-message></rpc-error>"
        ).encode()
        return self._rpc_reply(message_id, content)
