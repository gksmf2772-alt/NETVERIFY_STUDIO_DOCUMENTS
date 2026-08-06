"""Async NETCONF session lifecycle over an injected SSH subsystem channel.

The session owns NETCONF hello exchange, framing, RPC correlation, notification
delivery, and fail-closed teardown.  It deliberately does not implement SSH
authentication itself: a concrete adapter provides an authenticated,
host-key-verified byte transport and never passes plaintext credentials here.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from enum import Enum
from typing import Protocol
from xml.etree import ElementTree as ET

from .codec import (
    NETCONF_XML_NAMESPACE,
    NetconfCodecError,
    NetconfFramingCodec,
    NetconfHello,
    NetconfLimits,
    NetconfMessage,
)

NETCONF_SSH_PORT = 830
NETCONF_SSH_SUBSYSTEM = "netconf"
_NETCONF_NOTIFICATION_NAMESPACE = "urn:ietf:params:xml:ns:netconf:notification:1.0"
_NETCONF_NOTIFICATION_CAPABILITY = "urn:ietf:params:netconf:capability:notification:1.0"
_NETCONF_INTERLEAVE_CAPABILITY = "urn:ietf:params:netconf:capability:interleave:1.0"
_NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE = "urn:ietf:params:xml:ns:netmod:notification"
NETCONF_READ_OPERATIONS = frozenset(
    {
        "close-session",
        "create-subscription",
        "get",
        "get-config",
    }
)
_READ_OPERATION_NAMESPACES = {
    "close-session": NETCONF_XML_NAMESPACE,
    "create-subscription": _NETCONF_NOTIFICATION_NAMESPACE,
    "get": NETCONF_XML_NAMESPACE,
    "get-config": NETCONF_XML_NAMESPACE,
}
_WRITE_OPERATION_NAMESPACES = {
    "cancel-commit": NETCONF_XML_NAMESPACE,
    "commit": NETCONF_XML_NAMESPACE,
    "discard-changes": NETCONF_XML_NAMESPACE,
    "edit-config": NETCONF_XML_NAMESPACE,
    "lock": NETCONF_XML_NAMESPACE,
    "unlock": NETCONF_XML_NAMESPACE,
    "validate": NETCONF_XML_NAMESPACE,
}


class NetconfSessionState(str, Enum):
    """Observable lifecycle of one NETCONF-over-SSH channel."""

    NEW = "new"
    STARTING = "starting"
    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"
    FAILED = "failed"


class NetconfSessionError(RuntimeError):
    """Stable, redaction-safe session or RPC failure."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        message_id: str | None = None,
    ) -> None:
        self.code = code
        self.message_id = message_id
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class NetconfSshContext:
    """Non-secret evidence supplied by the concrete SSH transport adapter."""

    endpoint_id: str
    remote_host: str
    remote_port: int
    subsystem: str
    host_key_verified: bool
    host_key_fingerprint: str
    authenticated: bool
    credential_ref: str


class NetconfSshTransport(Protocol):
    """Authenticated SSH byte-channel contract consumed by the session worker."""

    @property
    def context(self) -> NetconfSshContext:
        """Return non-secret connection and trust evidence."""

    async def open_subsystem(self, subsystem: str) -> None:
        """Open the named SSH subsystem after authentication and trust checks."""

    async def read(self, max_bytes: int) -> bytes:
        """Read up to ``max_bytes``; return ``b""`` on peer EOF."""

    async def write(self, data: bytes) -> None:
        """Write the complete byte sequence or raise without claiming success."""

    async def close(self) -> None:
        """Close the SSH channel and release adapter-owned resources."""


@dataclass(frozen=True, slots=True)
class NetconfSessionConfig:
    """Hard session bounds independent of XML and framing limits."""

    hello_timeout_seconds: float = 10.0
    default_rpc_timeout_seconds: float = 30.0
    close_timeout_seconds: float = 5.0
    read_size_bytes: int = 64 * 1024
    max_pending_rpcs: int = 64
    max_notification_queue: int = 256

    def __post_init__(self) -> None:
        durations = (
            self.hello_timeout_seconds,
            self.default_rpc_timeout_seconds,
            self.close_timeout_seconds,
        )
        if any(
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not math.isfinite(value)
            or value <= 0
            for value in durations
        ):
            raise ValueError("NETCONF session timeouts must be finite and positive")
        counts = (
            self.read_size_bytes,
            self.max_pending_rpcs,
            self.max_notification_queue,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in counts
        ):
            raise ValueError("NETCONF session bounds must be positive integers")


@dataclass(frozen=True, slots=True)
class NetconfRpcError:
    """Structured RFC 6241 ``rpc-error`` content with raw ``error-info``."""

    error_type: str | None
    error_tag: str | None
    error_severity: str | None
    error_app_tag: str | None
    error_path: str | None
    error_message: str | None
    error_message_language: str | None
    error_info_xml: bytes | None


@dataclass(frozen=True, slots=True)
class NetconfRpcReply:
    """Correlated RPC reply and its structured result/error summary."""

    message: NetconfMessage
    result_names: tuple[str, ...]
    errors: tuple[NetconfRpcError, ...]

    @property
    def successful(self) -> bool:
        return not self.errors

    @property
    def has_ok(self) -> bool:
        return "ok" in self.result_names


def _local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _namespace(name: str) -> str:
    if name.startswith("{") and "}" in name:
        return name[1:].split("}", 1)[0]
    return ""


def _is_netconf_element(element: ET.Element, name: str) -> bool:
    return _local_name(element.tag) == name and _namespace(element.tag) == NETCONF_XML_NAMESPACE


def _element_text(element: ET.Element | None) -> str | None:
    if element is None:
        return None
    value = "".join(element.itertext()).strip()
    return value or None


def _direct_child(element: ET.Element, name: str) -> ET.Element | None:
    return next((child for child in element if _is_netconf_element(child, name)), None)


def _parse_rpc_error(element: ET.Element) -> NetconfRpcError:
    message = _direct_child(element, "error-message")
    info = _direct_child(element, "error-info")
    language = None
    if message is not None:
        language = next(
            (
                value
                for attribute, value in message.attrib.items()
                if _local_name(attribute) == "lang"
            ),
            None,
        )
    return NetconfRpcError(
        error_type=_element_text(_direct_child(element, "error-type")),
        error_tag=_element_text(_direct_child(element, "error-tag")),
        error_severity=_element_text(_direct_child(element, "error-severity")),
        error_app_tag=_element_text(_direct_child(element, "error-app-tag")),
        error_path=_element_text(_direct_child(element, "error-path")),
        error_message=_element_text(message),
        error_message_language=language,
        error_info_xml=(
            ET.tostring(info, encoding="utf-8", short_empty_elements=True)
            if info is not None
            else None
        ),
    )


def _parse_rpc_reply(message: NetconfMessage) -> NetconfRpcReply:
    root = ET.fromstring(message.payload)
    children = list(root)
    return NetconfRpcReply(
        message=message,
        result_names=tuple(_local_name(child.tag) for child in children),
        errors=tuple(
            _parse_rpc_error(child) for child in children if _is_netconf_element(child, "rpc-error")
        ),
    )


def _outbound_rpc_identity(
    payload: bytes,
    *,
    allowed_operation_namespaces: dict[str, str],
    rejection_message: str,
) -> tuple[str, str]:
    root = ET.fromstring(payload)
    if _local_name(root.tag) != "rpc":
        raise NetconfSessionError(
            "NETCONF_OUTBOUND_RPC_REQUIRED",
            "The NETCONF session can only send rpc application messages.",
        )
    message_id = next(
        value for attribute, value in root.attrib.items() if _local_name(attribute) == "message-id"
    )
    operations = list(root)
    if len(operations) != 1:
        raise NetconfSessionError(
            "NETCONF_RPC_OPERATION_COUNT_INVALID",
            "A NETCONF RPC must contain exactly one operation.",
            message_id=message_id,
        )
    operation = _local_name(operations[0].tag)
    expected_namespace = allowed_operation_namespaces.get(operation)
    if expected_namespace is None or _namespace(operations[0].tag) != expected_namespace:
        raise NetconfSessionError(
            "NETCONF_RPC_OPERATION_NOT_ALLOWED",
            rejection_message,
            message_id=message_id,
        )
    return message_id, operation


def _subscription_has_stop_time(payload: bytes) -> bool:
    root = ET.fromstring(payload)
    operation = next(iter(root))
    stop_tag = f"{{{_NETCONF_NOTIFICATION_NAMESPACE}}}stopTime"
    return any(child.tag == stop_tag for child in operation)


def _notification_lifecycle_marker(payload: bytes) -> str | None:
    root = ET.fromstring(payload)
    replay_tag = f"{{{_NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}replayComplete"
    complete_tag = f"{{{_NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}notificationComplete"
    markers = {child.tag for child in root if child.tag in {replay_tag, complete_tag}}
    if markers == {replay_tag}:
        return "replay-complete"
    if markers == {complete_tag}:
        return "notification-complete"
    return None


def _clone_error(
    error: NetconfSessionError,
    *,
    message_id: str | None = None,
) -> NetconfSessionError:
    return NetconfSessionError(
        error.code,
        str(error),
        message_id=message_id if message_id is not None else error.message_id,
    )


class NetconfSession:
    """One bounded NETCONF client session over a verified SSH subsystem."""

    def __init__(
        self,
        transport: NetconfSshTransport,
        local_hello: bytes,
        *,
        codec_limits: NetconfLimits | None = None,
        config: NetconfSessionConfig | None = None,
    ) -> None:
        self._transport = transport
        self._local_hello_payload = bytes(local_hello)
        self._codec = NetconfFramingCodec(codec_limits)
        self._config = config or NetconfSessionConfig()
        self._state = NetconfSessionState.NEW
        self._failure: NetconfSessionError | None = None
        self._terminal_error: NetconfSessionError | None = None
        self._transport_started = False
        self._reader_task: asyncio.Task[None] | None = None
        self._hello_future: asyncio.Future[NetconfHello] | None = None
        self._pending: dict[str, asyncio.Future[NetconfRpcReply]] = {}
        self._notifications: asyncio.Queue[NetconfMessage] = asyncio.Queue(
            maxsize=self._config.max_notification_queue
        )
        self._send_lock = asyncio.Lock()
        self._termination_lock = asyncio.Lock()
        self._terminated = asyncio.Event()
        self._subscription_pending = False
        self._subscription_active = False
        self._subscription_has_stop_time = False
        self._subscription_replay_complete_seen = False
        self._subscription_rpc_window_open = False
        self._subscription_marker_backlog: list[str] = []

    @property
    def state(self) -> NetconfSessionState:
        return self._state

    @property
    def failure(self) -> NetconfSessionError | None:
        return self._failure

    @property
    def peer_hello(self) -> NetconfHello | None:
        return self._codec.peer_hello

    @property
    def transport_context(self) -> NetconfSshContext:
        return self._transport.context

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    @property
    def notification_count(self) -> int:
        return self._notifications.qsize()

    @property
    def notification_subscription_pending(self) -> bool:
        return self._subscription_pending

    @property
    def notification_subscription_active(self) -> bool:
        return self._subscription_active

    @property
    def notification_rpc_interleave_allowed(self) -> bool:
        return self._subscription_active and self._subscription_rpc_window_open

    async def start(self) -> NetconfHello:
        """Validate trust evidence, open ``netconf``, and exchange both hellos."""

        if self._state is not NetconfSessionState.NEW:
            raise NetconfSessionError(
                "NETCONF_SESSION_STATE_INVALID",
                f"NETCONF session cannot start from state {self._state.value}.",
            )
        try:
            self._validate_ssh_context()
            local_wire = self._codec.encode_hello(self._local_hello_payload)
        except NetconfSessionError as error:
            self._mark_prestart_failure(error)
            raise
        except NetconfCodecError as error:
            session_error = NetconfSessionError(error.code, str(error))
            self._mark_prestart_failure(session_error)
            raise session_error from error

        self._state = NetconfSessionState.STARTING
        self._hello_future = asyncio.get_running_loop().create_future()
        try:
            hello = await asyncio.wait_for(
                self._open_and_exchange_hello(local_wire),
                timeout=self._config.hello_timeout_seconds,
            )
        except TimeoutError as cause:
            error = NetconfSessionError(
                "NETCONF_HELLO_TIMEOUT",
                "The NETCONF peer hello did not arrive before the session deadline.",
            )
            await self._terminate(NetconfSessionState.FAILED, error)
            raise error from cause
        except asyncio.CancelledError:
            error = NetconfSessionError(
                "NETCONF_SESSION_START_CANCELLED",
                "NETCONF session startup was cancelled.",
            )
            await self._terminate(NetconfSessionState.FAILED, error)
            raise
        except NetconfSessionError as error:
            await self._terminate(NetconfSessionState.FAILED, error)
            raise
        except Exception as cause:
            error = NetconfSessionError(
                "NETCONF_SSH_OPEN_FAILED",
                "The verified SSH transport could not open the NETCONF subsystem.",
            )
            await self._terminate(NetconfSessionState.FAILED, error)
            raise error from cause

        if self._state is NetconfSessionState.FAILED:
            assert self._failure is not None
            raise _clone_error(self._failure)
        self._state = NetconfSessionState.OPEN
        return hello

    async def rpc(
        self,
        payload: bytes,
        *,
        timeout_seconds: float | None = None,
    ) -> NetconfRpcReply:
        """Send one approved read/subscription RPC and await its exact reply."""

        return await self._rpc(
            payload,
            timeout_seconds=timeout_seconds,
            allowed_operation_namespaces=_READ_OPERATION_NAMESPACES,
            rejection_message=(
                "The generic NETCONF session only permits approved read and "
                "subscription operations."
            ),
        )

    async def _rpc_for_write_executor(
        self,
        payload: bytes,
        *,
        expected_operation: str,
        timeout_seconds: float | None = None,
    ) -> NetconfRpcReply:
        """Send one exact operation selected by the dedicated write executor."""

        expected_namespace = _WRITE_OPERATION_NAMESPACES.get(expected_operation)
        if expected_namespace is None:
            raise NetconfSessionError(
                "NETCONF_WRITE_OPERATION_NOT_ALLOWED",
                "The dedicated NETCONF write path received an unsupported operation.",
            )
        return await self._rpc(
            payload,
            timeout_seconds=timeout_seconds,
            allowed_operation_namespaces={expected_operation: expected_namespace},
            rejection_message=(
                "The NETCONF write request does not match the executor's expected operation."
            ),
        )

    async def _rpc(
        self,
        payload: bytes,
        *,
        timeout_seconds: float | None,
        allowed_operation_namespaces: dict[str, str],
        rejection_message: str,
    ) -> NetconfRpcReply:
        """Send one admitted RPC and await exactly one reply with the same message-id."""

        timeout = (
            self._config.default_rpc_timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("NETCONF RPC timeout must be finite and positive")

        async with self._send_lock:
            self._require_open()
            if len(self._pending) >= self._config.max_pending_rpcs:
                raise NetconfSessionError(
                    "NETCONF_PENDING_RPC_LIMIT",
                    "The NETCONF pending RPC limit has been reached.",
                )
            try:
                wire = self._codec.encode_message(payload)
                message_id, operation = _outbound_rpc_identity(
                    payload,
                    allowed_operation_namespaces=allowed_operation_namespaces,
                    rejection_message=rejection_message,
                )
            except NetconfSessionError:
                raise
            except NetconfCodecError as error:
                raise NetconfSessionError(error.code, str(error)) from error
            if message_id in self._pending:
                raise NetconfSessionError(
                    "NETCONF_MESSAGE_ID_IN_USE",
                    "A NETCONF RPC with this message-id is already pending.",
                    message_id=message_id,
                )
            subscription_has_stop_time = self._admit_subscription_operation(
                operation,
                payload,
                message_id=message_id,
            )

            future: asyncio.Future[NetconfRpcReply] = asyncio.get_running_loop().create_future()
            self._pending[message_id] = future
            try:
                await self._transport.write(wire)
            except asyncio.CancelledError:
                if operation == "create-subscription":
                    self._subscription_pending = False
                self._discard_pending(message_id, future)
                error = NetconfSessionError(
                    "NETCONF_RPC_CANCELLED",
                    "NETCONF RPC transmission was cancelled.",
                    message_id=message_id,
                )
                await self._terminate(NetconfSessionState.FAILED, error)
                raise
            except Exception as cause:
                if operation == "create-subscription":
                    self._subscription_pending = False
                self._discard_pending(message_id, future)
                error = NetconfSessionError(
                    "NETCONF_TRANSPORT_WRITE_FAILED",
                    "The SSH transport failed while writing a NETCONF RPC.",
                    message_id=message_id,
                )
                await self._terminate(NetconfSessionState.FAILED, error)
                raise error from cause

        try:
            reply = await asyncio.wait_for(asyncio.shield(future), timeout=timeout)
        except TimeoutError as cause:
            self._discard_pending(message_id, future)
            error = NetconfSessionError(
                "NETCONF_RPC_TIMEOUT",
                "The NETCONF RPC reply did not arrive before its deadline.",
                message_id=message_id,
            )
            await self._terminate(NetconfSessionState.FAILED, error)
            raise error from cause
        except asyncio.CancelledError:
            self._discard_pending(message_id, future)
            error = NetconfSessionError(
                "NETCONF_RPC_CANCELLED",
                "Waiting for the NETCONF RPC reply was cancelled.",
                message_id=message_id,
            )
            await self._terminate(NetconfSessionState.FAILED, error)
            raise

        if operation == "create-subscription":
            self._subscription_pending = False
            marker_backlog = tuple(self._subscription_marker_backlog)
            self._subscription_marker_backlog.clear()
            if reply.successful and reply.has_ok:
                self._subscription_active = True
                self._subscription_has_stop_time = subscription_has_stop_time
                self._subscription_replay_complete_seen = False
                hello = self.peer_hello
                self._subscription_rpc_window_open = bool(
                    hello and _NETCONF_INTERLEAVE_CAPABILITY in hello.capabilities
                )
                for marker in marker_backlog:
                    self._apply_subscription_marker(marker)

        if operation == "close-session":
            await self.close()
        return reply

    async def receive_notification(
        self,
        *,
        timeout_seconds: float | None = None,
    ) -> NetconfMessage:
        """Return the next RFC 5277 notification without disturbing RPC state."""

        if timeout_seconds is not None and (
            not math.isfinite(timeout_seconds) or timeout_seconds <= 0
        ):
            raise ValueError("NETCONF notification timeout must be finite and positive")
        if not self._notifications.empty():
            return self._notifications.get_nowait()
        if self._terminated.is_set():
            raise self._terminal_exception()
        if self._state is not NetconfSessionState.OPEN:
            raise NetconfSessionError(
                "NETCONF_SESSION_NOT_OPEN",
                f"NETCONF notification receive requires an open session, not {self._state.value}.",
            )

        notification_task = asyncio.create_task(self._notifications.get())
        terminated_task = asyncio.create_task(self._terminated.wait())
        tasks = (notification_task, terminated_task)
        try:
            done, _ = await asyncio.wait(
                tasks,
                timeout=timeout_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if notification_task in done:
                return notification_task.result()
            if not done:
                raise NetconfSessionError(
                    "NETCONF_NOTIFICATION_TIMEOUT",
                    "No NETCONF notification arrived before the requested deadline.",
                )
            if not self._notifications.empty():
                return self._notifications.get_nowait()
            raise self._terminal_exception()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self) -> None:
        """Idempotently close the channel and fail any outstanding RPC waits."""

        if self._terminated.is_set():
            return
        error = NetconfSessionError(
            "NETCONF_SESSION_CLOSED",
            "The NETCONF session was closed.",
        )
        await self._terminate(NetconfSessionState.CLOSED, error)

    async def wait_terminated(self) -> None:
        """Wait until channel cleanup has completed."""

        await self._terminated.wait()

    async def _open_and_exchange_hello(self, local_wire: bytes) -> NetconfHello:
        self._transport_started = True
        await self._transport.open_subsystem(NETCONF_SSH_SUBSYSTEM)
        await self._transport.write(local_wire)
        self._reader_task = asyncio.create_task(
            self._reader_loop(),
            name=f"netconf-reader:{self._transport.context.endpoint_id}",
        )
        assert self._hello_future is not None
        return await asyncio.shield(self._hello_future)

    async def _reader_loop(self) -> None:
        try:
            while True:
                data = await self._transport.read(self._config.read_size_bytes)
                if not data:
                    raise NetconfSessionError(
                        "NETCONF_TRANSPORT_EOF",
                        "The SSH transport closed before the NETCONF session ended.",
                    )
                for message in self._codec.feed(data):
                    self._route_message(message)
        except asyncio.CancelledError:
            return
        except NetconfSessionError as error:
            await self._terminate(NetconfSessionState.FAILED, error)
        except NetconfCodecError as error:
            await self._terminate(
                NetconfSessionState.FAILED,
                NetconfSessionError(error.code, str(error)),
            )
        except Exception:
            error = NetconfSessionError(
                "NETCONF_TRANSPORT_READ_FAILED",
                "The SSH transport failed while reading NETCONF data.",
            )
            await self._terminate(NetconfSessionState.FAILED, error)

    def _route_message(self, message: NetconfMessage) -> None:
        if message.is_hello:
            if self._hello_future is None or self._hello_future.done():
                raise NetconfSessionError(
                    "NETCONF_PEER_HELLO_DUPLICATE",
                    "The NETCONF peer sent more than one hello message.",
                )
            peer_hello = self._codec.peer_hello
            if peer_hello is None:
                raise NetconfSessionError(
                    "NETCONF_PEER_HELLO_MISSING",
                    "The NETCONF codec did not retain the parsed peer hello.",
                )
            self._hello_future.set_result(peer_hello)
            return

        if message.root_name == "rpc-reply":
            assert message.message_id is not None
            future = self._pending.pop(message.message_id, None)
            if future is None:
                raise NetconfSessionError(
                    "NETCONF_REPLY_MESSAGE_ID_UNKNOWN",
                    "The NETCONF peer returned an unknown or duplicate message-id.",
                    message_id=message.message_id,
                )
            if not future.done():
                future.set_result(_parse_rpc_reply(message))
            return

        if message.root_name == "notification":
            marker = _notification_lifecycle_marker(message.payload)
            if marker is not None:
                if self._subscription_active:
                    self._apply_subscription_marker(marker)
                elif self._subscription_pending:
                    self._subscription_marker_backlog.append(marker)
            try:
                self._notifications.put_nowait(message)
            except asyncio.QueueFull as cause:
                raise NetconfSessionError(
                    "NETCONF_NOTIFICATION_QUEUE_LIMIT",
                    "The NETCONF notification queue reached its configured limit.",
                ) from cause
            return

        raise NetconfSessionError(
            "NETCONF_PEER_MESSAGE_UNEXPECTED",
            f"The NETCONF client received an unexpected {message.root_name} message.",
            message_id=message.message_id,
        )

    def _validate_ssh_context(self) -> None:
        context = self._transport.context
        checks = (
            (
                bool(context.endpoint_id.strip()),
                "NETCONF_SSH_ENDPOINT_REQUIRED",
                "A NETCONF endpoint identifier is required.",
            ),
            (
                bool(context.remote_host.strip()),
                "NETCONF_SSH_HOST_REQUIRED",
                "A NETCONF SSH host is required.",
            ),
            (
                context.remote_port == NETCONF_SSH_PORT,
                "NETCONF_SSH_PORT_INVALID",
                "V1 NETCONF SSH sessions must use port 830.",
            ),
            (
                context.subsystem == NETCONF_SSH_SUBSYSTEM,
                "NETCONF_SSH_SUBSYSTEM_INVALID",
                "The SSH channel must be bound to the netconf subsystem.",
            ),
            (
                context.host_key_verified and bool(context.host_key_fingerprint.strip()),
                "NETCONF_SSH_HOST_KEY_REQUIRED",
                "Verified SSH host-key evidence is required before NETCONF startup.",
            ),
            (
                context.authenticated,
                "NETCONF_SSH_AUTH_REQUIRED",
                "SSH authentication must complete before NETCONF startup.",
            ),
            (
                bool(context.credential_ref.strip()),
                "NETCONF_SSH_CREDENTIAL_REF_REQUIRED",
                "A non-secret SSH credential reference is required.",
            ),
        )
        for valid, code, message in checks:
            if not valid:
                raise NetconfSessionError(code, message)

    def _mark_prestart_failure(self, error: NetconfSessionError) -> None:
        self._state = NetconfSessionState.FAILED
        self._failure = error
        self._terminal_error = error
        self._terminated.set()

    def _require_open(self) -> None:
        if self._state is not NetconfSessionState.OPEN:
            raise NetconfSessionError(
                "NETCONF_SESSION_NOT_OPEN",
                f"NETCONF RPC requires an open session, not {self._state.value}.",
            )

    def _admit_subscription_operation(
        self,
        operation: str,
        payload: bytes,
        *,
        message_id: str,
    ) -> bool:
        if self._subscription_pending:
            raise NetconfSessionError(
                "NETCONF_SUBSCRIPTION_PENDING",
                "Another RPC cannot start while create-subscription is pending.",
                message_id=message_id,
            )
        if operation == "create-subscription":
            hello = self.peer_hello
            if hello is None or _NETCONF_NOTIFICATION_CAPABILITY not in hello.capabilities:
                raise NetconfSessionError(
                    "NETCONF_NOTIFICATION_CAPABILITY_REQUIRED",
                    "The peer did not advertise RFC 5277 notification support.",
                    message_id=message_id,
                )
            if self._subscription_active:
                raise NetconfSessionError(
                    "NETCONF_SUBSCRIPTION_ALREADY_ACTIVE",
                    "Only one RFC 5277 subscription can be active on a session.",
                    message_id=message_id,
                )
            self._subscription_pending = True
            return _subscription_has_stop_time(payload)
        if (
            self._subscription_active
            and operation != "close-session"
            and not self._subscription_rpc_window_open
        ):
            raise NetconfSessionError(
                "NETCONF_SUBSCRIPTION_INTERLEAVE_REQUIRED",
                "The active RFC 5277 subscription does not permit interleaved RPCs.",
                message_id=message_id,
            )
        return False

    def _discard_pending(
        self,
        message_id: str,
        future: asyncio.Future[NetconfRpcReply],
    ) -> None:
        if self._pending.get(message_id) is future:
            del self._pending[message_id]
        if not future.done():
            future.cancel()

    def _terminal_exception(self) -> NetconfSessionError:
        if self._terminal_error is None:
            return NetconfSessionError(
                "NETCONF_SESSION_NOT_OPEN",
                f"NETCONF session is in state {self._state.value}.",
            )
        return _clone_error(self._terminal_error)

    async def _terminate(
        self,
        target_state: NetconfSessionState,
        error: NetconfSessionError,
    ) -> None:
        async with self._termination_lock:
            if self._terminated.is_set():
                return
            self._state = (
                NetconfSessionState.CLOSING
                if target_state is NetconfSessionState.CLOSED
                else NetconfSessionState.FAILED
            )
            self._terminal_error = error
            if target_state is NetconfSessionState.FAILED:
                self._failure = error

            if self._hello_future is not None and not self._hello_future.done():
                if self._reader_task is None or error.code in {
                    "NETCONF_HELLO_TIMEOUT",
                    "NETCONF_SESSION_START_CANCELLED",
                }:
                    self._hello_future.cancel()
                else:
                    self._hello_future.set_exception(_clone_error(error))

            pending = tuple(self._pending.items())
            self._pending.clear()
            self._subscription_pending = False
            self._subscription_active = False
            self._subscription_has_stop_time = False
            self._subscription_replay_complete_seen = False
            self._subscription_rpc_window_open = False
            self._subscription_marker_backlog.clear()
            for message_id, future in pending:
                if not future.done():
                    future.set_exception(_clone_error(error, message_id=message_id))

            reader = self._reader_task
            current = asyncio.current_task()
            if reader is not None and reader is not current and not reader.done():
                reader.cancel()

            close_error: NetconfSessionError | None = None
            if self._transport_started:
                try:
                    await asyncio.wait_for(
                        self._transport.close(),
                        timeout=self._config.close_timeout_seconds,
                    )
                except Exception:
                    close_error = NetconfSessionError(
                        "NETCONF_TRANSPORT_CLOSE_FAILED",
                        "The SSH transport did not close cleanly.",
                    )

            if reader is not None and reader is not current:
                await asyncio.gather(reader, return_exceptions=True)

            if close_error is not None and target_state is NetconfSessionState.CLOSED:
                self._state = NetconfSessionState.FAILED
                self._failure = close_error
                self._terminal_error = close_error
            else:
                self._state = target_state
            self._terminated.set()

    def _apply_subscription_marker(self, marker: str) -> None:
        if (
            marker == "replay-complete"
            and self._subscription_active
            and self._subscription_has_stop_time
        ):
            self._subscription_replay_complete_seen = True
            self._subscription_rpc_window_open = True
        elif (
            marker == "notification-complete"
            and self._subscription_active
            and self._subscription_has_stop_time
            and self._subscription_replay_complete_seen
        ):
            self._subscription_active = False
            self._subscription_has_stop_time = False
            self._subscription_replay_complete_seen = False
            self._subscription_rpc_window_open = False
