"""Bounded RFC 5277 subscription requests and lifecycle semantics.

The public builder binds a subscription to the peer capability snapshot and
reuses the exact subtree/XPath validation policy used by NETCONF reads.  The
subscriber adds an explicit client-side lifecycle over :class:`NetconfSession`
while retaining exact notification XML and a deterministic SHA-256 linkage.
RFC 8639 subscribed notifications are intentionally outside this V1 module.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from .codec import (
    NETCONF_BASE_1_0,
    NETCONF_NOTIFICATION_1_0,
    NETCONF_XML_NAMESPACE,
    NetconfHello,
    NetconfMessage,
)
from .read_requests import (
    NETCONF_XPATH_CAPABILITY,
    NetconfReadFilter,
    NetconfReadRequestBuilder,
    NetconfReadRequestError,
    NetconfReadRequestLimits,
    NetconfSubtreeFilter,
    NetconfXPathFilter,
    _quoted_attribute,
    _subtree_filter_xml,
    _validate_xpath_namespaces,
    _validated_text,
)
from .session import NetconfRpcReply, NetconfSession, NetconfSessionError, NetconfSessionState

NETCONF_NOTIFICATION_CAPABILITY = "urn:ietf:params:netconf:capability:notification:1.0"
NETCONF_INTERLEAVE_CAPABILITY = "urn:ietf:params:netconf:capability:interleave:1.0"
NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE = "urn:ietf:params:xml:ns:netmod:notification"
NETCONF_DEFAULT_NOTIFICATION_STREAM = "NETCONF"

_RFC3339_PATTERN = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"[Tt](?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"(?P<fraction>\.[0-9]+)?"
    r"(?P<zone>[Zz]|(?P<sign>[+-])(?P<offset_hour>[0-9]{2}):"
    r"(?P<offset_minute>[0-9]{2}))$"
)

type Clock = Callable[[], datetime]


class NetconfNotificationFilterKind(str, Enum):
    """Filter form recorded with a subscription request."""

    NONE = "none"
    SUBTREE = "subtree"
    XPATH = "xpath"


class NetconfNotificationKind(str, Enum):
    """RFC 5277 notification content classification."""

    EVENT = "event"
    REPLAY_COMPLETE = "replay-complete"
    NOTIFICATION_COMPLETE = "notification-complete"


class NetconfSubscriptionPhase(str, Enum):
    """Client-observed lifetime of one RFC 5277 subscription."""

    IDLE = "idle"
    REPLAYING = "replaying"
    LIVE = "live"
    REPLAY_COMPLETE = "replay-complete"
    COMPLETED = "completed"
    TERMINATED = "terminated"
    FAILED = "failed"


class NetconfNotificationError(RuntimeError):
    """Stable RFC 5277 validation or lifecycle failure."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        subscription_result: NetconfSubscriptionResult | None = None,
    ) -> None:
        self.code = code
        self.subscription_result = subscription_result
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class NetconfNotificationRequestLimits:
    """Hard bounds applied before a subscription request reaches framing."""

    max_request_bytes: int = 1024 * 1024
    max_message_id_bytes: int = 256
    max_stream_bytes: int = 256
    filter_limits: NetconfReadRequestLimits = field(default_factory=NetconfReadRequestLimits)

    def __post_init__(self) -> None:
        for value in (
            self.max_request_bytes,
            self.max_message_id_bytes,
            self.max_stream_bytes,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("NETCONF notification request limits must be positive integers")
        if not isinstance(self.filter_limits, NetconfReadRequestLimits):
            raise TypeError("NETCONF notification filter limits must be NetconfReadRequestLimits")
        if self.max_request_bytes < self.filter_limits.max_subtree_bytes:
            raise ValueError("NETCONF notification request limit must cover its subtree limit")


@dataclass(frozen=True, slots=True)
class NetconfNotificationStreamLimits:
    """Hard bounds applied while parsing the RFC 5277 stream inventory."""

    max_reply_bytes: int = 8 * 1024 * 1024
    max_streams: int = 4096
    max_field_bytes: int = 4096

    def __post_init__(self) -> None:
        for value in (self.max_reply_bytes, self.max_streams, self.max_field_bytes):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("NETCONF notification stream limits must be positive integers")


@dataclass(frozen=True, slots=True)
class NetconfNotificationCapabilities:
    """Exact peer capability facts relevant to RFC 5277."""

    notification: bool
    xpath: bool
    interleave: bool
    peer_capabilities_hash: str

    def __post_init__(self) -> None:
        if any(
            not isinstance(value, bool)
            for value in (self.notification, self.xpath, self.interleave)
        ):
            raise TypeError("NETCONF notification capability flags must be booleans")
        if not re.fullmatch(r"[0-9a-f]{64}", self.peer_capabilities_hash):
            raise ValueError("NETCONF peer capability hash must be lowercase SHA-256")


@dataclass(frozen=True, slots=True)
class NetconfSubscriptionRequest:
    """Deterministic unframed RPC plus its semantic capability binding."""

    payload: bytes
    request_sha256: str
    message_id: str
    stream: str
    stream_explicit: bool
    filter_kind: NetconfNotificationFilterKind
    replay_requested: bool
    start_time: str | None
    stop_time: str | None
    capabilities: NetconfNotificationCapabilities
    stream_replay_support: bool | None = None
    stream_inventory_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class NetconfSubscriptionResult:
    """Hash-only result of the create-subscription RPC."""

    accepted: bool
    request_sha256: str
    reply_sha256: str
    message_id: str
    stream: str
    filter_kind: NetconfNotificationFilterKind
    replay_requested: bool
    start_time: str | None
    stop_time: str | None
    capabilities: NetconfNotificationCapabilities
    error_tags: tuple[str, ...]
    stream_replay_support: bool | None = None
    stream_inventory_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class NetconfNotificationStream:
    """One RFC 5277 notification stream and its replay metadata."""

    name: str
    description: str
    replay_support: bool
    replay_log_creation_time: str | None
    replay_log_aged_time: str | None


@dataclass(frozen=True, slots=True)
class NetconfNotificationStreamInventory:
    """Validated stream discovery result bound to the exact RPC reply."""

    streams: tuple[NetconfNotificationStream, ...]
    reply_sha256: str
    raw_xml: bytes

    def find(self, name: str) -> NetconfNotificationStream | None:
        """Return the exact-name stream, if the peer disclosed it."""

        return next((stream for stream in self.streams if stream.name == name), None)


@dataclass(frozen=True, slots=True)
class NetconfNotificationRecord:
    """Exact notification bytes with parsed RFC 5277 envelope facts."""

    kind: NetconfNotificationKind
    event_time: str
    content_qnames: tuple[str, ...]
    payload_sha256: str
    raw_xml: bytes
    phase_after: NetconfSubscriptionPhase | None = None


def calculate_notification_capabilities_hash(capabilities: Iterable[str]) -> str:
    """Hash sorted exact peer capability strings."""

    if isinstance(capabilities, str | bytes):
        raise TypeError("NETCONF peer capabilities must be an iterable of strings")
    values = tuple(capabilities)
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_CAPABILITY_INVALID",
            "NETCONF peer capabilities must be non-empty strings.",
        )
    canonical = json.dumps(
        sorted(values),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def derive_notification_capabilities(
    peer_hello: NetconfHello,
) -> NetconfNotificationCapabilities:
    """Derive RFC 5277, XPath, and interleave support from one peer hello."""

    if not isinstance(peer_hello, NetconfHello):
        raise TypeError("NETCONF notification capabilities require a parsed peer hello")
    capabilities = peer_hello.capabilities
    return NetconfNotificationCapabilities(
        notification=NETCONF_NOTIFICATION_CAPABILITY in capabilities,
        xpath=NETCONF_XPATH_CAPABILITY in capabilities,
        interleave=NETCONF_INTERLEAVE_CAPABILITY in capabilities,
        peer_capabilities_hash=calculate_notification_capabilities_hash(capabilities),
    )


def _format_rfc3339(value: datetime, *, code: str, label: str) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise NetconfNotificationError(code, f"{label} must be a timezone-aware datetime.")
    utc_value = value.astimezone(UTC)
    timespec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=timespec).replace("+00:00", "Z")


def _validate_rfc3339(
    value: str,
    *,
    code: str = "NETCONF_NOTIFICATION_EVENT_TIME_INVALID",
    label: str = "RFC 5277 eventTime",
) -> str:
    match = _RFC3339_PATTERN.fullmatch(value)
    if match is None:
        raise NetconfNotificationError(
            code,
            f"{label} must be an RFC 3339 timestamp with a timezone.",
        )
    fields = {name: int(match.group(name)) for name in ("year", "month", "day", "hour", "minute")}
    second = int(match.group("second"))
    if fields["hour"] > 23 or fields["minute"] > 59 or second > 60:
        raise NetconfNotificationError(
            code,
            f"{label} contains an invalid clock value.",
        )
    if match.group("offset_hour") is not None and (
        int(match.group("offset_hour")) > 23 or int(match.group("offset_minute")) > 59
    ):
        raise NetconfNotificationError(
            code,
            f"{label} contains an invalid timezone offset.",
        )
    try:
        datetime(
            fields["year"],
            fields["month"],
            fields["day"],
            fields["hour"],
            fields["minute"],
            min(second, 59),
        )
    except ValueError as cause:
        raise NetconfNotificationError(
            code,
            f"{label} contains an invalid calendar value.",
        ) from cause
    return value


def _stream_field(
    element: ET.Element,
    *,
    field_name: str,
    limits: NetconfNotificationStreamLimits,
    allow_empty: bool = False,
) -> str:
    if element.attrib or tuple(element):
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_FIELD_INVALID",
            f"RFC 5277 stream {field_name} must contain text only.",
        )
    value = (element.text or "").strip()
    if not allow_empty and not value:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_FIELD_INVALID",
            f"RFC 5277 stream {field_name} must not be empty.",
        )
    if len(value.encode("utf-8")) > limits.max_field_bytes:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_FIELD_SIZE_LIMIT",
            f"RFC 5277 stream {field_name} exceeds its configured byte limit.",
        )
    return value


def _filter_xml(
    request_filter: NetconfReadFilter | None,
    *,
    peer_capabilities: frozenset[str],
    limits: NetconfReadRequestLimits,
) -> tuple[NetconfNotificationFilterKind, bytes]:
    try:
        if request_filter is None:
            return NetconfNotificationFilterKind.NONE, b""
        if isinstance(request_filter, NetconfSubtreeFilter):
            payload = _subtree_filter_xml(request_filter, limits)
            return (
                NetconfNotificationFilterKind.SUBTREE,
                payload.replace(
                    b' type="subtree">',
                    (
                        b' xmlns:nc="'
                        + NETCONF_XML_NAMESPACE.encode("ascii")
                        + b'" nc:type="subtree">'
                    ),
                    1,
                ),
            )
        if not isinstance(request_filter, NetconfXPathFilter):
            raise TypeError("NETCONF notification filter must be subtree, XPath, or None")
        if NETCONF_XPATH_CAPABILITY not in peer_capabilities:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_XPATH_CAPABILITY_REQUIRED",
                "The NETCONF peer did not advertise XPath notification filtering.",
            )
        select = _validated_text(
            request_filter.select,
            code="NETCONF_NOTIFICATION_XPATH_SELECT_INVALID",
            label="NETCONF notification XPath select expression",
            max_bytes=limits.max_xpath_bytes,
        )
        namespaces = _validate_xpath_namespaces(request_filter.namespaces, limits)
        netconf_prefix = "nc"
        namespace_prefixes = {prefix for prefix, _ in namespaces}
        suffix = 1
        while netconf_prefix in namespace_prefixes:
            netconf_prefix = f"nc{suffix}"
            suffix += 1
        namespace_attributes = b"".join(
            b" xmlns:" + prefix.encode("ascii") + b"=" + _quoted_attribute(uri)
            for prefix, uri in namespaces
        )
        return (
            NetconfNotificationFilterKind.XPATH,
            b"<filter xmlns:"
            + netconf_prefix.encode("ascii")
            + b"="
            + _quoted_attribute(NETCONF_XML_NAMESPACE)
            + namespace_attributes
            + b" "
            + netconf_prefix.encode("ascii")
            + b':type="xpath" select='
            + _quoted_attribute(select)
            + b"/>",
        )
    except NetconfReadRequestError as cause:
        raise NetconfNotificationError(cause.code, str(cause)) from cause


class NetconfNotificationRequestBuilder:
    """Build bounded RFC 5277 create-subscription RPC payloads."""

    def __init__(
        self,
        peer_capabilities: Iterable[str],
        *,
        limits: NetconfNotificationRequestLimits | None = None,
        clock: Clock | None = None,
    ) -> None:
        if isinstance(peer_capabilities, str | bytes):
            raise TypeError("NETCONF peer capabilities must be an iterable of strings")
        values = tuple(peer_capabilities)
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_CAPABILITY_INVALID",
                "NETCONF peer capabilities must be non-empty strings.",
            )
        self._peer_capabilities = frozenset(values)
        if NETCONF_BASE_1_0 not in self._peer_capabilities:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_BASE_CAPABILITY_REQUIRED",
                "RFC 5277 subscriptions require a NETCONF base capability.",
            )
        self._capabilities = NetconfNotificationCapabilities(
            notification=NETCONF_NOTIFICATION_CAPABILITY in self._peer_capabilities,
            xpath=NETCONF_XPATH_CAPABILITY in self._peer_capabilities,
            interleave=NETCONF_INTERLEAVE_CAPABILITY in self._peer_capabilities,
            peer_capabilities_hash=calculate_notification_capabilities_hash(
                self._peer_capabilities
            ),
        )
        if not self._capabilities.notification:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_CAPABILITY_REQUIRED",
                "The NETCONF peer did not advertise RFC 5277 notification support.",
            )
        self._limits = limits or NetconfNotificationRequestLimits()
        self._clock = clock or (lambda: datetime.now(UTC))

    @classmethod
    def from_hello(
        cls,
        peer_hello: NetconfHello,
        *,
        limits: NetconfNotificationRequestLimits | None = None,
        clock: Clock | None = None,
    ) -> NetconfNotificationRequestBuilder:
        """Bind subscription admission directly to the negotiated peer hello."""

        if not isinstance(peer_hello, NetconfHello):
            raise TypeError("NETCONF notification builder requires a parsed peer hello")
        return cls(peer_hello.capabilities, limits=limits, clock=clock)

    @property
    def capabilities(self) -> NetconfNotificationCapabilities:
        return self._capabilities

    @property
    def peer_capabilities(self) -> frozenset[str]:
        return self._peer_capabilities

    def create_stream_discovery(self, message_id: str) -> bytes:
        """Build the RFC 5277 subtree-filtered stream discovery ``<get>``."""

        try:
            payload = NetconfReadRequestBuilder(
                self._peer_capabilities,
                limits=self._limits.filter_limits,
            ).get(
                message_id,
                request_filter=NetconfSubtreeFilter(
                    f'<netconf xmlns="{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}">'
                    "<streams/></netconf>"
                ),
            )
        except NetconfReadRequestError as cause:
            raise NetconfNotificationError(cause.code, str(cause)) from cause
        if len(payload) > self._limits.max_request_bytes:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_REQUEST_SIZE_LIMIT",
                "RFC 5277 stream discovery exceeds its configured byte limit.",
            )
        return payload

    def create_subscription(
        self,
        message_id: str,
        *,
        stream: str | None = None,
        request_filter: NetconfReadFilter | None = None,
        start_time: datetime | None = None,
        stop_time: datetime | None = None,
        stream_inventory: NetconfNotificationStreamInventory | None = None,
    ) -> NetconfSubscriptionRequest:
        """Build and record one RFC 5277 subscription request."""

        if not isinstance(message_id, str):
            raise TypeError("NETCONF notification message-id must be str")
        try:
            validated_id = _validated_text(
                message_id,
                code="NETCONF_NOTIFICATION_MESSAGE_ID_INVALID",
                label="NETCONF notification message-id",
                max_bytes=self._limits.max_message_id_bytes,
            )
        except NetconfReadRequestError as cause:
            raise NetconfNotificationError(cause.code, str(cause)) from cause

        stream_explicit = stream is not None
        if stream is None:
            selected_stream = NETCONF_DEFAULT_NOTIFICATION_STREAM
        else:
            if not isinstance(stream, str):
                raise TypeError("NETCONF notification stream must be str or None")
            try:
                selected_stream = _validated_text(
                    stream,
                    code="NETCONF_NOTIFICATION_STREAM_INVALID",
                    label="NETCONF notification stream",
                    max_bytes=self._limits.max_stream_bytes,
                )
            except NetconfReadRequestError as cause:
                raise NetconfNotificationError(cause.code, str(cause)) from cause

        stream_metadata = None
        if stream_inventory is not None:
            if not isinstance(stream_inventory, NetconfNotificationStreamInventory):
                raise TypeError(
                    "NETCONF notification stream inventory must be "
                    "NetconfNotificationStreamInventory or None"
                )
            stream_metadata = stream_inventory.find(selected_stream)
            if stream_metadata is None:
                raise NetconfNotificationError(
                    "NETCONF_NOTIFICATION_STREAM_NOT_DISCOVERED",
                    f"The NETCONF peer did not disclose notification stream {selected_stream!r}.",
                )

        filter_kind, filter_payload = _filter_xml(
            request_filter,
            peer_capabilities=self._peer_capabilities,
            limits=self._limits.filter_limits,
        )

        if stop_time is not None and start_time is None:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_START_TIME_REQUIRED",
                "RFC 5277 stopTime requires startTime.",
            )
        start_text = (
            _format_rfc3339(
                start_time,
                code="NETCONF_NOTIFICATION_START_TIME_INVALID",
                label="RFC 5277 startTime",
            )
            if start_time is not None
            else None
        )
        stop_text = (
            _format_rfc3339(
                stop_time,
                code="NETCONF_NOTIFICATION_STOP_TIME_INVALID",
                label="RFC 5277 stopTime",
            )
            if stop_time is not None
            else None
        )
        if start_time is not None:
            now = self._clock()
            if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
                raise NetconfNotificationError(
                    "NETCONF_NOTIFICATION_CLOCK_INVALID",
                    "RFC 5277 subscription time checks require a timezone-aware clock.",
                )
            if start_time > now:
                raise NetconfNotificationError(
                    "NETCONF_NOTIFICATION_START_TIME_FUTURE",
                    "RFC 5277 startTime cannot be later than the current time.",
                )
        if start_time is not None and stop_time is not None and stop_time <= start_time:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STOP_TIME_ORDER_INVALID",
                "RFC 5277 stopTime must be later than startTime.",
            )
        if start_text is not None and stream_metadata is not None:
            if not stream_metadata.replay_support:
                raise NetconfNotificationError(
                    "NETCONF_NOTIFICATION_REPLAY_NOT_SUPPORTED",
                    f"Notification stream {selected_stream!r} does not support replay.",
                )

        children = bytearray()
        if stream_explicit:
            children.extend(b"<stream>")
            children.extend(escape(selected_stream).encode("utf-8"))
            children.extend(b"</stream>")
        children.extend(filter_payload)
        if start_text is not None:
            children.extend(b"<startTime>" + start_text.encode("ascii") + b"</startTime>")
        if stop_text is not None:
            children.extend(b"<stopTime>" + stop_text.encode("ascii") + b"</stopTime>")

        if children:
            operation = (
                b'<create-subscription xmlns="'
                + NETCONF_NOTIFICATION_1_0.encode("ascii")
                + b'">'
                + bytes(children)
                + b"</create-subscription>"
            )
        else:
            operation = (
                b'<create-subscription xmlns="' + NETCONF_NOTIFICATION_1_0.encode("ascii") + b'"/>'
            )
        payload = (
            b'<rpc xmlns="'
            + NETCONF_XML_NAMESPACE.encode("ascii")
            + b'" message-id='
            + _quoted_attribute(validated_id)
            + b">"
            + operation
            + b"</rpc>"
        )
        if len(payload) > self._limits.max_request_bytes:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_REQUEST_SIZE_LIMIT",
                "RFC 5277 create-subscription exceeds its configured byte limit.",
            )
        try:
            ET.fromstring(payload)
        except ET.ParseError as cause:  # pragma: no cover - defensive serialization guard
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_REQUEST_XML_INVALID",
                "RFC 5277 request serialization produced invalid XML.",
            ) from cause
        return NetconfSubscriptionRequest(
            payload=payload,
            request_sha256=hashlib.sha256(payload).hexdigest(),
            message_id=validated_id,
            stream=selected_stream,
            stream_explicit=stream_explicit,
            filter_kind=filter_kind,
            replay_requested=start_text is not None,
            start_time=start_text,
            stop_time=stop_text,
            capabilities=self._capabilities,
            stream_replay_support=(
                stream_metadata.replay_support if stream_metadata is not None else None
            ),
            stream_inventory_sha256=(
                stream_inventory.reply_sha256 if stream_inventory is not None else None
            ),
        )


def parse_rfc5277_streams(
    reply: NetconfRpcReply,
    *,
    limits: NetconfNotificationStreamLimits | None = None,
) -> NetconfNotificationStreamInventory:
    """Parse a bounded RFC 5277 stream discovery reply with exact-byte evidence."""

    if not isinstance(reply, NetconfRpcReply):
        raise TypeError("RFC 5277 stream discovery parsing requires NetconfRpcReply")
    active_limits = limits or NetconfNotificationStreamLimits()
    raw_xml = bytes(reply.message.payload)
    if len(raw_xml) > active_limits.max_reply_bytes:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_REPLY_SIZE_LIMIT",
            "RFC 5277 stream discovery reply exceeds its configured byte limit.",
        )
    if not reply.successful:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_RPC_REJECTED",
            "The NETCONF server rejected RFC 5277 stream discovery.",
        )
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as cause:  # pragma: no cover - session already validates XML
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_REPLY_XML_INVALID",
            "RFC 5277 stream discovery reply is malformed.",
        ) from cause
    if root.tag != f"{{{NETCONF_XML_NAMESPACE}}}rpc-reply":
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_REPLY_REQUIRED",
            "RFC 5277 stream discovery requires a NETCONF rpc-reply.",
        )
    data_tag = f"{{{NETCONF_XML_NAMESPACE}}}data"
    data_elements = tuple(child for child in root if child.tag == data_tag)
    if len(data_elements) != 1 or len(tuple(root)) != 1:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_DATA_INVALID",
            "RFC 5277 stream discovery requires exactly one NETCONF data element.",
        )
    data = data_elements[0]
    if data.attrib or (data.text or "").strip():
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_DATA_INVALID",
            "RFC 5277 stream discovery data contains invalid attributes or text.",
        )
    if not tuple(data):
        return NetconfNotificationStreamInventory(
            streams=(),
            reply_sha256=hashlib.sha256(raw_xml).hexdigest(),
            raw_xml=raw_xml,
        )

    management_tag = f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}netconf"
    if len(tuple(data)) != 1 or data[0].tag != management_tag:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_CONTAINER_INVALID",
            "RFC 5277 stream discovery requires exactly one management netconf container.",
        )
    management = data[0]
    streams_tag = f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}streams"
    if (
        management.attrib
        or (management.text or "").strip()
        or len(tuple(management)) != 1
        or management[0].tag != streams_tag
    ):
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_CONTAINER_INVALID",
            "RFC 5277 stream discovery requires exactly one streams container.",
        )
    streams_element = management[0]
    stream_tag = f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}stream"
    if streams_element.attrib or (streams_element.text or "").strip():
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_CONTAINER_INVALID",
            "RFC 5277 streams contains invalid attributes or text.",
        )
    stream_elements = tuple(streams_element)
    if any(element.tag != stream_tag for element in stream_elements):
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_CONTAINER_INVALID",
            "RFC 5277 streams may contain only stream entries.",
        )
    if len(stream_elements) > active_limits.max_streams:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_STREAM_COUNT_LIMIT",
            "RFC 5277 stream discovery exceeds its configured stream count.",
        )

    namespace = NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE
    required_tags = (
        f"{{{namespace}}}name",
        f"{{{namespace}}}description",
        f"{{{namespace}}}replaySupport",
    )
    optional_tags = (
        f"{{{namespace}}}replayLogCreationTime",
        f"{{{namespace}}}replayLogAgedTime",
    )
    parsed_streams: list[NetconfNotificationStream] = []
    names: set[str] = set()
    for element in stream_elements:
        if element.attrib or (element.text or "").strip():
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STREAM_ENTRY_INVALID",
                "RFC 5277 stream entries cannot contain attributes or direct text.",
            )
        children = tuple(element)
        child_tags = tuple(child.tag for child in children)
        if (
            len(children) < 3
            or len(children) > 5
            or child_tags[:3] != required_tags
            or child_tags[3:] != optional_tags[: len(children) - 3]
        ):
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STREAM_ENTRY_INVALID",
                "RFC 5277 stream fields are missing, duplicated, or out of order.",
            )
        name = _stream_field(
            children[0],
            field_name="name",
            limits=active_limits,
        )
        if name in names:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STREAM_NAME_DUPLICATE",
                f"RFC 5277 stream name {name!r} is duplicated.",
            )
        names.add(name)
        description = _stream_field(
            children[1],
            field_name="description",
            limits=active_limits,
            allow_empty=True,
        )
        replay_text = _stream_field(
            children[2],
            field_name="replaySupport",
            limits=active_limits,
        )
        if replay_text not in {"true", "false", "1", "0"}:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STREAM_REPLAY_SUPPORT_INVALID",
                "RFC 5277 replaySupport must be an XML Schema boolean.",
            )
        replay_support = replay_text in {"true", "1"}
        creation_time = (
            _validate_rfc3339(
                _stream_field(
                    children[3],
                    field_name="replayLogCreationTime",
                    limits=active_limits,
                ),
                code="NETCONF_NOTIFICATION_STREAM_TIME_INVALID",
                label="RFC 5277 replayLogCreationTime",
            )
            if len(children) >= 4
            else None
        )
        aged_time = (
            _validate_rfc3339(
                _stream_field(
                    children[4],
                    field_name="replayLogAgedTime",
                    limits=active_limits,
                ),
                code="NETCONF_NOTIFICATION_STREAM_TIME_INVALID",
                label="RFC 5277 replayLogAgedTime",
            )
            if len(children) == 5
            else None
        )
        if replay_support and creation_time is None:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_STREAM_CREATION_TIME_REQUIRED",
                "RFC 5277 replay-capable streams require replayLogCreationTime.",
            )
        parsed_streams.append(
            NetconfNotificationStream(
                name=name,
                description=description,
                replay_support=replay_support,
                replay_log_creation_time=creation_time,
                replay_log_aged_time=aged_time,
            )
        )

    return NetconfNotificationStreamInventory(
        streams=tuple(parsed_streams),
        reply_sha256=hashlib.sha256(raw_xml).hexdigest(),
        raw_xml=raw_xml,
    )


def parse_rfc5277_notification(message: NetconfMessage) -> NetconfNotificationRecord:
    """Parse one codec-validated notification without losing exact XML bytes."""

    if not isinstance(message, NetconfMessage):
        raise TypeError("RFC 5277 notification parsing requires NetconfMessage")
    if message.root_name != "notification" or message.message_id is not None:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_MESSAGE_REQUIRED",
            "RFC 5277 parsing requires a top-level notification without message-id.",
        )
    try:
        root = ET.fromstring(message.payload)
    except ET.ParseError as cause:  # pragma: no cover - codec already validated the payload
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_XML_INVALID",
            "RFC 5277 notification XML is malformed.",
        ) from cause
    if root.tag != f"{{{NETCONF_NOTIFICATION_1_0}}}notification":
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_NAMESPACE_INVALID",
            "RFC 5277 notification uses the wrong namespace.",
        )
    children = tuple(root)
    event_tag = f"{{{NETCONF_NOTIFICATION_1_0}}}eventTime"
    if not children or children[0].tag != event_tag:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_EVENT_TIME_REQUIRED",
            "RFC 5277 notification must begin with eventTime.",
        )
    if sum(child.tag == event_tag for child in children) != 1:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_EVENT_TIME_CARDINALITY",
            "RFC 5277 notification requires exactly one eventTime.",
        )
    event_element = children[0]
    if event_element.attrib or tuple(event_element) or event_element.text is None:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_EVENT_TIME_INVALID",
            "RFC 5277 eventTime must contain only a timestamp.",
        )
    event_time = _validate_rfc3339(event_element.text.strip())
    content = children[1:]
    if not content:
        raise NetconfNotificationError(
            "NETCONF_NOTIFICATION_CONTENT_REQUIRED",
            "RFC 5277 notification requires event content after eventTime.",
        )
    replay_tag = f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}replayComplete"
    complete_tag = f"{{{NETCONF_NOTIFICATION_MANAGEMENT_NAMESPACE}}}notificationComplete"
    marker_tags = {child.tag for child in content if child.tag in {replay_tag, complete_tag}}
    if marker_tags:
        if len(content) != 1 or len(marker_tags) != 1:
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_MARKER_CONTENT_INVALID",
                "RFC 5277 completion markers must be the only event content.",
            )
        marker = content[0]
        if marker.attrib or tuple(marker) or (marker.text or "").strip():
            raise NetconfNotificationError(
                "NETCONF_NOTIFICATION_MARKER_CONTENT_INVALID",
                "RFC 5277 completion markers must be empty.",
            )
        kind = (
            NetconfNotificationKind.REPLAY_COMPLETE
            if marker.tag == replay_tag
            else NetconfNotificationKind.NOTIFICATION_COMPLETE
        )
    else:
        kind = NetconfNotificationKind.EVENT
    return NetconfNotificationRecord(
        kind=kind,
        event_time=event_time,
        content_qnames=tuple(str(child.tag) for child in content),
        payload_sha256=hashlib.sha256(message.payload).hexdigest(),
        raw_xml=bytes(message.payload),
    )


class NetconfRfc5277Subscriber:
    """Execute one RFC 5277 subscription and track its marker lifecycle."""

    def __init__(self, session: NetconfSession) -> None:
        if not isinstance(session, NetconfSession):
            raise TypeError("RFC 5277 subscriber requires NetconfSession")
        self._session = session
        self._phase = NetconfSubscriptionPhase.IDLE
        self._request: NetconfSubscriptionRequest | None = None
        self._result: NetconfSubscriptionResult | None = None

    @property
    def phase(self) -> NetconfSubscriptionPhase:
        return self._phase

    @property
    def active_request(self) -> NetconfSubscriptionRequest | None:
        return self._request

    @property
    def subscription_result(self) -> NetconfSubscriptionResult | None:
        return self._result

    async def subscribe(
        self,
        request: NetconfSubscriptionRequest,
        *,
        timeout_seconds: float | None = None,
    ) -> NetconfSubscriptionResult:
        """Send one bound create-subscription request and require ``<ok>``."""

        if not isinstance(request, NetconfSubscriptionRequest):
            raise TypeError("RFC 5277 subscriber requires NetconfSubscriptionRequest")
        if hashlib.sha256(request.payload).hexdigest() != request.request_sha256:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_REQUEST_HASH_MISMATCH",
                "The RFC 5277 request payload differs from its evidence binding.",
            )
        if self._phase not in {
            NetconfSubscriptionPhase.IDLE,
            NetconfSubscriptionPhase.COMPLETED,
        }:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_ALREADY_ACTIVE",
                "Only one RFC 5277 subscription can be active on a NETCONF session.",
            )
        if self._session.state is not NetconfSessionState.OPEN:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_SESSION_NOT_OPEN",
                "RFC 5277 subscription requires an open NETCONF session.",
            )
        peer_hello = self._session.peer_hello
        if peer_hello is None:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_PEER_HELLO_REQUIRED",
                "RFC 5277 subscription requires the negotiated peer hello.",
            )
        live_capabilities = derive_notification_capabilities(peer_hello)
        if live_capabilities != request.capabilities:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_CAPABILITIES_CHANGED",
                "The live NETCONF notification capabilities differ from the request binding.",
            )
        try:
            reply = await self._session.rpc(
                request.payload,
                timeout_seconds=timeout_seconds,
            )
        except asyncio.CancelledError:
            self._phase = NetconfSubscriptionPhase.TERMINATED
            raise
        except NetconfSessionError:
            if self._session.state in {
                NetconfSessionState.CLOSED,
                NetconfSessionState.FAILED,
            }:
                self._phase = NetconfSubscriptionPhase.TERMINATED
            raise
        result = self._subscription_result(request, reply)
        self._result = result
        if not result.accepted:
            self._phase = NetconfSubscriptionPhase.IDLE
            code = (
                "NETCONF_SUBSCRIPTION_RPC_REJECTED"
                if reply.errors
                else "NETCONF_SUBSCRIPTION_OK_REQUIRED"
            )
            raise NetconfNotificationError(
                code,
                "The NETCONF server did not accept the RFC 5277 subscription.",
                subscription_result=result,
            )
        self._request = request
        self._phase = (
            NetconfSubscriptionPhase.REPLAYING
            if request.replay_requested
            else NetconfSubscriptionPhase.LIVE
        )
        return result

    async def receive(
        self,
        *,
        timeout_seconds: float | None = None,
    ) -> NetconfNotificationRecord:
        """Receive, validate, and apply one notification lifecycle transition."""

        if self._phase not in {
            NetconfSubscriptionPhase.REPLAYING,
            NetconfSubscriptionPhase.LIVE,
            NetconfSubscriptionPhase.REPLAY_COMPLETE,
        }:
            raise NetconfNotificationError(
                "NETCONF_SUBSCRIPTION_NOT_ACTIVE",
                "RFC 5277 notification receive requires an active subscription.",
            )
        assert self._request is not None
        try:
            message = await self._session.receive_notification(
                timeout_seconds=timeout_seconds,
            )
            record = parse_rfc5277_notification(message)
            self._transition(record.kind)
        except asyncio.CancelledError:
            raise
        except NetconfSessionError:
            if self._session.state in {
                NetconfSessionState.CLOSED,
                NetconfSessionState.FAILED,
            }:
                self._phase = NetconfSubscriptionPhase.TERMINATED
            raise
        except NetconfNotificationError:
            self._phase = NetconfSubscriptionPhase.FAILED
            await self._session.close()
            raise
        return replace(record, phase_after=self._phase)

    async def close(self) -> None:
        """Terminate the subscription by closing its NETCONF session."""

        await self._session.close()
        self._phase = NetconfSubscriptionPhase.TERMINATED

    @staticmethod
    def _subscription_result(
        request: NetconfSubscriptionRequest,
        reply: NetconfRpcReply,
    ) -> NetconfSubscriptionResult:
        return NetconfSubscriptionResult(
            accepted=reply.successful and reply.has_ok,
            request_sha256=request.request_sha256,
            reply_sha256=hashlib.sha256(reply.message.payload).hexdigest(),
            message_id=request.message_id,
            stream=request.stream,
            filter_kind=request.filter_kind,
            replay_requested=request.replay_requested,
            start_time=request.start_time,
            stop_time=request.stop_time,
            capabilities=request.capabilities,
            error_tags=tuple(error.error_tag for error in reply.errors if error.error_tag),
            stream_replay_support=request.stream_replay_support,
            stream_inventory_sha256=request.stream_inventory_sha256,
        )

    def _transition(self, kind: NetconfNotificationKind) -> None:
        assert self._request is not None
        if kind is NetconfNotificationKind.REPLAY_COMPLETE:
            if self._phase is not NetconfSubscriptionPhase.REPLAYING:
                raise NetconfNotificationError(
                    "NETCONF_SUBSCRIPTION_REPLAY_MARKER_UNEXPECTED",
                    "RFC 5277 replayComplete arrived outside replay.",
                )
            self._phase = (
                NetconfSubscriptionPhase.REPLAY_COMPLETE
                if self._request.stop_time is not None
                else NetconfSubscriptionPhase.LIVE
            )
            return
        if kind is NetconfNotificationKind.NOTIFICATION_COMPLETE:
            if (
                self._request.stop_time is None
                or self._phase is not NetconfSubscriptionPhase.REPLAY_COMPLETE
            ):
                raise NetconfNotificationError(
                    "NETCONF_SUBSCRIPTION_COMPLETE_MARKER_UNEXPECTED",
                    "RFC 5277 notificationComplete arrived without the required replay window.",
                )
            self._phase = NetconfSubscriptionPhase.COMPLETED
