"""Incremental NETCONF message framing and bounded XML inspection.

The codec is transport-agnostic: an SSH worker can feed arbitrary byte fragments
and write the exact bytes returned by the encoder.  It does not open sockets,
authenticate peers, or claim O-02 interoperability on its own.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from xml.etree import ElementTree as ET

NETCONF_BASE_1_0 = "urn:ietf:params:netconf:base:1.0"
NETCONF_BASE_1_1 = "urn:ietf:params:netconf:base:1.1"
NETCONF_XML_NAMESPACE = "urn:ietf:params:xml:ns:netconf:base:1.0"
NETCONF_NOTIFICATION_1_0 = "urn:ietf:params:xml:ns:netconf:notification:1.0"
NETCONF_EOM = b"]]>]]>"
_RFC_MAX_CHUNK_BYTES = 4_294_967_295


class NetconfFraming(str, Enum):
    """Negotiated framing for messages after both hello exchanges."""

    EOM = "base:1.0-eom"
    CHUNKED = "base:1.1-chunked"


class NetconfCodecError(ValueError):
    """Stable protocol error raised before an invalid message is published."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class NetconfLimits:
    """Hard limits applied before a framed XML message is published."""

    max_message_bytes: int = 4 * 1024 * 1024
    max_chunk_bytes: int = 1024 * 1024
    max_buffer_bytes: int = 8 * 1024 * 1024
    max_nodes: int = 100_000
    max_depth: int = 128
    max_attributes_per_node: int = 128
    max_text_bytes: int = 2 * 1024 * 1024
    outbound_chunk_bytes: int = 4096

    def __post_init__(self) -> None:
        positive_fields = (
            self.max_message_bytes,
            self.max_chunk_bytes,
            self.max_buffer_bytes,
            self.max_nodes,
            self.max_depth,
            self.max_attributes_per_node,
            self.max_text_bytes,
            self.outbound_chunk_bytes,
        )
        if any(value < 1 for value in positive_fields):
            raise ValueError("NETCONF limits must be positive integers")
        if self.max_chunk_bytes > _RFC_MAX_CHUNK_BYTES:
            raise ValueError("max_chunk_bytes exceeds the RFC 6242 limit")
        if self.max_buffer_bytes < self.max_message_bytes:
            raise ValueError("max_buffer_bytes must be at least max_message_bytes")
        if self.outbound_chunk_bytes > self.max_chunk_bytes:
            raise ValueError("outbound_chunk_bytes must not exceed max_chunk_bytes")


@dataclass(frozen=True, slots=True)
class NetconfMessage:
    """One complete, bounded XML message released by the framing state machine."""

    payload: bytes
    root_name: str
    message_id: str | None
    operation: str

    @property
    def is_hello(self) -> bool:
        return self.root_name == "hello"


@dataclass(frozen=True, slots=True)
class NetconfHello:
    """Parsed information needed for framing and capability negotiation."""

    message: NetconfMessage
    capabilities: frozenset[str]
    session_id: str | None

    @property
    def supports_base_1_1(self) -> bool:
        return NETCONF_BASE_1_1 in self.capabilities


def _local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _namespace(name: str) -> str:
    if name.startswith("{") and "}" in name:
        return name[1:].split("}", 1)[0]
    return ""


def _inspect_xml(payload: bytes, limits: NetconfLimits) -> NetconfMessage:
    if not payload:
        raise NetconfCodecError("NETCONF_XML_EMPTY", "NETCONF XML payload is empty")
    if len(payload) > limits.max_message_bytes:
        raise NetconfCodecError(
            "NETCONF_MESSAGE_LIMIT",
            "NETCONF XML payload exceeds the configured message limit",
        )
    try:
        decoded = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise NetconfCodecError(
            "NETCONF_XML_ENCODING_INVALID",
            "NETCONF XML must be encoded in UTF-8",
        ) from error
    lowered = decoded.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise NetconfCodecError(
            "NETCONF_XML_DTD_FORBIDDEN",
            "DTD and entity declarations are forbidden",
        )
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as error:
        raise NetconfCodecError(
            "NETCONF_XML_INVALID",
            f"NETCONF XML is not complete and well formed: {error}",
        ) from error

    node_count = 0
    text_bytes = 0
    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count > limits.max_nodes:
            raise NetconfCodecError(
                "NETCONF_XML_NODE_LIMIT",
                "NETCONF XML exceeds the configured node limit",
            )
        if depth > limits.max_depth:
            raise NetconfCodecError(
                "NETCONF_XML_DEPTH_LIMIT",
                "NETCONF XML exceeds the configured depth limit",
            )
        if len(node.attrib) > limits.max_attributes_per_node:
            raise NetconfCodecError(
                "NETCONF_XML_ATTRIBUTE_LIMIT",
                "NETCONF XML node exceeds the configured attribute limit",
            )
        for value in (node.text, node.tail):
            if value:
                text_bytes += len(value.encode("utf-8"))
                if text_bytes > limits.max_text_bytes:
                    raise NetconfCodecError(
                        "NETCONF_XML_TEXT_LIMIT",
                        "NETCONF XML exceeds the configured text limit",
                    )
        children = list(node)
        stack.extend((child, depth + 1) for child in reversed(children))

    root_name = _local_name(root.tag)
    root_namespace = _namespace(root.tag)
    expected_namespace = {
        "hello": NETCONF_XML_NAMESPACE,
        "rpc": NETCONF_XML_NAMESPACE,
        "rpc-reply": NETCONF_XML_NAMESPACE,
        "notification": NETCONF_NOTIFICATION_1_0,
    }.get(root_name)
    if expected_namespace is None:
        raise NetconfCodecError(
            "NETCONF_XML_ROOT_INVALID",
            f"Unsupported NETCONF top-level element: {root_name}",
        )
    if root_namespace != expected_namespace:
        raise NetconfCodecError(
            "NETCONF_XML_NAMESPACE_INVALID",
            f"{root_name} must use the namespace {expected_namespace}",
        )
    message_ids = [
        value for name, value in root.attrib.items() if _local_name(name) == "message-id"
    ]
    message_id = message_ids[0] if len(message_ids) == 1 else None
    children = list(root)
    if root_name in {"rpc", "rpc-reply"}:
        if len(message_ids) != 1 or not message_ids[0].strip():
            raise NetconfCodecError(
                "NETCONF_MESSAGE_ID_REQUIRED",
                f"{root_name} must contain exactly one non-empty message-id",
            )
        if not children:
            raise NetconfCodecError(
                "NETCONF_XML_OPERATION_REQUIRED",
                f"{root_name} must contain an operation or result",
            )
        operation = _local_name(children[0].tag)
    else:
        operation = root_name
    return NetconfMessage(
        payload=payload,
        root_name=root_name,
        message_id=message_id,
        operation=operation,
    )


def _parse_hello(payload: bytes, limits: NetconfLimits) -> NetconfHello:
    message = _inspect_xml(payload, limits)
    if not message.is_hello:
        raise NetconfCodecError(
            "NETCONF_HELLO_EXPECTED",
            "The first NETCONF message must be hello",
        )
    root = ET.fromstring(payload)
    capabilities = frozenset(
        (node.text or "").strip()
        for node in root.iter()
        if _local_name(node.tag) == "capability" and (node.text or "").strip()
    )
    if NETCONF_BASE_1_0 not in capabilities:
        raise NetconfCodecError(
            "NETCONF_BASE_1_0_REQUIRED",
            "NETCONF hello must advertise base:1.0",
        )
    session_id = next(
        (
            (node.text or "").strip()
            for node in root.iter()
            if _local_name(node.tag) == "session-id" and (node.text or "").strip()
        ),
        None,
    )
    return NetconfHello(
        message=message,
        capabilities=capabilities,
        session_id=session_id,
    )


def _encode_chunked(payload: bytes, chunk_size: int) -> bytes:
    chunks = (
        payload[offset : offset + chunk_size] for offset in range(0, len(payload), chunk_size)
    )
    return (
        b"".join(b"\n#" + str(len(chunk)).encode("ascii") + b"\n" + chunk for chunk in chunks)
        + b"\n##\n"
    )


class NetconfFramingCodec:
    """Incremental NETCONF hello and message framing state machine."""

    def __init__(self, limits: NetconfLimits | None = None) -> None:
        self._limits = limits or NetconfLimits()
        self._buffer = bytearray()
        self._local_hello: NetconfHello | None = None
        self._peer_hello: NetconfHello | None = None

    @property
    def local_hello(self) -> NetconfHello | None:
        return self._local_hello

    @property
    def peer_hello(self) -> NetconfHello | None:
        return self._peer_hello

    @property
    def buffered_bytes(self) -> int:
        return len(self._buffer)

    @property
    def negotiated_framing(self) -> NetconfFraming | None:
        if self._local_hello is None or self._peer_hello is None:
            return None
        if self._local_hello.supports_base_1_1 and self._peer_hello.supports_base_1_1:
            return NetconfFraming.CHUNKED
        return NetconfFraming.EOM

    def encode_hello(self, payload: bytes) -> bytes:
        """Register and encode the local hello using the mandatory EOM delimiter."""

        if self._local_hello is not None:
            raise NetconfCodecError(
                "NETCONF_LOCAL_HELLO_DUPLICATE",
                "Local NETCONF hello was already encoded",
            )
        hello = _parse_hello(payload, self._limits)
        self._local_hello = hello
        return payload + NETCONF_EOM

    def encode_message(self, payload: bytes) -> bytes:
        """Encode a post-hello message using the negotiated framing."""

        framing = self.negotiated_framing
        if framing is None:
            raise NetconfCodecError(
                "NETCONF_FRAMING_NOT_NEGOTIATED",
                "Both NETCONF hello messages are required before application data",
            )
        message = _inspect_xml(payload, self._limits)
        if message.is_hello:
            raise NetconfCodecError(
                "NETCONF_HELLO_AFTER_NEGOTIATION",
                "NETCONF hello cannot be sent after framing negotiation",
            )
        if framing is NetconfFraming.EOM:
            return payload + NETCONF_EOM
        return _encode_chunked(payload, self._limits.outbound_chunk_bytes)

    def feed(self, data: bytes | bytearray | memoryview) -> tuple[NetconfMessage, ...]:
        """Feed arbitrary transport fragments and return only complete XML messages."""

        incoming = bytes(data)
        if len(self._buffer) + len(incoming) > self._limits.max_buffer_bytes:
            raise NetconfCodecError(
                "NETCONF_BUFFER_LIMIT",
                "NETCONF receive buffer exceeds the configured limit",
            )
        self._buffer.extend(incoming)
        messages: list[NetconfMessage] = []

        while self._buffer:
            if self._peer_hello is None:
                payload = self._extract_eom()
                if payload is None:
                    break
                hello = _parse_hello(payload, self._limits)
                self._peer_hello = hello
                messages.append(hello.message)
                continue

            framing = self.negotiated_framing
            if framing is None:
                break
            if framing is NetconfFraming.EOM:
                payload = self._extract_eom()
            else:
                payload = self._extract_chunked()
            if payload is None:
                break
            message = _inspect_xml(payload, self._limits)
            if message.is_hello:
                raise NetconfCodecError(
                    "NETCONF_PEER_HELLO_DUPLICATE",
                    "Peer sent a second NETCONF hello",
                )
            messages.append(message)

        return tuple(messages)

    def _extract_eom(self) -> bytes | None:
        delimiter_at = self._buffer.find(NETCONF_EOM)
        if delimiter_at < 0:
            if len(self._buffer) > self._limits.max_message_bytes:
                raise NetconfCodecError(
                    "NETCONF_MESSAGE_LIMIT",
                    "NETCONF EOM-framed message exceeds the configured limit",
                )
            return None
        if delimiter_at == 0:
            raise NetconfCodecError(
                "NETCONF_FRAMING_EMPTY_MESSAGE",
                "NETCONF EOM delimiter cannot terminate an empty message",
            )
        if delimiter_at > self._limits.max_message_bytes:
            raise NetconfCodecError(
                "NETCONF_MESSAGE_LIMIT",
                "NETCONF EOM-framed message exceeds the configured limit",
            )
        payload = bytes(self._buffer[:delimiter_at])
        del self._buffer[: delimiter_at + len(NETCONF_EOM)]
        return payload

    def _extract_chunked(self) -> bytes | None:
        if not self._buffer:
            return None
        chunks: list[bytes] = []
        offset = 0
        total = 0

        while True:
            remaining = len(self._buffer) - offset
            if remaining < 2:
                if self._buffer[offset:] == b"\n"[:remaining]:
                    return None
                raise NetconfCodecError(
                    "NETCONF_CHUNK_PREFIX_INVALID",
                    f"Invalid NETCONF chunk prefix at offset {offset}",
                )
            if self._buffer[offset] != 0x0A or self._buffer[offset + 1] != 0x23:
                raise NetconfCodecError(
                    "NETCONF_CHUNK_PREFIX_INVALID",
                    f"Invalid NETCONF chunk prefix at offset {offset}",
                )

            if remaining >= 3 and self._buffer[offset + 2] == 0x23:
                if remaining < 4:
                    return None
                if self._buffer[offset + 3] != 0x0A:
                    raise NetconfCodecError(
                        "NETCONF_CHUNK_END_INVALID",
                        "Invalid NETCONF end-of-chunks marker",
                    )
                if not chunks:
                    raise NetconfCodecError(
                        "NETCONF_CHUNK_EMPTY_MESSAGE",
                        "Chunked NETCONF message must contain at least one chunk",
                    )
                del self._buffer[: offset + 4]
                return b"".join(chunks)

            header_end = self._buffer.find(b"\n", offset + 2)
            if header_end < 0:
                partial_size = bytes(self._buffer[offset + 2 :])
                if partial_size and (
                    not partial_size.isdigit()
                    or partial_size.startswith(b"0")
                    or len(partial_size) > 10
                ):
                    raise NetconfCodecError(
                        "NETCONF_CHUNK_SIZE_INVALID",
                        "Invalid NETCONF chunk size",
                    )
                return None
            size_text = bytes(self._buffer[offset + 2 : header_end])
            if (
                not size_text
                or not size_text.isdigit()
                or size_text.startswith(b"0")
                or len(size_text) > 10
            ):
                raise NetconfCodecError(
                    "NETCONF_CHUNK_SIZE_INVALID",
                    "Invalid NETCONF chunk size",
                )
            size = int(size_text)
            if size < 1 or size > _RFC_MAX_CHUNK_BYTES:
                raise NetconfCodecError(
                    "NETCONF_CHUNK_SIZE_INVALID",
                    "NETCONF chunk size is outside RFC 6242 bounds",
                )
            if size > self._limits.max_chunk_bytes:
                raise NetconfCodecError(
                    "NETCONF_CHUNK_LIMIT",
                    "NETCONF chunk exceeds the configured limit",
                )
            total += size
            if total > self._limits.max_message_bytes:
                raise NetconfCodecError(
                    "NETCONF_MESSAGE_LIMIT",
                    "Chunked NETCONF message exceeds the configured limit",
                )

            chunk_start = header_end + 1
            chunk_end = chunk_start + size
            if chunk_end > len(self._buffer):
                return None
            chunks.append(bytes(self._buffer[chunk_start:chunk_end]))
            offset = chunk_end
