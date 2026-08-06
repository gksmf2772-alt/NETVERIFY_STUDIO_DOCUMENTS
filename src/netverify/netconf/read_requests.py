"""Deterministic, capability-aware NETCONF read request builders.

The builders emit unframed UTF-8 RPC payloads for ``NetconfSession.rpc()``.
They never evaluate XPath locally, resolve XML resources, generate message IDs,
or bypass the session's outbound read-operation allowlist.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from .codec import NETCONF_BASE_1_0, NETCONF_XML_NAMESPACE, NetconfHello

NETCONF_CANDIDATE_CAPABILITY = "urn:ietf:params:netconf:capability:candidate:1.0"
NETCONF_STARTUP_CAPABILITY = "urn:ietf:params:netconf:capability:startup:1.0"
NETCONF_XPATH_CAPABILITY = "urn:ietf:params:netconf:capability:xpath:1.0"

_XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace"
_XML_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]*$")


class NetconfReadRequestError(ValueError):
    """Stable validation failure raised before an RPC payload exists."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class NetconfDatastore(str, Enum):
    """Configuration datastores supported by the V1 read builder."""

    RUNNING = "running"
    CANDIDATE = "candidate"
    STARTUP = "startup"


@dataclass(frozen=True, slots=True)
class NetconfReadRequestLimits:
    """Hard construction bounds applied before session framing."""

    max_request_bytes: int = 1024 * 1024
    max_message_id_bytes: int = 256
    max_subtree_bytes: int = 512 * 1024
    max_subtree_nodes: int = 10_000
    max_subtree_depth: int = 64
    max_attributes_per_node: int = 64
    max_text_bytes: int = 256 * 1024
    max_xpath_bytes: int = 4096
    max_xpath_namespaces: int = 64
    max_namespace_uri_bytes: int = 2048

    def __post_init__(self) -> None:
        values = (
            self.max_request_bytes,
            self.max_message_id_bytes,
            self.max_subtree_bytes,
            self.max_subtree_nodes,
            self.max_subtree_depth,
            self.max_attributes_per_node,
            self.max_text_bytes,
            self.max_xpath_bytes,
            self.max_xpath_namespaces,
            self.max_namespace_uri_bytes,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in values
        ):
            raise ValueError("NETCONF read request limits must be positive integers")
        if self.max_request_bytes < self.max_subtree_bytes:
            raise ValueError("NETCONF max_request_bytes must cover max_subtree_bytes")


@dataclass(frozen=True, slots=True, init=False)
class NetconfSubtreeFilter:
    """Self-contained XML fragment placed inside an RFC 6241 subtree filter."""

    content: bytes

    def __init__(self, content: bytes | str) -> None:
        if isinstance(content, str):
            try:
                normalized = content.encode("utf-8")
            except UnicodeEncodeError as cause:
                raise NetconfReadRequestError(
                    "NETCONF_SUBTREE_ENCODING_INVALID",
                    "NETCONF subtree filters must be valid UTF-8.",
                ) from cause
        elif isinstance(content, bytes):
            normalized = bytes(content)
        else:
            raise TypeError("NETCONF subtree filter content must be bytes or str")
        object.__setattr__(self, "content", normalized)


@dataclass(frozen=True, slots=True, init=False)
class NetconfXPathFilter:
    """XPath 1.0 select expression and explicit prefix bindings."""

    select: str
    namespaces: tuple[tuple[str, str], ...]

    def __init__(
        self,
        select: str,
        namespaces: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> None:
        if not isinstance(select, str):
            raise TypeError("NETCONF XPath select must be str")
        if namespaces is None:
            items: tuple[tuple[str, str], ...] = ()
        elif isinstance(namespaces, Mapping):
            items = tuple(namespaces.items())
        elif isinstance(namespaces, Sequence) and not isinstance(namespaces, str | bytes):
            items = tuple(namespaces)
        else:
            raise TypeError("NETCONF XPath namespaces must be a mapping or pair sequence")
        object.__setattr__(self, "select", select)
        object.__setattr__(self, "namespaces", items)


type NetconfReadFilter = NetconfSubtreeFilter | NetconfXPathFilter


def _validated_text(
    value: str,
    *,
    code: str,
    label: str,
    max_bytes: int,
) -> str:
    if not value or value != value.strip():
        raise NetconfReadRequestError(code, f"{label} must be non-empty without edge whitespace.")
    if any(ord(character) < 0x20 or 0x7F <= ord(character) <= 0x9F for character in value):
        raise NetconfReadRequestError(code, f"{label} cannot contain control characters.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as cause:
        raise NetconfReadRequestError(code, f"{label} must be valid UTF-8.") from cause
    if len(encoded) > max_bytes:
        raise NetconfReadRequestError(code, f"{label} exceeds its configured byte limit.")
    return value


def _quoted_attribute(value: str) -> bytes:
    return ('"' + escape(value, {'"': "&quot;"}) + '"').encode("utf-8")


def _expanded_name(name: str) -> tuple[str, str]:
    if name.startswith("{") and "}" in name:
        namespace, local_name = name[1:].split("}", 1)
        return namespace, local_name
    return "", name


def _validate_subtree(
    subtree: NetconfSubtreeFilter,
    limits: NetconfReadRequestLimits,
) -> ET.Element:
    content = subtree.content
    if len(content) > limits.max_subtree_bytes:
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_SIZE_LIMIT",
            "NETCONF subtree filter exceeds its configured byte limit.",
        )
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError as cause:
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_ENCODING_INVALID",
            "NETCONF subtree filters must be valid UTF-8.",
        ) from cause
    lowered = decoded.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_DTD_FORBIDDEN",
            "DTD and entity declarations are forbidden in NETCONF subtree filters.",
        )
    if "<!--" in decoded or "<?" in decoded:
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_MARKUP_FORBIDDEN",
            "Comments and processing instructions are forbidden in NETCONF subtree filters.",
        )

    wrapped = b"<netverify-filter-root>" + content + b"</netverify-filter-root>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as cause:
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_XML_INVALID",
            "NETCONF subtree filter content must be a self-contained XML fragment.",
        ) from cause
    if root.text and root.text.strip():
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_TOP_LEVEL_TEXT",
            "NETCONF subtree filters cannot contain top-level text.",
        )
    if any(child.tail and child.tail.strip() for child in root):
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_TOP_LEVEL_TEXT",
            "NETCONF subtree filters cannot contain top-level text.",
        )

    node_count = 0
    text_bytes = 0
    stack = [(child, 1) for child in reversed(root)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count > limits.max_subtree_nodes:
            raise NetconfReadRequestError(
                "NETCONF_SUBTREE_NODE_LIMIT",
                "NETCONF subtree filter exceeds its configured node limit.",
            )
        if depth > limits.max_subtree_depth:
            raise NetconfReadRequestError(
                "NETCONF_SUBTREE_DEPTH_LIMIT",
                "NETCONF subtree filter exceeds its configured depth limit.",
            )
        if len(node.attrib) > limits.max_attributes_per_node:
            raise NetconfReadRequestError(
                "NETCONF_SUBTREE_ATTRIBUTE_LIMIT",
                "NETCONF subtree filter exceeds its per-node attribute limit.",
            )
        for text in (node.text, node.tail):
            if text:
                text_bytes += len(text.encode("utf-8"))
                if text_bytes > limits.max_text_bytes:
                    raise NetconfReadRequestError(
                        "NETCONF_SUBTREE_TEXT_LIMIT",
                        "NETCONF subtree filter exceeds its configured text limit.",
                    )
        stack.extend((child, depth + 1) for child in reversed(node))
    return root


def _serialize_subtree_element(
    element: ET.Element,
    prefixes: Mapping[str, str],
    *,
    include_tail: bool,
) -> bytes:
    if not isinstance(element.tag, str):  # pragma: no cover - markup is rejected before parsing
        raise NetconfReadRequestError(
            "NETCONF_SUBTREE_MARKUP_FORBIDDEN",
            "Comments and processing instructions are forbidden in NETCONF subtree filters.",
        )
    namespace, local_name = _expanded_name(element.tag)
    if namespace == _XML_NAMESPACE:
        qualified_name = f"xml:{local_name}"
    elif namespace:
        qualified_name = f"{prefixes[namespace]}:{local_name}"
    else:
        qualified_name = local_name
    output = bytearray(b"<" + qualified_name.encode("utf-8"))
    if not namespace:
        # The enclosing RPC uses the NETCONF namespace as its default. RFC 6241
        # defines an explicit empty namespace as the subtree wildcard, so reset
        # the inherited default on every unqualified data-model element.
        output.extend(b' xmlns=""')
    for attribute, value in sorted(
        element.attrib.items(),
        key=lambda item: _expanded_name(item[0]),
    ):
        attribute_namespace, attribute_name = _expanded_name(attribute)
        if attribute_namespace == _XML_NAMESPACE:
            qualified_attribute = f"xml:{attribute_name}"
        elif attribute_namespace:
            qualified_attribute = f"{prefixes[attribute_namespace]}:{attribute_name}"
        else:
            qualified_attribute = attribute_name
        output.extend(b" " + qualified_attribute.encode("utf-8") + b"=")
        output.extend(_quoted_attribute(value))

    children = tuple(element)
    if not children and not element.text:
        output.extend(b"/>")
    else:
        output.extend(b">")
        if element.text:
            output.extend(escape(element.text).encode("utf-8"))
        for child in children:
            output.extend(
                _serialize_subtree_element(
                    child,
                    prefixes,
                    include_tail=True,
                )
            )
        output.extend(b"</" + qualified_name.encode("utf-8") + b">")
    if include_tail and element.tail:
        output.extend(escape(element.tail).encode("utf-8"))
    return bytes(output)


def _subtree_filter_xml(
    subtree: NetconfSubtreeFilter,
    limits: NetconfReadRequestLimits,
) -> bytes:
    root = _validate_subtree(subtree, limits)
    namespace_uris: set[str] = set()
    for top_level in root:
        for element in top_level.iter():
            if not isinstance(element.tag, str):
                continue
            namespace, _ = _expanded_name(element.tag)
            if namespace and namespace != _XML_NAMESPACE:
                namespace_uris.add(namespace)
            for attribute in element.attrib:
                attribute_namespace, _ = _expanded_name(attribute)
                if attribute_namespace and attribute_namespace != _XML_NAMESPACE:
                    namespace_uris.add(attribute_namespace)
    prefixes = {
        namespace: f"n{index}" for index, namespace in enumerate(sorted(namespace_uris), start=1)
    }
    for namespace in prefixes:
        _validated_text(
            namespace,
            code="NETCONF_SUBTREE_NAMESPACE_INVALID",
            label="NETCONF subtree namespace URI",
            max_bytes=limits.max_namespace_uri_bytes,
        )
        if any(character.isspace() for character in namespace):
            raise NetconfReadRequestError(
                "NETCONF_SUBTREE_NAMESPACE_INVALID",
                "NETCONF subtree namespace URIs cannot contain whitespace.",
            )
    declarations = b"".join(
        b" xmlns:" + prefix.encode("ascii") + b"=" + _quoted_attribute(namespace)
        for namespace, prefix in sorted(prefixes.items(), key=lambda item: item[1])
    )
    content = b"".join(
        _serialize_subtree_element(
            child,
            prefixes,
            include_tail=False,
        )
        for child in root
    )
    return b"<filter" + declarations + b' type="subtree">' + content + b"</filter>"


def _validate_xpath_namespaces(
    namespaces: tuple[tuple[str, str], ...],
    limits: NetconfReadRequestLimits,
) -> tuple[tuple[str, str], ...]:
    if len(namespaces) > limits.max_xpath_namespaces:
        raise NetconfReadRequestError(
            "NETCONF_XPATH_NAMESPACE_LIMIT",
            "NETCONF XPath filter exceeds its namespace binding limit.",
        )
    normalized: list[tuple[str, str]] = []
    seen: set[str] = set()
    for binding in namespaces:
        if not isinstance(binding, tuple) or len(binding) != 2:
            raise NetconfReadRequestError(
                "NETCONF_XPATH_NAMESPACE_INVALID",
                "NETCONF XPath namespace bindings must be prefix/URI pairs.",
            )
        prefix, uri = binding
        if not isinstance(prefix, str) or not isinstance(uri, str):
            raise NetconfReadRequestError(
                "NETCONF_XPATH_NAMESPACE_INVALID",
                "NETCONF XPath namespace prefixes and URIs must be strings.",
            )
        if not _XML_PREFIX.fullmatch(prefix) or prefix == "xmlns":
            raise NetconfReadRequestError(
                "NETCONF_XPATH_PREFIX_INVALID",
                "NETCONF XPath namespace prefixes must use the supported XML prefix form.",
            )
        if prefix == "xml" and uri != _XML_NAMESPACE:
            raise NetconfReadRequestError(
                "NETCONF_XPATH_PREFIX_INVALID",
                "The xml prefix can only bind the XML namespace.",
            )
        if prefix in seen:
            raise NetconfReadRequestError(
                "NETCONF_XPATH_PREFIX_DUPLICATE",
                "NETCONF XPath namespace prefixes must be unique.",
            )
        _validated_text(
            uri,
            code="NETCONF_XPATH_NAMESPACE_INVALID",
            label="NETCONF XPath namespace URI",
            max_bytes=limits.max_namespace_uri_bytes,
        )
        if any(character.isspace() for character in uri):
            raise NetconfReadRequestError(
                "NETCONF_XPATH_NAMESPACE_INVALID",
                "NETCONF XPath namespace URIs cannot contain whitespace.",
            )
        seen.add(prefix)
        normalized.append((prefix, uri))
    return tuple(sorted(normalized))


class NetconfReadRequestBuilder:
    """Build bounded RFC 6241 read RPCs against one peer capability set."""

    def __init__(
        self,
        peer_capabilities: Iterable[str],
        *,
        limits: NetconfReadRequestLimits | None = None,
    ) -> None:
        if isinstance(peer_capabilities, str | bytes):
            raise TypeError("NETCONF peer capabilities must be an iterable of strings")
        capabilities = tuple(peer_capabilities)
        if any(
            not isinstance(capability, str) or not capability.strip() for capability in capabilities
        ):
            raise NetconfReadRequestError(
                "NETCONF_PEER_CAPABILITY_INVALID",
                "NETCONF peer capabilities must be non-empty strings.",
            )
        self._peer_capabilities = frozenset(capabilities)
        if NETCONF_BASE_1_0 not in self._peer_capabilities:
            raise NetconfReadRequestError(
                "NETCONF_BASE_CAPABILITY_REQUIRED",
                "The NETCONF peer must advertise base:1.0 before read RPCs are built.",
            )
        self._limits = limits or NetconfReadRequestLimits()

    @classmethod
    def from_hello(
        cls,
        peer_hello: NetconfHello,
        *,
        limits: NetconfReadRequestLimits | None = None,
    ) -> NetconfReadRequestBuilder:
        """Bind request admission directly to the negotiated peer hello."""

        if not isinstance(peer_hello, NetconfHello):
            raise TypeError("NETCONF request builder requires a parsed peer hello")
        return cls(peer_hello.capabilities, limits=limits)

    @property
    def peer_capabilities(self) -> frozenset[str]:
        return self._peer_capabilities

    def get(
        self,
        message_id: str,
        *,
        request_filter: NetconfReadFilter | None = None,
    ) -> bytes:
        """Build ``<get>`` with an optional subtree or capability-gated XPath filter."""

        filter_xml = self._filter_xml(request_filter)
        operation = b"<get>" + filter_xml + b"</get>" if filter_xml else b"<get/>"
        return self._rpc(message_id, operation)

    def get_config(
        self,
        message_id: str,
        *,
        source: NetconfDatastore = NetconfDatastore.RUNNING,
        request_filter: NetconfReadFilter | None = None,
    ) -> bytes:
        """Build ``<get-config>`` for an admitted configuration datastore."""

        if not isinstance(source, NetconfDatastore):
            raise TypeError("NETCONF get-config source must be NetconfDatastore")
        required_capability = {
            NetconfDatastore.CANDIDATE: NETCONF_CANDIDATE_CAPABILITY,
            NetconfDatastore.STARTUP: NETCONF_STARTUP_CAPABILITY,
        }.get(source)
        if required_capability is not None and required_capability not in self._peer_capabilities:
            raise NetconfReadRequestError(
                "NETCONF_DATASTORE_CAPABILITY_REQUIRED",
                f"The NETCONF peer did not advertise the {source.value} datastore.",
            )
        filter_xml = self._filter_xml(request_filter)
        operation = (
            b"<get-config><source><"
            + source.value.encode("ascii")
            + b"/></source>"
            + filter_xml
            + b"</get-config>"
        )
        return self._rpc(message_id, operation)

    def close_session(self, message_id: str) -> bytes:
        """Build the graceful RFC 6241 session termination request."""

        return self._rpc(message_id, b"<close-session/>")

    def _filter_xml(self, request_filter: NetconfReadFilter | None) -> bytes:
        if request_filter is None:
            return b""
        if isinstance(request_filter, NetconfSubtreeFilter):
            return _subtree_filter_xml(request_filter, self._limits)
        if not isinstance(request_filter, NetconfXPathFilter):
            raise TypeError("NETCONF request filter must be subtree, XPath, or None")
        if NETCONF_XPATH_CAPABILITY not in self._peer_capabilities:
            raise NetconfReadRequestError(
                "NETCONF_XPATH_CAPABILITY_REQUIRED",
                "The NETCONF peer did not advertise the XPath capability.",
            )
        select = _validated_text(
            request_filter.select,
            code="NETCONF_XPATH_SELECT_INVALID",
            label="NETCONF XPath select expression",
            max_bytes=self._limits.max_xpath_bytes,
        )
        namespaces = _validate_xpath_namespaces(request_filter.namespaces, self._limits)
        namespace_attributes = b"".join(
            b" xmlns:" + prefix.encode("ascii") + b"=" + _quoted_attribute(uri)
            for prefix, uri in namespaces
        )
        return (
            b"<filter"
            + namespace_attributes
            + b' type="xpath" select='
            + _quoted_attribute(select)
            + b"/>"
        )

    def _rpc(self, message_id: str, operation: bytes) -> bytes:
        if not isinstance(message_id, str):
            raise TypeError("NETCONF message-id must be str")
        validated_id = _validated_text(
            message_id,
            code="NETCONF_MESSAGE_ID_INVALID",
            label="NETCONF message-id",
            max_bytes=self._limits.max_message_id_bytes,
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
            raise NetconfReadRequestError(
                "NETCONF_REQUEST_SIZE_LIMIT",
                "NETCONF read request exceeds its configured byte limit.",
            )
        try:
            ET.fromstring(payload)
        except ET.ParseError as cause:  # pragma: no cover - defensive serialization guard
            raise NetconfReadRequestError(
                "NETCONF_REQUEST_XML_INVALID",
                "NETCONF read request serialization produced invalid XML.",
            ) from cause
        return payload
