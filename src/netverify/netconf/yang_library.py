"""Bounded RFC 8525 YANG Library inventory parsing.

The parser consumes unframed XML already suitable for ``NetconfSession`` and
keeps both a normalized inventory fingerprint and exact raw XML evidence.  It
does not retrieve schemas, resolve entities, or open network resources.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, fields
from datetime import date
from enum import Enum
from xml.etree import ElementTree as ET
from xml.parsers import expat

from .codec import NETCONF_XML_NAMESPACE, NetconfMessage
from .session import NetconfRpcReply

YANG_LIBRARY_NAMESPACE = "urn:ietf:params:xml:ns:yang:ietf-yang-library"
YANG_DATASTORES_NAMESPACE = "urn:ietf:params:xml:ns:yang:ietf-datastores"

_EXPAT_NAMESPACE_SEPARATOR = "\x1f"
_YANG_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_YANG_REVISION = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_NETCONF_RPC_REPLY = f"{{{NETCONF_XML_NAMESPACE}}}rpc-reply"
_NETCONF_DATA = f"{{{NETCONF_XML_NAMESPACE}}}data"
_NETCONF_RPC_ERROR = f"{{{NETCONF_XML_NAMESPACE}}}rpc-error"
_YANG_LIBRARY = f"{{{YANG_LIBRARY_NAMESPACE}}}yang-library"

_KNOWN_YANG_LIBRARY_PATHS = frozenset(
    {
        ("yang-library",),
        ("yang-library", "module-set"),
        ("yang-library", "module-set", "name"),
        ("yang-library", "module-set", "module"),
        ("yang-library", "module-set", "module", "name"),
        ("yang-library", "module-set", "module", "revision"),
        ("yang-library", "module-set", "module", "namespace"),
        ("yang-library", "module-set", "module", "location"),
        ("yang-library", "module-set", "module", "submodule"),
        ("yang-library", "module-set", "module", "submodule", "name"),
        ("yang-library", "module-set", "module", "submodule", "revision"),
        ("yang-library", "module-set", "module", "submodule", "location"),
        ("yang-library", "module-set", "module", "feature"),
        ("yang-library", "module-set", "module", "deviation"),
        ("yang-library", "module-set", "import-only-module"),
        ("yang-library", "module-set", "import-only-module", "name"),
        ("yang-library", "module-set", "import-only-module", "revision"),
        ("yang-library", "module-set", "import-only-module", "namespace"),
        ("yang-library", "module-set", "import-only-module", "location"),
        ("yang-library", "module-set", "import-only-module", "submodule"),
        ("yang-library", "module-set", "import-only-module", "submodule", "name"),
        ("yang-library", "module-set", "import-only-module", "submodule", "revision"),
        ("yang-library", "module-set", "import-only-module", "submodule", "location"),
        ("yang-library", "schema"),
        ("yang-library", "schema", "name"),
        ("yang-library", "schema", "module-set"),
        ("yang-library", "datastore"),
        ("yang-library", "datastore", "name"),
        ("yang-library", "datastore", "schema"),
        ("yang-library", "content-id"),
    }
)


class NetconfYangLibraryError(ValueError):
    """Stable validation failure raised before an inventory is published."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class NetconfYangModuleConformance(str, Enum):
    """RFC 8525 module implementation classification."""

    IMPLEMENTED = "implemented"
    IMPORT_ONLY = "import-only"


@dataclass(frozen=True, slots=True)
class NetconfYangLibraryLimits:
    """Hard bounds for one YANG Library reply."""

    max_reply_bytes: int = 8 * 1024 * 1024
    max_nodes: int = 100_000
    max_depth: int = 128
    max_field_bytes: int = 4096
    max_module_sets: int = 1024
    max_modules: int = 100_000
    max_submodules: int = 100_000
    max_locations: int = 100_000
    max_features: int = 200_000
    max_deviations: int = 100_000
    max_schemas: int = 4096
    max_datastores: int = 256
    max_unknown_fragments: int = 4096
    max_unknown_xml_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        values = tuple(getattr(self, item.name) for item in fields(self))
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in values
        ):
            raise ValueError("NETCONF YANG Library limits must be positive integers")
        if self.max_unknown_xml_bytes > self.max_reply_bytes:
            raise ValueError("max_unknown_xml_bytes cannot exceed max_reply_bytes")


@dataclass(frozen=True, slots=True)
class NetconfYangSubmodule:
    name: str
    revision: str | None
    locations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NetconfYangModule:
    name: str
    revision: str | None
    namespace: str
    conformance: NetconfYangModuleConformance
    locations: tuple[str, ...]
    submodules: tuple[NetconfYangSubmodule, ...]
    features: tuple[str, ...]
    deviations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NetconfYangModuleSet:
    name: str
    modules: tuple[NetconfYangModule, ...]


@dataclass(frozen=True, slots=True)
class NetconfYangSchema:
    name: str
    module_sets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NetconfYangDatastore:
    name: str
    schema: str


@dataclass(frozen=True, slots=True)
class NetconfUnknownXml:
    """One exact, top-level unrecognized subtree retained from ``<data>``."""

    namespace: str
    local_name: str
    path: tuple[str, ...]
    raw_xml: bytes
    sha256: str


@dataclass(frozen=True, slots=True)
class NetconfYangLibraryInventory:
    """Normalized RFC 8525 inventory with exact raw evidence."""

    content_id: str
    inventory_hash: str
    module_sets: tuple[NetconfYangModuleSet, ...]
    schemas: tuple[NetconfYangSchema, ...]
    datastores: tuple[NetconfYangDatastore, ...]
    unknown_xml: tuple[NetconfUnknownXml, ...]
    raw_reply_xml: bytes
    raw_reply_sha256: str
    raw_library_xml: bytes
    raw_library_sha256: str

    @property
    def modules(self) -> tuple[NetconfYangModule, ...]:
        return tuple(module for module_set in self.module_sets for module in module_set.modules)

    @property
    def unknown_namespaces(self) -> tuple[str, ...]:
        return tuple(sorted({fragment.namespace for fragment in self.unknown_xml}))


type NetconfYangLibrarySource = bytes | bytearray | memoryview | NetconfMessage | NetconfRpcReply


@dataclass(frozen=True, slots=True)
class _RawScan:
    library_fragments: tuple[bytes, ...]
    unknown_xml: tuple[NetconfUnknownXml, ...]


@dataclass(slots=True)
class _InventoryCounts:
    modules: int = 0
    submodules: int = 0
    locations: int = 0
    features: int = 0
    deviations: int = 0


def _expanded_name(name: str) -> tuple[str, str]:
    if name.startswith("{") and "}" in name:
        namespace, local_name = name[1:].split("}", 1)
        return namespace, local_name
    return "", name


def _expat_name(name: str) -> tuple[str, str]:
    if _EXPAT_NAMESPACE_SEPARATOR in name:
        namespace, local_name = name.split(_EXPAT_NAMESPACE_SEPARATOR, 1)
        return namespace, local_name
    return "", name


def _clark_name(namespace: str, local_name: str) -> str:
    return f"{{{namespace}}}{local_name}" if namespace else local_name


def _payload_from_source(source: NetconfYangLibrarySource) -> bytes:
    if isinstance(source, NetconfRpcReply):
        if source.errors:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_RPC_ERROR",
                "A NETCONF rpc-error reply cannot produce a YANG Library inventory.",
            )
        return bytes(source.message.payload)
    if isinstance(source, NetconfMessage):
        if source.root_name != "rpc-reply" or source.message_id is None:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_RPC_REPLY_REQUIRED",
                "A correlated NETCONF rpc-reply message is required.",
            )
        return bytes(source.payload)
    if isinstance(source, bytes | bytearray | memoryview):
        return bytes(source)
    raise TypeError("NETCONF YANG Library source must be reply XML or a parsed reply object")


def _start_tag_end(payload: bytes, start_offset: int) -> int:
    quote: int | None = None
    for index in range(start_offset + 1, len(payload)):
        value = payload[index]
        if quote is not None:
            if value == quote:
                quote = None
            continue
        if value in (ord('"'), ord("'")):
            quote = value
        elif value == ord(">"):
            return index + 1
    raise NetconfYangLibraryError(
        "NETCONF_YANG_LIBRARY_XML_INVALID",
        "An XML start tag could not be bounded in the original reply.",
    )


def _end_offset(payload: bytes, start_offset: int, current_offset: int) -> int:
    start_tag_end = _start_tag_end(payload, start_offset)
    if payload[start_offset : start_tag_end - 1].rstrip().endswith(b"/"):
        return current_offset
    end = payload.find(b">", current_offset)
    if end < 0:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_XML_INVALID",
            "An XML end tag could not be bounded in the original reply.",
        )
    return end + 1


def _scan_raw_xml(payload: bytes, limits: NetconfYangLibraryLimits) -> _RawScan:
    stack: list[tuple[str, str]] = []
    node_count = 0
    data_depth: int | None = None
    library_depth: int | None = None
    library_start: int | None = None
    library_fragments: list[bytes] = []
    active_unknown: tuple[int, int, str, str, tuple[str, ...]] | None = None
    unknown_fragments: list[NetconfUnknownXml] = []
    unknown_xml_bytes = 0

    parser = expat.ParserCreate(namespace_separator=_EXPAT_NAMESPACE_SEPARATOR)

    def start_element(name: str, attributes: dict[str, str]) -> None:
        nonlocal node_count, data_depth, library_depth, library_start, active_unknown
        namespace, local_name = _expat_name(name)
        stack.append((namespace, local_name))
        node_count += 1
        if node_count > limits.max_nodes:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_NODE_LIMIT",
                "The YANG Library reply exceeds its configured node limit.",
            )
        if len(stack) > limits.max_depth:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_DEPTH_LIMIT",
                "The YANG Library reply exceeds its configured depth limit.",
            )

        if (
            len(stack) == 2
            and stack[0] == (NETCONF_XML_NAMESPACE, "rpc-reply")
            and (namespace, local_name) == (NETCONF_XML_NAMESPACE, "data")
        ):
            data_depth = len(stack)

        inside_data = data_depth is not None and len(stack) > data_depth
        is_library_root = inside_data and (namespace, local_name) == (
            YANG_LIBRARY_NAMESPACE,
            "yang-library",
        )
        if is_library_root and library_depth is None:
            library_depth = len(stack)
            library_start = parser.CurrentByteIndex

        if not inside_data or active_unknown is not None:
            return

        unknown = False
        if library_depth is not None and len(stack) >= library_depth:
            relative = stack[library_depth - 1 :]
            local_path = tuple(item[1] for item in relative)
            unknown = (
                any(item[0] != YANG_LIBRARY_NAMESPACE for item in relative)
                or local_path not in _KNOWN_YANG_LIBRARY_PATHS
                or bool(attributes)
            )
        elif not is_library_root:
            unknown = True

        if unknown:
            path = tuple(_clark_name(item[0], item[1]) for item in stack)
            active_unknown = (
                len(stack),
                parser.CurrentByteIndex,
                namespace,
                local_name,
                path,
            )

    def end_element(_name: str) -> None:
        nonlocal data_depth, library_depth, library_start
        nonlocal active_unknown, unknown_xml_bytes
        depth = len(stack)
        if active_unknown is not None and active_unknown[0] == depth:
            _, start_offset, namespace, local_name, path = active_unknown
            end_offset = _end_offset(payload, start_offset, parser.CurrentByteIndex)
            raw_xml = payload[start_offset:end_offset]
            unknown_xml_bytes += len(raw_xml)
            if len(unknown_fragments) >= limits.max_unknown_fragments:
                raise NetconfYangLibraryError(
                    "NETCONF_YANG_LIBRARY_UNKNOWN_LIMIT",
                    "The YANG Library reply exceeds its unknown XML fragment limit.",
                )
            if unknown_xml_bytes > limits.max_unknown_xml_bytes:
                raise NetconfYangLibraryError(
                    "NETCONF_YANG_LIBRARY_UNKNOWN_SIZE_LIMIT",
                    "Unknown XML fragments exceed their configured byte limit.",
                )
            unknown_fragments.append(
                NetconfUnknownXml(
                    namespace=namespace,
                    local_name=local_name,
                    path=path,
                    raw_xml=raw_xml,
                    sha256=hashlib.sha256(raw_xml).hexdigest(),
                )
            )
            active_unknown = None

        if library_depth == depth and library_start is not None:
            end_offset = _end_offset(payload, library_start, parser.CurrentByteIndex)
            library_fragments.append(payload[library_start:end_offset])
            library_depth = None
            library_start = None

        if data_depth == depth:
            data_depth = None
        stack.pop()

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    try:
        parser.Parse(payload, True)
    except NetconfYangLibraryError:
        raise
    except expat.ExpatError as cause:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_XML_INVALID",
            "The YANG Library reply is not well-formed XML.",
        ) from cause

    return _RawScan(
        library_fragments=tuple(library_fragments),
        unknown_xml=tuple(unknown_fragments),
    )


def _direct_children(parent: ET.Element, local_name: str) -> list[ET.Element]:
    expected = f"{{{YANG_LIBRARY_NAMESPACE}}}{local_name}"
    return [child for child in parent if child.tag == expected]


def _one_child(
    parent: ET.Element,
    local_name: str,
    *,
    required: bool,
) -> ET.Element | None:
    matches = _direct_children(parent, local_name)
    if len(matches) > 1:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_DUPLICATE",
            f"YANG Library field {local_name!r} must not be duplicated.",
        )
    if not matches:
        if required:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_FIELD_REQUIRED",
                f"YANG Library field {local_name!r} is required.",
            )
        return None
    return matches[0]


def _bounded_text(
    element: ET.Element,
    *,
    field: str,
    limits: NetconfYangLibraryLimits,
    allow_empty: bool = False,
) -> str:
    if list(element):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_INVALID",
            f"YANG Library field {field!r} must contain text only.",
        )
    value = element.text or ""
    if value != value.strip():
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_INVALID",
            f"YANG Library field {field!r} cannot contain edge whitespace.",
        )
    if not value and not allow_empty:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_REQUIRED",
            f"YANG Library field {field!r} cannot be empty.",
        )
    if any(ord(character) < 0x20 or 0x7F <= ord(character) <= 0x9F for character in value):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_INVALID",
            f"YANG Library field {field!r} contains a control character.",
        )
    if len(value.encode("utf-8")) > limits.max_field_bytes:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_FIELD_LIMIT",
            f"YANG Library field {field!r} exceeds its configured byte limit.",
        )
    return value


def _required_text(
    parent: ET.Element,
    local_name: str,
    limits: NetconfYangLibraryLimits,
) -> str:
    element = _one_child(parent, local_name, required=True)
    assert element is not None
    return _bounded_text(element, field=local_name, limits=limits)


def _optional_revision(
    parent: ET.Element,
    limits: NetconfYangLibraryLimits,
    *,
    import_only: bool,
) -> str | None:
    element = _one_child(parent, "revision", required=import_only)
    if element is None:
        return None
    value = _bounded_text(
        element,
        field="revision",
        limits=limits,
        allow_empty=import_only,
    )
    if not value:
        return None
    if not _YANG_REVISION.fullmatch(value):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_REVISION_INVALID",
            "YANG module revisions must use the YYYY-MM-DD form.",
        )
    try:
        date.fromisoformat(value)
    except ValueError as cause:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_REVISION_INVALID",
            "YANG module revisions must be valid YYYY-MM-DD dates.",
        ) from cause
    return value


def _identifier(value: str, *, field: str) -> str:
    if not _YANG_IDENTIFIER.fullmatch(value):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_IDENTIFIER_INVALID",
            f"YANG Library field {field!r} is not a supported YANG identifier.",
        )
    return value


def _unique_sorted(values: Iterable[str], *, field: str) -> tuple[str, ...]:
    items = tuple(values)
    if len(items) != len(set(items)):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
            f"YANG Library field {field!r} contains a duplicate value.",
        )
    return tuple(sorted(items))


def _count(
    counts: _InventoryCounts,
    field: str,
    amount: int,
    *,
    limit: int,
    code: str,
) -> None:
    value = getattr(counts, field) + amount
    setattr(counts, field, value)
    if value > limit:
        raise NetconfYangLibraryError(code, f"YANG Library {field} exceed their configured limit.")


def _parse_submodules(
    module: ET.Element,
    limits: NetconfYangLibraryLimits,
    counts: _InventoryCounts,
) -> tuple[NetconfYangSubmodule, ...]:
    result: list[NetconfYangSubmodule] = []
    seen: set[str] = set()
    for submodule in _direct_children(module, "submodule"):
        _count(
            counts,
            "submodules",
            1,
            limit=limits.max_submodules,
            code="NETCONF_YANG_LIBRARY_SUBMODULE_LIMIT",
        )
        name = _identifier(_required_text(submodule, "name", limits), field="submodule.name")
        if name in seen:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                f"Submodule {name!r} is duplicated.",
            )
        seen.add(name)
        locations = _unique_sorted(
            (
                _bounded_text(location, field="location", limits=limits)
                for location in _direct_children(submodule, "location")
            ),
            field="submodule.location",
        )
        _count(
            counts,
            "locations",
            len(locations),
            limit=limits.max_locations,
            code="NETCONF_YANG_LIBRARY_LOCATION_LIMIT",
        )
        result.append(
            NetconfYangSubmodule(
                name=name,
                revision=_optional_revision(submodule, limits, import_only=False),
                locations=locations,
            )
        )
    return tuple(sorted(result, key=lambda item: item.name))


def _parse_module(
    element: ET.Element,
    *,
    conformance: NetconfYangModuleConformance,
    limits: NetconfYangLibraryLimits,
    counts: _InventoryCounts,
) -> NetconfYangModule:
    _count(
        counts,
        "modules",
        1,
        limit=limits.max_modules,
        code="NETCONF_YANG_LIBRARY_MODULE_LIMIT",
    )
    name = _identifier(_required_text(element, "name", limits), field="module.name")
    namespace = _required_text(element, "namespace", limits)
    if any(character.isspace() for character in namespace):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_NAMESPACE_INVALID",
            "YANG module namespaces cannot contain whitespace.",
        )
    locations = _unique_sorted(
        (
            _bounded_text(location, field="location", limits=limits)
            for location in _direct_children(element, "location")
        ),
        field="module.location",
    )
    _count(
        counts,
        "locations",
        len(locations),
        limit=limits.max_locations,
        code="NETCONF_YANG_LIBRARY_LOCATION_LIMIT",
    )

    if conformance is NetconfYangModuleConformance.IMPLEMENTED:
        features = _unique_sorted(
            (
                _identifier(
                    _bounded_text(feature, field="feature", limits=limits),
                    field="module.feature",
                )
                for feature in _direct_children(element, "feature")
            ),
            field="module.feature",
        )
        deviations = _unique_sorted(
            (
                _identifier(
                    _bounded_text(deviation, field="deviation", limits=limits),
                    field="module.deviation",
                )
                for deviation in _direct_children(element, "deviation")
            ),
            field="module.deviation",
        )
    else:
        if _direct_children(element, "feature") or _direct_children(element, "deviation"):
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_FIELD_INVALID",
                "Import-only modules cannot declare features or deviations.",
            )
        features = ()
        deviations = ()
    _count(
        counts,
        "features",
        len(features),
        limit=limits.max_features,
        code="NETCONF_YANG_LIBRARY_FEATURE_LIMIT",
    )
    _count(
        counts,
        "deviations",
        len(deviations),
        limit=limits.max_deviations,
        code="NETCONF_YANG_LIBRARY_DEVIATION_LIMIT",
    )
    return NetconfYangModule(
        name=name,
        revision=_optional_revision(
            element,
            limits,
            import_only=conformance is NetconfYangModuleConformance.IMPORT_ONLY,
        ),
        namespace=namespace,
        conformance=conformance,
        locations=locations,
        submodules=_parse_submodules(element, limits, counts),
        features=features,
        deviations=deviations,
    )


def _validate_deviation_references(modules: list[NetconfYangModule]) -> None:
    implemented = {
        module.name: module
        for module in modules
        if module.conformance is NetconfYangModuleConformance.IMPLEMENTED
    }
    for module in modules:
        missing_deviations = set(module.deviations) - implemented.keys()
        if missing_deviations:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
                "A deviation must reference an implemented module in its module set.",
            )

    states: dict[str, int] = {}
    for module_name in implemented:
        if states.get(module_name) == 2:
            continue
        states[module_name] = 1
        stack = [(module_name, iter(implemented[module_name].deviations))]
        while stack:
            active_name, deviations = stack[-1]
            try:
                deviation = next(deviations)
            except StopIteration:
                states[active_name] = 2
                stack.pop()
                continue
            state = states.get(deviation, 0)
            if state == 1:
                raise NetconfYangLibraryError(
                    "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
                    "Deviation references cannot directly or indirectly refer back to a module.",
                )
            if state == 0:
                states[deviation] = 1
                stack.append((deviation, iter(implemented[deviation].deviations)))


def _validate_module_set_consistency(module_sets: list[NetconfYangModuleSet]) -> None:
    implementations: dict[str, tuple[str | None, str, tuple[str, ...], tuple[str, ...]]] = {}
    for module_set in module_sets:
        for module in module_set.modules:
            if module.conformance is not NetconfYangModuleConformance.IMPLEMENTED:
                continue
            signature = (
                module.revision,
                module.namespace,
                module.features,
                module.deviations,
            )
            previous = implementations.setdefault(module.name, signature)
            if previous != signature:
                raise NetconfYangLibraryError(
                    "NETCONF_YANG_LIBRARY_MODULE_INCONSISTENT",
                    "An implemented module repeated across module sets must keep its "
                    "revision, namespace, features, and deviations.",
                )


def _parse_module_sets(
    library: ET.Element,
    limits: NetconfYangLibraryLimits,
    counts: _InventoryCounts,
) -> tuple[NetconfYangModuleSet, ...]:
    elements = _direct_children(library, "module-set")
    if len(elements) > limits.max_module_sets:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_MODULE_SET_LIMIT",
            "The YANG Library exceeds its configured module-set limit.",
        )
    result: list[NetconfYangModuleSet] = []
    module_set_names: set[str] = set()
    for element in elements:
        name = _required_text(element, "name", limits)
        if name in module_set_names:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                f"Module set {name!r} is duplicated.",
            )
        module_set_names.add(name)
        modules = [
            _parse_module(
                module,
                conformance=NetconfYangModuleConformance.IMPLEMENTED,
                limits=limits,
                counts=counts,
            )
            for module in _direct_children(element, "module")
        ]
        modules.extend(
            _parse_module(
                module,
                conformance=NetconfYangModuleConformance.IMPORT_ONLY,
                limits=limits,
                counts=counts,
            )
            for module in _direct_children(element, "import-only-module")
        )
        implemented_keys: set[str] = set()
        import_only_keys: set[tuple[str, str | None]] = set()
        for module in modules:
            if module.conformance is NetconfYangModuleConformance.IMPLEMENTED:
                if module.name in implemented_keys:
                    raise NetconfYangLibraryError(
                        "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                        f"Implemented module key {module.name!r} is duplicated.",
                    )
                implemented_keys.add(module.name)
            else:
                key = (module.name, module.revision)
                if key in import_only_keys:
                    raise NetconfYangLibraryError(
                        "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                        f"Import-only module key {module.name!r}/{module.revision!r} "
                        "is duplicated.",
                    )
                import_only_keys.add(key)
        _validate_deviation_references(modules)
        result.append(
            NetconfYangModuleSet(
                name=name,
                modules=tuple(
                    sorted(
                        modules,
                        key=lambda item: (
                            item.conformance.value,
                            item.name,
                            item.revision or "",
                            item.namespace,
                        ),
                    )
                ),
            )
        )
    _validate_module_set_consistency(result)
    return tuple(sorted(result, key=lambda item: item.name))


def _parse_schemas(
    library: ET.Element,
    module_sets: tuple[NetconfYangModuleSet, ...],
    limits: NetconfYangLibraryLimits,
) -> tuple[NetconfYangSchema, ...]:
    elements = _direct_children(library, "schema")
    if len(elements) > limits.max_schemas:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_SCHEMA_LIMIT",
            "The YANG Library exceeds its configured schema limit.",
        )
    available = {module_set.name for module_set in module_sets}
    result: list[NetconfYangSchema] = []
    seen: set[str] = set()
    for element in elements:
        name = _required_text(element, "name", limits)
        if name in seen:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                f"Schema {name!r} is duplicated.",
            )
        seen.add(name)
        references = _unique_sorted(
            (
                _bounded_text(module_set, field="schema.module-set", limits=limits)
                for module_set in _direct_children(element, "module-set")
            ),
            field="schema.module-set",
        )
        if set(references) - available:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
                f"Schema {name!r} must reference existing module sets.",
            )
        result.append(NetconfYangSchema(name=name, module_sets=references))
    return tuple(sorted(result, key=lambda item: item.name))


def _parse_datastores(
    library: ET.Element,
    schemas: tuple[NetconfYangSchema, ...],
    limits: NetconfYangLibraryLimits,
) -> tuple[NetconfYangDatastore, ...]:
    elements = _direct_children(library, "datastore")
    if len(elements) > limits.max_datastores:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_DATASTORE_LIMIT",
            "The YANG Library exceeds its configured datastore limit.",
        )
    available = {schema.name for schema in schemas}
    result: list[NetconfYangDatastore] = []
    seen: set[str] = set()
    for element in elements:
        name = _required_text(element, "name", limits)
        schema = _required_text(element, "schema", limits)
        if name in seen:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_KEY_DUPLICATE",
                f"Datastore {name!r} is duplicated.",
            )
        seen.add(name)
        if schema not in available:
            raise NetconfYangLibraryError(
                "NETCONF_YANG_LIBRARY_REFERENCE_INVALID",
                f"Datastore {name!r} references an unknown schema.",
            )
        result.append(NetconfYangDatastore(name=name, schema=schema))
    return tuple(sorted(result, key=lambda item: item.name))


def _inventory_hash_payload(
    *,
    content_id: str,
    module_sets: tuple[NetconfYangModuleSet, ...],
    schemas: tuple[NetconfYangSchema, ...],
    datastores: tuple[NetconfYangDatastore, ...],
    unknown_xml: tuple[NetconfUnknownXml, ...],
) -> bytes:
    payload = {
        "content_id": content_id,
        "datastores": [
            {"name": datastore.name, "schema": datastore.schema} for datastore in datastores
        ],
        "module_sets": [
            {
                "modules": [
                    {
                        "conformance": module.conformance.value,
                        "deviations": list(module.deviations),
                        "features": list(module.features),
                        "locations": list(module.locations),
                        "name": module.name,
                        "namespace": module.namespace,
                        "revision": module.revision,
                        "submodules": [
                            {
                                "locations": list(submodule.locations),
                                "name": submodule.name,
                                "revision": submodule.revision,
                            }
                            for submodule in module.submodules
                        ],
                    }
                    for module in module_set.modules
                ],
                "name": module_set.name,
            }
            for module_set in module_sets
        ],
        "schema_version": "rfc8525",
        "schemas": [
            {"module_sets": list(schema.module_sets), "name": schema.name} for schema in schemas
        ],
        "unknown_xml": [
            {
                "local_name": fragment.local_name,
                "namespace": fragment.namespace,
                "path": list(fragment.path),
                "sha256": fragment.sha256,
            }
            for fragment in unknown_xml
        ],
    }
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def parse_yang_library_reply(
    source: NetconfYangLibrarySource,
    *,
    limits: NetconfYangLibraryLimits | None = None,
) -> NetconfYangLibraryInventory:
    """Parse one bounded RFC 8525 rpc-reply into an immutable inventory."""

    active_limits = limits or NetconfYangLibraryLimits()
    payload = _payload_from_source(source)
    if not payload:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_XML_EMPTY",
            "The YANG Library reply cannot be empty.",
        )
    if len(payload) > active_limits.max_reply_bytes:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_SIZE_LIMIT",
            "The YANG Library reply exceeds its configured byte limit.",
        )
    try:
        decoded = payload.decode("utf-8")
    except UnicodeDecodeError as cause:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_ENCODING_INVALID",
            "The YANG Library reply must be UTF-8.",
        ) from cause
    lowered = decoded.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_DTD_FORBIDDEN",
            "DTD and entity declarations are forbidden in YANG Library replies.",
        )

    raw_scan = _scan_raw_xml(payload, active_limits)
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as cause:  # pragma: no cover - Expat already provides the stable path
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_XML_INVALID",
            "The YANG Library reply is not well-formed XML.",
        ) from cause
    if root.tag != _NETCONF_RPC_REPLY or not (root.get("message-id") or "").strip():
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_RPC_REPLY_REQUIRED",
            "A NETCONF rpc-reply with message-id is required.",
        )
    if any(child.tag == _NETCONF_RPC_ERROR for child in root):
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_RPC_ERROR",
            "A NETCONF rpc-error reply cannot produce a YANG Library inventory.",
        )
    data_elements = [child for child in root if child.tag == _NETCONF_DATA]
    if len(data_elements) != 1:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_DATA_REQUIRED",
            "Exactly one NETCONF data element is required.",
        )
    library_elements = [child for child in data_elements[0] if child.tag == _YANG_LIBRARY]
    if len(library_elements) != 1:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_COUNT_INVALID",
            "Exactly one direct RFC 8525 yang-library container is required.",
        )
    library = library_elements[0]
    if len(raw_scan.library_fragments) != 1:
        raise NetconfYangLibraryError(
            "NETCONF_YANG_LIBRARY_COUNT_INVALID",
            "Exactly one RFC 8525 yang-library container is required.",
        )
    raw_library_xml = raw_scan.library_fragments[0]
    content_element = _one_child(library, "content-id", required=True)
    assert content_element is not None
    content_id = _bounded_text(content_element, field="content-id", limits=active_limits)

    counts = _InventoryCounts()
    module_sets = _parse_module_sets(library, active_limits, counts)
    schemas = _parse_schemas(library, module_sets, active_limits)
    datastores = _parse_datastores(library, schemas, active_limits)
    canonical = _inventory_hash_payload(
        content_id=content_id,
        module_sets=module_sets,
        schemas=schemas,
        datastores=datastores,
        unknown_xml=raw_scan.unknown_xml,
    )
    return NetconfYangLibraryInventory(
        content_id=content_id,
        inventory_hash=hashlib.sha256(canonical).hexdigest(),
        module_sets=module_sets,
        schemas=schemas,
        datastores=datastores,
        unknown_xml=raw_scan.unknown_xml,
        raw_reply_xml=payload,
        raw_reply_sha256=hashlib.sha256(payload).hexdigest(),
        raw_library_xml=raw_library_xml,
        raw_library_sha256=hashlib.sha256(raw_library_xml).hexdigest(),
    )
