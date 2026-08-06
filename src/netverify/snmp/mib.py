"""Exact-hash MIB metadata registry, table indexes, and counter transitions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .codec import SnmpValue, SnmpVarBind, parse_oid


class MibRegistryError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class MibIndexSpec:
    name: str
    syntax: str
    implied: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("MIB index name is required")
        if self.syntax not in {
            "INTEGER",
            "IPV4_ADDRESS",
            "OCTET_STRING",
            "OBJECT_IDENTIFIER",
        }:
            raise ValueError("unsupported MIB index syntax")
        if not isinstance(self.implied, bool):
            raise TypeError("MIB index implied flag must be bool")
        if self.implied and self.syntax not in {"OCTET_STRING", "OBJECT_IDENTIFIER"}:
            raise ValueError("only variable-length MIB indexes can be implied")


@dataclass(frozen=True, slots=True)
class MibSymbol:
    module: str
    revision: str
    name: str
    oid: tuple[int, ...]
    syntax: str
    access: str
    kind: str
    textual_convention: str | None
    indexes: tuple[MibIndexSpec, ...]
    source: str
    license: str
    mib_source_sha256: str
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class MibModule:
    name: str
    revision: str
    source: str
    license: str
    mib_source_sha256: str
    manifest_sha256: str
    symbols: tuple[MibSymbol, ...]


@dataclass(frozen=True, slots=True)
class MibResolution:
    symbol: MibSymbol
    table_indexes: tuple[tuple[str, object], ...]


@dataclass(frozen=True, slots=True)
class CounterObservation:
    width: int
    transition: str
    previous: int | None
    current: int
    delta: int | None

    def to_payload(self) -> dict[str, object]:
        return {
            "width": self.width,
            "transition": self.transition,
            "previous": self.previous,
            "current": self.current,
            "delta": self.delta,
        }


class CounterTracker:
    """Classify monotonic change, wrap, and reset without inventing deltas."""

    def __init__(
        self,
        *,
        high_guard_fraction: float = 0.9,
        low_guard_fraction: float = 0.1,
    ) -> None:
        if not 0 < low_guard_fraction < high_guard_fraction < 1:
            raise ValueError("counter wrap guard fractions are invalid")
        self._high_guard_fraction = high_guard_fraction
        self._low_guard_fraction = low_guard_fraction
        self._last: dict[tuple[str, tuple[int, ...], int], int] = {}

    def observe(
        self,
        scope: str,
        oid: tuple[int, ...],
        value: SnmpValue,
    ) -> CounterObservation | None:
        if not isinstance(scope, str) or not scope:
            raise ValueError("counter scope is required")
        if not isinstance(value, SnmpValue):
            raise TypeError("counter value must be SnmpValue")
        width_by_type = {"COUNTER32": 32, "COUNTER64": 64}
        width = width_by_type.get(value.type_name)
        if width is None:
            return None
        if isinstance(value.value, bool) or not isinstance(value.value, int):
            raise MibRegistryError(
                "MIB_COUNTER_VALUE_INVALID",
                "counter value must be a non-negative integer",
            )
        maximum = (1 << width) - 1
        current = value.value
        if not 0 <= current <= maximum:
            raise MibRegistryError(
                "MIB_COUNTER_VALUE_INVALID",
                "counter value exceeds its declared width",
            )
        key = (scope, parse_oid(oid), width)
        previous = self._last.get(key)
        self._last[key] = current
        if previous is None:
            return CounterObservation(width, "INITIAL", None, current, None)
        if current == previous:
            return CounterObservation(width, "UNCHANGED", previous, current, 0)
        if current > previous:
            return CounterObservation(width, "INCREMENT", previous, current, current - previous)
        if previous >= int(maximum * self._high_guard_fraction) and current <= int(
            maximum * self._low_guard_fraction
        ):
            delta = maximum - previous + 1 + current
            return CounterObservation(width, "WRAP", previous, current, delta)
        return CounterObservation(width, "RESET", previous, current, None)


class MibRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, MibModule] = {}
        self._symbols_by_name: dict[tuple[str, str], MibSymbol] = {}
        self._symbols_by_oid: dict[tuple[int, ...], MibSymbol] = {}

    @property
    def modules(self) -> tuple[MibModule, ...]:
        return tuple(sorted(self._modules.values(), key=lambda module: module.name))

    def import_manifest(
        self,
        raw: bytes,
        *,
        expected_sha256: str,
    ) -> MibModule:
        if not isinstance(raw, bytes) or not raw:
            raise TypeError("MIB manifest must be non-empty bytes")
        _validate_sha256(expected_sha256, label="expected manifest hash")
        actual_hash = hashlib.sha256(raw).hexdigest()
        if actual_hash != expected_sha256:
            raise MibRegistryError(
                "MIB_MANIFEST_HASH_MISMATCH",
                "MIB manifest does not match the approved SHA-256",
            )
        try:
            document = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as cause:
            raise MibRegistryError(
                "MIB_MANIFEST_INVALID",
                "MIB manifest must be UTF-8 JSON",
            ) from cause
        module = _parse_module(document, actual_hash)
        existing = self._modules.get(module.name)
        if existing is not None:
            if (
                existing.revision == module.revision
                and existing.manifest_sha256 == module.manifest_sha256
            ):
                return existing
            raise MibRegistryError(
                "MIB_MODULE_CONFLICT",
                "MIB module/revision conflicts with an imported manifest",
            )
        for symbol in module.symbols:
            if symbol.oid in self._symbols_by_oid:
                raise MibRegistryError(
                    "MIB_OID_CONFLICT",
                    "MIB symbol OID conflicts with an imported symbol",
                )
            if (symbol.module, symbol.name) in self._symbols_by_name:
                raise MibRegistryError(
                    "MIB_SYMBOL_CONFLICT",
                    "MIB symbol name conflicts with an imported symbol",
                )
        self._modules[module.name] = module
        for symbol in module.symbols:
            self._symbols_by_oid[symbol.oid] = symbol
            self._symbols_by_name[(symbol.module, symbol.name)] = symbol
        return module

    def resolve(self, oid: tuple[int, ...] | str) -> MibResolution | None:
        numeric_oid = parse_oid(oid)
        exact = self._symbols_by_oid.get(numeric_oid)
        if exact is not None and exact.kind == "scalar":
            return MibResolution(exact, ())
        candidates = [
            symbol
            for symbol in self._symbols_by_oid.values()
            if symbol.kind == "column"
            and len(numeric_oid) > len(symbol.oid)
            and numeric_oid[: len(symbol.oid)] == symbol.oid
        ]
        if not candidates:
            return None
        symbol = max(candidates, key=lambda candidate: len(candidate.oid))
        suffix = numeric_oid[len(symbol.oid) :]
        indexes = _decode_indexes(suffix, symbol.indexes)
        return MibResolution(symbol, indexes)

    def enrich_varbind(
        self,
        varbind: SnmpVarBind,
        *,
        counter_tracker: CounterTracker | None = None,
        counter_scope: str,
    ) -> dict[str, object]:
        if not isinstance(varbind, SnmpVarBind):
            raise TypeError("varbind must be SnmpVarBind")
        payload = varbind.to_payload()
        resolution = self.resolve(varbind.oid)
        payload["counter"] = (
            observation.to_payload()
            if counter_tracker is not None
            and (
                observation := counter_tracker.observe(
                    counter_scope,
                    varbind.oid,
                    varbind.value,
                )
            )
            is not None
            else None
        )
        if resolution is None:
            payload["textual_convention"] = None
            payload["textual_display"] = None
            payload["table_indexes"] = []
            payload["mib_module"] = None
            payload["mib_source_sha256"] = None
            payload["mib_manifest_sha256"] = None
            payload["mib_source"] = None
            payload["mib_license"] = None
            payload["mib_syntax"] = None
            payload["mib_access"] = None
            payload["mib_type_matches"] = None
            return payload
        symbol = resolution.symbol
        payload["mib_symbol"] = symbol.name
        payload["mib_revision"] = symbol.revision
        payload["mib_module"] = symbol.module
        payload["mib_source_sha256"] = symbol.mib_source_sha256
        payload["mib_manifest_sha256"] = symbol.manifest_sha256
        payload["mib_source"] = symbol.source
        payload["mib_license"] = symbol.license
        payload["mib_syntax"] = symbol.syntax
        payload["mib_access"] = symbol.access
        payload["mib_type_matches"] = symbol.syntax == varbind.value.type_name
        payload["textual_convention"] = symbol.textual_convention
        payload["textual_display"] = _textual_display(
            symbol.textual_convention,
            varbind.value,
        )
        payload["table_indexes"] = [
            {"name": name, "value": value} for name, value in resolution.table_indexes
        ]
        return payload


def _parse_module(document: object, manifest_hash: str) -> MibModule:
    if not isinstance(document, dict) or document.get("schema_version") != "snmp-mib-manifest/v1":
        raise MibRegistryError(
            "MIB_MANIFEST_SCHEMA_UNSUPPORTED",
            "MIB manifest schema is unsupported",
        )
    module_name = _required_text(document, "module")
    revision = _required_text(document, "revision")
    source = _required_text(document, "source")
    license_name = _required_text(document, "license")
    mib_source_sha256 = _required_text(document, "mib_source_sha256")
    _validate_sha256(mib_source_sha256, label="MIB source hash")
    raw_symbols = document.get("symbols")
    if not isinstance(raw_symbols, list) or not raw_symbols:
        raise MibRegistryError("MIB_SYMBOLS_INVALID", "MIB manifest symbols are required")
    symbols: list[MibSymbol] = []
    seen_names: set[str] = set()
    seen_oids: set[tuple[int, ...]] = set()
    for raw_symbol in raw_symbols:
        if not isinstance(raw_symbol, dict):
            raise MibRegistryError("MIB_SYMBOL_INVALID", "MIB symbol must be an object")
        name = _required_text(raw_symbol, "name")
        oid = parse_oid(_required_text(raw_symbol, "oid"))
        if name in seen_names or oid in seen_oids:
            raise MibRegistryError(
                "MIB_SYMBOL_CONFLICT",
                "MIB manifest contains duplicate symbol name or OID",
            )
        seen_names.add(name)
        seen_oids.add(oid)
        syntax = _required_text(raw_symbol, "syntax")
        access = _required_text(raw_symbol, "access")
        kind = _required_text(raw_symbol, "kind")
        if kind not in {"scalar", "column"}:
            raise MibRegistryError("MIB_SYMBOL_KIND_INVALID", "MIB symbol kind is invalid")
        textual_convention = raw_symbol.get("textual_convention")
        if textual_convention is not None and (
            not isinstance(textual_convention, str) or not textual_convention
        ):
            raise MibRegistryError(
                "MIB_TEXTUAL_CONVENTION_INVALID",
                "MIB textual convention must be text or null",
            )
        indexes = _parse_index_specs(raw_symbol.get("indexes", []))
        if (kind == "scalar" and indexes) or (kind == "column" and not indexes):
            raise MibRegistryError(
                "MIB_INDEX_SCHEMA_INVALID",
                "MIB scalar/column index definition is invalid",
            )
        symbols.append(
            MibSymbol(
                module_name,
                revision,
                name,
                oid,
                syntax,
                access,
                kind,
                textual_convention,
                indexes,
                source,
                license_name,
                mib_source_sha256,
                manifest_hash,
            )
        )
    return MibModule(
        module_name,
        revision,
        source,
        license_name,
        mib_source_sha256,
        manifest_hash,
        tuple(symbols),
    )


def _parse_index_specs(value: object) -> tuple[MibIndexSpec, ...]:
    if not isinstance(value, list):
        raise MibRegistryError("MIB_INDEX_SCHEMA_INVALID", "MIB indexes must be a list")
    indexes: list[MibIndexSpec] = []
    for item in value:
        if not isinstance(item, dict):
            raise MibRegistryError("MIB_INDEX_SCHEMA_INVALID", "MIB index must be an object")
        try:
            indexes.append(
                MibIndexSpec(
                    name=_required_text(item, "name"),
                    syntax=_required_text(item, "syntax"),
                    implied=item.get("implied", False),
                )
            )
        except (TypeError, ValueError) as cause:
            raise MibRegistryError(
                "MIB_INDEX_SCHEMA_INVALID",
                "MIB index definition is invalid",
            ) from cause
    if len({index.name for index in indexes}) != len(indexes):
        raise MibRegistryError("MIB_INDEX_SCHEMA_INVALID", "MIB index names must be unique")
    return tuple(indexes)


def _decode_indexes(
    suffix: tuple[int, ...],
    specs: tuple[MibIndexSpec, ...],
) -> tuple[tuple[str, object], ...]:
    cursor = 0
    decoded: list[tuple[str, object]] = []
    for position, spec in enumerate(specs):
        remaining_specs = len(specs) - position - 1
        if spec.syntax == "INTEGER":
            if cursor >= len(suffix):
                raise MibRegistryError("MIB_INDEX_TRUNCATED", "integer table index is missing")
            value: object = suffix[cursor]
            cursor += 1
        elif spec.syntax == "IPV4_ADDRESS":
            if len(suffix) - cursor < 4:
                raise MibRegistryError("MIB_INDEX_TRUNCATED", "IPv4 table index is truncated")
            octets = suffix[cursor : cursor + 4]
            if any(octet > 255 for octet in octets):
                raise MibRegistryError("MIB_INDEX_INVALID", "IPv4 table index is invalid")
            value = ".".join(str(octet) for octet in octets)
            cursor += 4
        else:
            if spec.implied:
                if remaining_specs:
                    raise MibRegistryError(
                        "MIB_INDEX_SCHEMA_INVALID",
                        "implied index must be the final table index",
                    )
                length = len(suffix) - cursor
            else:
                if cursor >= len(suffix):
                    raise MibRegistryError(
                        "MIB_INDEX_TRUNCATED",
                        "variable table index length is missing",
                    )
                length = suffix[cursor]
                cursor += 1
            if len(suffix) - cursor < length:
                raise MibRegistryError(
                    "MIB_INDEX_TRUNCATED",
                    "variable table index is truncated",
                )
            arcs = suffix[cursor : cursor + length]
            cursor += length
            if spec.syntax == "OCTET_STRING":
                if any(arc > 255 for arc in arcs):
                    raise MibRegistryError(
                        "MIB_INDEX_INVALID",
                        "octet-string table index is invalid",
                    )
                value = bytes(arcs).decode("utf-8", errors="replace")
            else:
                value = ".".join(str(arc) for arc in arcs)
        decoded.append((spec.name, value))
    if cursor != len(suffix):
        raise MibRegistryError("MIB_INDEX_TRAILING_ARCS", "table index has trailing arcs")
    return tuple(decoded)


def _textual_display(convention: str | None, value: SnmpValue) -> str | None:
    if convention is None:
        return None
    if convention == "DisplayString":
        return value.raw.decode("utf-8", errors="replace")
    if convention == "TruthValue":
        return {1: "true", 2: "false"}.get(value.value, f"unknown({value.display})")
    if convention == "RowStatus":
        return {
            1: "active",
            2: "notInService",
            3: "notReady",
            4: "createAndGo",
            5: "createAndWait",
            6: "destroy",
        }.get(value.value, f"unknown({value.display})")
    return value.display


def _required_text(document: dict[str, object], field: str) -> str:
    value = document.get(field)
    if not isinstance(value, str) or not value.strip():
        raise MibRegistryError("MIB_MANIFEST_INVALID", f"MIB manifest {field} is required")
    return value


def _validate_sha256(value: str, *, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be lowercase SHA-256")
