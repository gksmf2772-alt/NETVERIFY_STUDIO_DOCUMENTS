"""Approved exact MIB import for deterministic SNMP mock-agent fixtures."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .codec import SnmpValue, parse_oid
from .mib import MibIndexSpec, MibModule, MibRegistry, MibRegistryError, MibSymbol

SNMP_AGENT_MIB_IMPORT_RESULT_KEY = "snmp.agent.mib-import"
_MAX_IMPORT_BYTES = 4 * 1024 * 1024
_MAX_INSTANCES = 10_000


class SnmpAgentMibImportError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpMibImportApproval:
    approval_id: str
    module: str
    revision: str
    manifest_sha256: str
    mib_source_sha256: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        for label, value in (
            ("approval_id", self.approval_id),
            ("module", self.module),
            ("revision", self.revision),
        ):
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"SNMP MIB import {label} is required")
        _validate_sha256(self.manifest_sha256, "manifest_sha256")
        _validate_sha256(self.mib_source_sha256, "mib_source_sha256")
        for label, value in (
            ("issued_at_ns", self.issued_at_ns),
            ("expires_at_ns", self.expires_at_ns),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"SNMP MIB import {label} must be non-negative")
        if self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("SNMP MIB import approval expiry must follow issue time")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("SNMP MIB import approval signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "approval_id": self.approval_id,
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "manifest_sha256": self.manifest_sha256,
                "mib_source_sha256": self.mib_source_sha256,
                "module": self.module,
                "revision": self.revision,
            }
        )


@dataclass(frozen=True, slots=True)
class SnmpAgentMibValue:
    symbol: str
    value: SnmpValue
    indexes: tuple[tuple[str, object], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.symbol, str) or not self.symbol.strip():
            raise ValueError("SNMP agent MIB instance symbol is required")
        if not isinstance(self.value, SnmpValue):
            raise TypeError("SNMP agent MIB instance value must be SnmpValue")
        if not isinstance(self.indexes, tuple) or any(
            not isinstance(item, tuple) or len(item) != 2 for item in self.indexes
        ):
            raise TypeError("SNMP agent MIB indexes must be name/value pairs")
        if any(
            not isinstance(name, str) or not name or name != name.strip()
            for name, _ in self.indexes
        ):
            raise ValueError("SNMP agent MIB index names are invalid")


@dataclass(frozen=True, slots=True)
class ImportedSnmpAgentMibValue:
    module: str
    revision: str
    symbol: str
    oid: tuple[int, ...]
    syntax: str
    access: str
    indexes: tuple[tuple[str, object], ...]
    value: SnmpValue

    def to_payload(self) -> dict[str, object]:
        return {
            "access": self.access,
            "indexes": [
                {"name": name, "value": _json_index_value(value)} for name, value in self.indexes
            ],
            "module": self.module,
            "oid": ".".join(str(arc) for arc in self.oid),
            "revision": self.revision,
            "symbol": self.symbol,
            "syntax": self.syntax,
            "value": self.value.to_payload(),
        }


@dataclass(frozen=True, slots=True)
class SnmpAgentMibImportResult:
    result_key: str
    approval_id: str
    module: str
    revision: str
    source: str
    license: str
    manifest_sha256: str
    mib_source_sha256: str
    fixture_sha256: str
    import_sha256: str
    instances: tuple[ImportedSnmpAgentMibValue, ...]

    def agent_entries(self) -> dict[tuple[int, ...], SnmpValue]:
        return {instance.oid: instance.value for instance in self.instances}

    @property
    def writable_oids(self) -> tuple[tuple[int, ...], ...]:
        return tuple(
            instance.oid
            for instance in self.instances
            if instance.access in {"read-create", "read-write"}
        )

    def provenance_payload(self) -> dict[str, object]:
        return {
            "approval_id": self.approval_id,
            "fixture_sha256": self.fixture_sha256,
            "import_sha256": self.import_sha256,
            "license": self.license,
            "manifest_sha256": self.manifest_sha256,
            "mib_source_sha256": self.mib_source_sha256,
            "module": self.module,
            "result_key": self.result_key,
            "revision": self.revision,
            "source": self.source,
        }


def sign_mib_import_approval(
    *,
    approval_id: str,
    module: str,
    revision: str,
    manifest_sha256: str,
    mib_source_sha256: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> SnmpMibImportApproval:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("SNMP MIB import signer must be Ed25519PrivateKey")
    unsigned = SnmpMibImportApproval(
        approval_id=approval_id,
        module=module,
        revision=revision,
        manifest_sha256=manifest_sha256,
        mib_source_sha256=mib_source_sha256,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        signature=b"\0" * 64,
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


class SnmpAgentMibImporter:
    """Atomically import approved MIB metadata and concrete agent instances."""

    def __init__(self, registry: MibRegistry | None = None) -> None:
        if registry is not None and not isinstance(registry, MibRegistry):
            raise TypeError("SNMP agent MIB importer requires MibRegistry")
        self.registry = registry or MibRegistry()
        self._results: dict[str, SnmpAgentMibImportResult] = {}
        self._symbol_owners: dict[str, str] = {}
        for module in self.registry.modules:
            for symbol in module.symbols:
                owner = self._symbol_owners.setdefault(symbol.name, module.name)
                if owner != module.name:
                    raise SnmpAgentMibImportError(
                        "SNMP_MIB_IMPORT_SYMBOL_CONFLICT",
                        "existing MIB registry contains ambiguous symbols",
                    )
        self._instance_oids: set[tuple[int, ...]] = set()

    def import_module(
        self,
        manifest_raw: bytes,
        mib_source_raw: bytes,
        instances: tuple[SnmpAgentMibValue, ...],
        *,
        approval: SnmpMibImportApproval,
        approval_public_key: Ed25519PublicKey,
        now_ns: int,
    ) -> SnmpAgentMibImportResult:
        _validate_inputs(
            manifest_raw,
            mib_source_raw,
            instances,
            approval,
            approval_public_key,
            now_ns,
        )
        _validate_approval(approval, approval_public_key, now_ns)
        manifest_hash = hashlib.sha256(manifest_raw).hexdigest()
        source_hash = hashlib.sha256(mib_source_raw).hexdigest()
        if manifest_hash != approval.manifest_sha256:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_MANIFEST_HASH_MISMATCH",
                "MIB manifest does not match the approved hash",
            )
        if source_hash != approval.mib_source_sha256:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_SOURCE_HASH_MISMATCH",
                "MIB source does not match the approved hash",
            )
        temporary_registry = MibRegistry()
        try:
            module = temporary_registry.import_manifest(
                manifest_raw,
                expected_sha256=approval.manifest_sha256,
            )
        except MibRegistryError as cause:
            raise SnmpAgentMibImportError(cause.code, str(cause)) from cause
        if module.mib_source_sha256 != source_hash:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_SOURCE_HASH_MISMATCH",
                "MIB manifest source hash does not match the supplied source",
            )
        if (module.name, module.revision) != (approval.module, approval.revision):
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_IDENTITY_MISMATCH",
                "MIB module or revision does not match the approval",
            )
        imported_instances = _build_instances(module, instances)
        fixture_sha256 = hashlib.sha256(
            _canonical_json([item.to_payload() for item in imported_instances])
        ).hexdigest()
        import_sha256 = hashlib.sha256(
            _canonical_json(
                {
                    "approval_id": approval.approval_id,
                    "fixture_sha256": fixture_sha256,
                    "manifest_sha256": manifest_hash,
                    "mib_source_sha256": source_hash,
                    "module": module.name,
                    "revision": module.revision,
                }
            )
        ).hexdigest()
        result = SnmpAgentMibImportResult(
            result_key=SNMP_AGENT_MIB_IMPORT_RESULT_KEY,
            approval_id=approval.approval_id,
            module=module.name,
            revision=module.revision,
            source=module.source,
            license=module.license,
            manifest_sha256=manifest_hash,
            mib_source_sha256=source_hash,
            fixture_sha256=fixture_sha256,
            import_sha256=import_sha256,
            instances=imported_instances,
        )
        existing = self._results.get(module.name)
        if existing is not None:
            if existing.import_sha256 == result.import_sha256:
                return existing
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_MODULE_CONFLICT",
                "MIB module/revision or fixture conflicts with an existing import",
            )
        for symbol in module.symbols:
            owner = self._symbol_owners.get(symbol.name)
            if owner is not None and owner != module.name:
                raise SnmpAgentMibImportError(
                    "SNMP_MIB_IMPORT_SYMBOL_CONFLICT",
                    "MIB symbol conflicts with another imported module",
                )
        if any(instance.oid in self._instance_oids for instance in imported_instances):
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_OID_CONFLICT",
                "MIB instance OID conflicts with an existing import",
            )
        try:
            self.registry.import_manifest(
                manifest_raw,
                expected_sha256=approval.manifest_sha256,
            )
        except MibRegistryError as cause:
            raise SnmpAgentMibImportError(cause.code, str(cause)) from cause
        self._results[module.name] = result
        self._instance_oids.update(instance.oid for instance in imported_instances)
        self._symbol_owners.update({symbol.name: module.name for symbol in module.symbols})
        return result


def _validate_inputs(
    manifest_raw: bytes,
    mib_source_raw: bytes,
    instances: tuple[SnmpAgentMibValue, ...],
    approval: SnmpMibImportApproval,
    public_key: Ed25519PublicKey,
    now_ns: int,
) -> None:
    for label, value in (("manifest", manifest_raw), ("source", mib_source_raw)):
        if not isinstance(value, bytes) or not value or len(value) > _MAX_IMPORT_BYTES:
            raise ValueError(f"SNMP MIB {label} must be bounded non-empty bytes")
    if (
        not isinstance(instances, tuple)
        or not instances
        or len(instances) > _MAX_INSTANCES
        or any(not isinstance(item, SnmpAgentMibValue) for item in instances)
    ):
        raise ValueError("SNMP agent MIB import requires bounded typed instances")
    if not isinstance(approval, SnmpMibImportApproval) or not isinstance(
        public_key, Ed25519PublicKey
    ):
        raise TypeError("SNMP MIB import approval and public key are required")
    if isinstance(now_ns, bool) or not isinstance(now_ns, int) or now_ns < 0:
        raise ValueError("SNMP MIB import now_ns must be non-negative")


def _validate_approval(
    approval: SnmpMibImportApproval,
    public_key: Ed25519PublicKey,
    now_ns: int,
) -> None:
    if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_APPROVAL_EXPIRED",
            "SNMP MIB import approval is not currently valid",
        )
    try:
        public_key.verify(approval.signature, approval.canonical_bytes())
    except InvalidSignature as cause:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_APPROVAL_INVALID",
            "SNMP MIB import approval signature did not verify",
        ) from cause


def _build_instances(
    module: MibModule,
    values: tuple[SnmpAgentMibValue, ...],
) -> tuple[ImportedSnmpAgentMibValue, ...]:
    symbols = {symbol.name: symbol for symbol in module.symbols}
    imported: list[ImportedSnmpAgentMibValue] = []
    seen_oids: set[tuple[int, ...]] = set()
    for item in values:
        symbol = symbols.get(item.symbol)
        if symbol is None:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_SYMBOL_UNKNOWN",
                "SNMP agent fixture references an unknown MIB symbol",
            )
        _validate_value_type(symbol, item.value)
        oid = symbol.oid + _encode_indexes(symbol, item.indexes)
        if oid in seen_oids:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_OID_CONFLICT",
                "SNMP agent fixture contains a duplicate instance OID",
            )
        seen_oids.add(oid)
        imported.append(
            ImportedSnmpAgentMibValue(
                module=module.name,
                revision=module.revision,
                symbol=symbol.name,
                oid=oid,
                syntax=symbol.syntax,
                access=symbol.access,
                indexes=item.indexes,
                value=item.value,
            )
        )
    return tuple(sorted(imported, key=lambda item: item.oid))


def _validate_value_type(symbol: MibSymbol, value: SnmpValue) -> None:
    expected = {
        "COUNTER32": ("COUNTER32", 0x41),
        "COUNTER64": ("COUNTER64", 0x46),
        "GAUGE32": ("GAUGE32", 0x42),
        "INTEGER": ("INTEGER", 0x02),
        "IP_ADDRESS": ("IP_ADDRESS", 0x40),
        "OBJECT_IDENTIFIER": ("OBJECT_IDENTIFIER", 0x06),
        "OCTET_STRING": ("OCTET_STRING", 0x04),
        "TIME_TICKS": ("TIME_TICKS", 0x43),
    }.get(symbol.syntax)
    if expected is None:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_SYNTAX_UNSUPPORTED",
            "MIB symbol syntax is unsupported by the mock agent",
        )
    if (value.type_name, value.tag) != expected or value.exception is not None:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_TYPE_MISMATCH",
            "SNMP agent fixture value does not match the MIB syntax",
        )
    if symbol.access not in {"read-create", "read-only", "read-write"}:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_ACCESS_UNSUPPORTED",
            "MIB symbol access is unsupported by the mock agent",
        )


def _encode_indexes(
    symbol: MibSymbol,
    values: tuple[tuple[str, object], ...],
) -> tuple[int, ...]:
    if symbol.kind == "scalar":
        if values:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID",
                "scalar MIB instances cannot have table indexes",
            )
        return ()
    expected_names = tuple(spec.name for spec in symbol.indexes)
    if tuple(name for name, _ in values) != expected_names:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_INDEX_INVALID",
            "table index names or order do not match the MIB",
        )
    arcs: list[int] = []
    for position, (spec, (_, value)) in enumerate(zip(symbol.indexes, values, strict=False)):
        arcs.extend(_encode_index(spec, value, final=position == len(values) - 1))
    return tuple(arcs)


def _encode_index(spec: MibIndexSpec, value: object, *, final: bool) -> tuple[int, ...]:
    if spec.implied and not final:
        raise SnmpAgentMibImportError(
            "SNMP_MIB_IMPORT_INDEX_INVALID",
            "implied MIB index must be final",
        )
    if spec.syntax == "INTEGER":
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**31:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "integer MIB index is invalid"
            )
        return (value,)
    if spec.syntax == "IPV4_ADDRESS":
        try:
            return tuple(ipaddress.IPv4Address(value).packed)  # type: ignore[arg-type]
        except (ValueError, TypeError):
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "IPv4 MIB index is invalid"
            ) from None
    if spec.syntax == "OCTET_STRING":
        if isinstance(value, str):
            encoded = value.encode("utf-8")
        elif isinstance(value, bytes):
            encoded = value
        else:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "octet MIB index is invalid"
            )
        if len(encoded) > 255:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "octet MIB index is too long"
            )
        content = tuple(encoded)
    else:
        try:
            content = parse_oid(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "OID MIB index is invalid"
            ) from None
        if len(content) > 255:
            raise SnmpAgentMibImportError(
                "SNMP_MIB_IMPORT_INDEX_INVALID", "OID MIB index is too long"
            )
    return content if spec.implied else (len(content), *content)


def _json_index_value(value: object) -> object:
    return value.hex() if isinstance(value, bytes) else value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _validate_sha256(value: str, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"SNMP MIB import {label} must be lowercase SHA-256")
