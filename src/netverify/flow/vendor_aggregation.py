"""Opt-in framework for approved vendor-private Flow aggregation packs.

No vendor format is enabled by this module.  A format-specific requirement,
fixture, independent interop receipt, owner signature, and trusted signing key
must all be present before private fields can be decoded or aggregated.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .ipfix import IpfixDataRecord, IpfixDataSet
from .nokia_cflowd_v8 import (
    NokiaCflowdV8AggregationScheme,
    NokiaCflowdV8Packet,
)
from .v9 import NetFlowV9DataRecord, NetFlowV9DataSet


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _is_hash(value: str) -> bool:
    return len(value) == 64 and set(value) <= set("0123456789abcdef")


class VendorFlowProtocol(str, Enum):
    IPFIX = "IPFIX"
    NETFLOW_V8 = "NETFLOW_V8"
    NETFLOW_V9 = "NETFLOW_V9"


class VendorFieldType(str, Enum):
    UNSIGNED = "UNSIGNED"
    SIGNED = "SIGNED"
    BOOLEAN = "BOOLEAN"
    IPV4 = "IPV4"
    IPV6 = "IPV6"
    UTF8 = "UTF8"
    BYTES = "BYTES"


class VendorAggregationOperation(str, Enum):
    COUNT = "COUNT"
    SUM = "SUM"
    MIN = "MIN"
    MAX = "MAX"


class VendorPackStatus(str, Enum):
    UNSUPPORTED = "UNSUPPORTED"
    APPROVED_LOCAL = "APPROVED_LOCAL"


@dataclass(frozen=True, slots=True)
class VendorFieldDefinition:
    element_id: int
    name: str
    wire_type: VendorFieldType
    allowed_lengths: tuple[int, ...]

    def __post_init__(self) -> None:
        if isinstance(self.element_id, bool) or not 0 <= self.element_id <= 32_767:
            raise ValueError("vendor element_id must be from 0 through 32767")
        if not self.name.strip() or not self.name.replace("_", "").isalnum():
            raise ValueError("vendor field name must be a stable identifier")
        if not isinstance(self.wire_type, VendorFieldType):
            raise TypeError("wire_type must be VendorFieldType")
        if not self.allowed_lengths or any(
            isinstance(length, bool) or not 1 <= length <= 65_535 for length in self.allowed_lengths
        ):
            raise ValueError("vendor field lengths must be bounded and positive")
        if tuple(sorted(set(self.allowed_lengths))) != self.allowed_lengths:
            raise ValueError("vendor field lengths must be unique and sorted")
        fixed = {
            VendorFieldType.BOOLEAN: (1,),
            VendorFieldType.IPV4: (4,),
            VendorFieldType.IPV6: (16,),
        }
        if self.wire_type in fixed and self.allowed_lengths != fixed[self.wire_type]:
            raise ValueError("vendor field type has an exact wire length")


@dataclass(frozen=True, slots=True)
class VendorAggregationMetric:
    output_name: str
    operation: VendorAggregationOperation
    field_name: str | None = None

    def __post_init__(self) -> None:
        if not self.output_name.strip() or not self.output_name.replace("_", "").isalnum():
            raise ValueError("aggregation output name must be a stable identifier")
        if self.operation is VendorAggregationOperation.COUNT:
            if self.field_name is not None:
                raise ValueError("COUNT does not accept a field name")
        elif not self.field_name or not self.field_name.strip():
            raise ValueError("numeric aggregation requires a field name")


@dataclass(frozen=True, slots=True)
class VendorAggregationDefinition:
    aggregation_id: str
    group_by: tuple[str, ...]
    metrics: tuple[VendorAggregationMetric, ...]

    def __post_init__(self) -> None:
        if not self.aggregation_id.strip() or not self.group_by or not self.metrics:
            raise ValueError("aggregation id, group fields, and metrics are required")
        if len(set(self.group_by)) != len(self.group_by):
            raise ValueError("aggregation group fields must be unique")
        outputs = [metric.output_name for metric in self.metrics]
        if len(set(outputs)) != len(outputs):
            raise ValueError("aggregation metric outputs must be unique")


@dataclass(frozen=True, slots=True)
class VendorFlowPack:
    schema_version: str
    vendor_id: str
    format_id: str
    format_version: str
    protocol: VendorFlowProtocol
    enterprise_number: int | None
    format_requirement_id: str
    format_acceptance_id: str
    format_spec_hash: str
    decoder_fixture_hash: str
    independent_interop_receipt_hash: str
    fields: tuple[VendorFieldDefinition, ...]
    aggregations: tuple[VendorAggregationDefinition, ...]
    owner: str
    signing_key_id: str
    approved_at: datetime
    expires_at: datetime
    signature_b64: str = ""

    def __post_init__(self) -> None:
        if self.schema_version != "netverify-vendor-flow-pack/v1":
            raise ValueError("unsupported vendor Flow pack schema")
        required = (
            self.vendor_id,
            self.format_id,
            self.format_version,
            self.owner,
            self.signing_key_id,
        )
        if any(not value.strip() for value in required):
            raise ValueError("vendor pack identity, owner, and signing key are required")
        if not isinstance(self.protocol, VendorFlowProtocol):
            raise TypeError("vendor pack protocol is invalid")
        if self.protocol is VendorFlowProtocol.IPFIX:
            if (
                isinstance(self.enterprise_number, bool)
                or not isinstance(self.enterprise_number, int)
                or not 1 <= self.enterprise_number <= 0xFFFFFFFF
            ):
                raise ValueError("IPFIX vendor packs require a non-zero PEN")
        elif self.enterprise_number is not None:
            raise ValueError("NetFlow vendor packs do not carry an IPFIX PEN")
        if (
            not self.format_requirement_id.startswith("FR-FLO-")
            or self.format_requirement_id == "FR-FLO-016"
            or not self.format_acceptance_id.startswith("AC-FLOW-")
            or self.format_acceptance_id == "AC-FLOW-005"
        ):
            raise ValueError("a newly approved format-specific FR and AC are required")
        hashes = (
            self.format_spec_hash,
            self.decoder_fixture_hash,
            self.independent_interop_receipt_hash,
        )
        if not all(_is_hash(value) for value in hashes):
            raise ValueError("vendor format spec, fixture, and interop hashes are required")
        if not self.fields or not self.aggregations:
            raise ValueError("vendor pack requires fields and aggregations")
        field_ids = [field.element_id for field in self.fields]
        field_names = [field.name for field in self.fields]
        if len(set(field_ids)) != len(field_ids) or len(set(field_names)) != len(field_names):
            raise ValueError("vendor field ids and names must be unique")
        names = set(field_names)
        aggregation_ids = [item.aggregation_id for item in self.aggregations]
        if len(set(aggregation_ids)) != len(aggregation_ids):
            raise ValueError("vendor aggregation ids must be unique")
        for aggregation in self.aggregations:
            referenced = set(aggregation.group_by)
            referenced.update(
                metric.field_name for metric in aggregation.metrics if metric.field_name is not None
            )
            if not referenced <= names:
                raise ValueError("vendor aggregation references an unknown field")
        if (
            self.approved_at.tzinfo is None
            or self.approved_at.utcoffset() is None
            or self.expires_at.tzinfo is None
            or self.expires_at.utcoffset() is None
            or self.expires_at <= self.approved_at
        ):
            raise ValueError("vendor approval times must be aware and increasing")

    def unsigned_payload(self) -> dict[str, object]:
        value = asdict(self)
        value.pop("signature_b64")
        value["protocol"] = self.protocol.value
        value["approved_at"] = self.approved_at.isoformat()
        value["expires_at"] = self.expires_at.isoformat()
        for field, encoded in zip(self.fields, value["fields"], strict=True):  # type: ignore[arg-type]
            encoded["wire_type"] = field.wire_type.value
        for aggregation, encoded in zip(self.aggregations, value["aggregations"], strict=True):  # type: ignore[arg-type]
            for metric, metric_encoded in zip(aggregation.metrics, encoded["metrics"], strict=True):
                metric_encoded["operation"] = metric.operation.value
        return value

    @property
    def pack_hash(self) -> str:
        return _sha256(self.unsigned_payload())


@dataclass(frozen=True, slots=True)
class ApprovedVendorFlowPack:
    pack: VendorFlowPack
    status: VendorPackStatus
    pack_hash: str


class VendorFlowPackError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def sign_vendor_flow_pack(
    pack: VendorFlowPack,
    private_key: Ed25519PrivateKey,
) -> VendorFlowPack:
    """Return a pack signed over its canonical format/evidence bindings."""

    signature = private_key.sign(_canonical(pack.unsigned_payload()))
    return replace(pack, signature_b64=base64.b64encode(signature).decode("ascii"))


def approve_vendor_flow_pack(
    pack: VendorFlowPack,
    *,
    trusted_signing_keys: Mapping[str, Ed25519PublicKey],
    now: datetime,
) -> ApprovedVendorFlowPack:
    """Fail closed unless owner signature and format evidence are current."""

    if now.tzinfo is None or now.utcoffset() is None:
        raise VendorFlowPackError("VENDOR_FLOW_CLOCK_INVALID", "approval time must be aware")
    if pack.approved_at > now or pack.expires_at <= now:
        raise VendorFlowPackError(
            "VENDOR_FLOW_PACK_EXPIRED", "vendor pack authority is not current"
        )
    public_key = trusted_signing_keys.get(pack.signing_key_id)
    if public_key is None:
        raise VendorFlowPackError(
            "VENDOR_FLOW_SIGNER_UNTRUSTED", "vendor pack signer is not trusted"
        )
    try:
        signature = base64.b64decode(pack.signature_b64, validate=True)
        public_key.verify(signature, _canonical(pack.unsigned_payload()))
    except (ValueError, InvalidSignature) as exc:
        raise VendorFlowPackError(
            "VENDOR_FLOW_SIGNATURE_INVALID", "vendor pack signature is invalid"
        ) from exc
    return ApprovedVendorFlowPack(pack, VendorPackStatus.APPROVED_LOCAL, pack.pack_hash)


@dataclass(frozen=True, slots=True)
class VendorRawField:
    element_id: int
    raw: bytes

    def __post_init__(self) -> None:
        if isinstance(self.element_id, bool) or not 0 <= self.element_id <= 32_767:
            raise ValueError("vendor raw field id is invalid")
        if not isinstance(self.raw, bytes) or not self.raw:
            raise ValueError("vendor raw field bytes are required")


@dataclass(frozen=True, slots=True)
class VendorRawRecord:
    protocol: VendorFlowProtocol
    enterprise_number: int | None
    exporter_key: str
    template_hash: str
    source_message_hash: str
    record_index: int
    fields: tuple[VendorRawField, ...]
    raw_record_hash: str

    def __post_init__(self) -> None:
        if not self.exporter_key.strip() or not self.fields:
            raise ValueError("vendor record exporter and fields are required")
        if not all(
            _is_hash(value)
            for value in (self.template_hash, self.source_message_hash, self.raw_record_hash)
        ):
            raise ValueError("vendor record provenance hashes are invalid")


@dataclass(frozen=True, slots=True)
class VendorUnsupportedRecord:
    status: VendorPackStatus
    protocol: VendorFlowProtocol
    enterprise_number: int | None
    numeric_element_ids: tuple[int, ...]
    raw_fields: tuple[bytes, ...]
    raw_record_hash: str


def preserve_unsupported_vendor_record(record: VendorRawRecord) -> VendorUnsupportedRecord:
    """Preserve numeric/raw data without interpreting an unapproved format."""

    return VendorUnsupportedRecord(
        VendorPackStatus.UNSUPPORTED,
        record.protocol,
        record.enterprise_number,
        tuple(field.element_id for field in record.fields),
        tuple(field.raw for field in record.fields),
        record.raw_record_hash,
    )


@dataclass(frozen=True, slots=True)
class VendorDecodedField:
    name: str
    value: int | bool | str | bytes
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class VendorDecodedRecord:
    exporter_key: str
    values: tuple[VendorDecodedField, ...]
    template_hash: str
    source_message_hash: str
    raw_record_hash: str

    def value_map(self) -> dict[str, int | bool | str | bytes]:
        return {field.name: field.value for field in self.values}


@dataclass(frozen=True, slots=True)
class VendorAggregationLimits:
    max_records: int = 100_000
    max_groups: int = 10_000
    max_raw_field_bytes: int = 65_535

    def __post_init__(self) -> None:
        values = (self.max_records, self.max_groups, self.max_raw_field_bytes)
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in values
        ):
            raise ValueError("vendor aggregation limits must be positive integers")


@dataclass(frozen=True, slots=True)
class VendorAggregationGroup:
    group_values: tuple[tuple[str, int | bool | str], ...]
    metrics: tuple[tuple[str, int], ...]
    included_record_count: int
    raw_record_hashes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VendorAggregationResult:
    vendor_id: str
    format_id: str
    aggregation_id: str
    pack_hash: str
    format_spec_hash: str
    fixture_hash: str
    interop_receipt_hash: str
    input_record_count: int
    included_record_count: int
    excluded_record_count: int
    exclusion_reasons: tuple[tuple[str, int], ...]
    groups: tuple[VendorAggregationGroup, ...]
    result_hash: str


class VendorFlowAggregationEngine:
    """Decode and aggregate only records matching one approved vendor pack."""

    def __init__(self, limits: VendorAggregationLimits | None = None) -> None:
        self._limits = limits or VendorAggregationLimits()

    def decode(
        self,
        approved: ApprovedVendorFlowPack,
        record: VendorRawRecord,
    ) -> VendorDecodedRecord:
        pack = approved.pack
        if approved.status is not VendorPackStatus.APPROVED_LOCAL:
            raise VendorFlowPackError(
                "VENDOR_FLOW_PACK_NOT_APPROVED", "vendor pack is not approved"
            )
        if (
            record.protocol is not pack.protocol
            or record.enterprise_number != pack.enterprise_number
        ):
            raise VendorFlowPackError(
                "VENDOR_FLOW_FORMAT_MISMATCH", "record does not match the approved format"
            )
        definitions = {field.element_id: field for field in pack.fields}
        decoded: list[VendorDecodedField] = []
        seen: set[int] = set()
        for field in record.fields:
            definition = definitions.get(field.element_id)
            if definition is None:
                continue
            if field.element_id in seen:
                raise VendorFlowPackError(
                    "VENDOR_FLOW_FIELD_DUPLICATE", "record repeats a vendor field"
                )
            seen.add(field.element_id)
            if (
                len(field.raw) > self._limits.max_raw_field_bytes
                or len(field.raw) not in definition.allowed_lengths
            ):
                raise VendorFlowPackError(
                    "VENDOR_FLOW_FIELD_LENGTH_INVALID", "vendor field length is not approved"
                )
            decoded.append(
                VendorDecodedField(
                    definition.name,
                    self._decode_value(definition, field.raw),
                    hashlib.sha256(field.raw).hexdigest(),
                )
            )
        return VendorDecodedRecord(
            record.exporter_key,
            tuple(sorted(decoded, key=lambda item: item.name)),
            record.template_hash,
            record.source_message_hash,
            record.raw_record_hash,
        )

    def aggregate(
        self,
        approved: ApprovedVendorFlowPack,
        records: Sequence[VendorRawRecord],
        *,
        aggregation_id: str,
    ) -> VendorAggregationResult:
        if len(records) > self._limits.max_records:
            raise VendorFlowPackError("VENDOR_FLOW_RECORD_LIMIT", "vendor record limit exceeded")
        definition = next(
            (item for item in approved.pack.aggregations if item.aggregation_id == aggregation_id),
            None,
        )
        if definition is None:
            raise VendorFlowPackError(
                "VENDOR_FLOW_AGGREGATION_UNKNOWN", "aggregation id is not approved"
            )
        groups: dict[bytes, dict[str, object]] = {}
        reasons: dict[str, int] = {}
        included = 0
        for raw_record in records:
            try:
                values = self.decode(approved, raw_record).value_map()
                group_values = tuple(
                    (name, self._group_value(values[name])) for name in definition.group_by
                )
                numeric = {
                    metric.output_name: self._metric_input(metric, values)
                    for metric in definition.metrics
                }
            except (KeyError, VendorFlowPackError, TypeError, ValueError):
                reasons["REQUIRED_FIELD_INVALID_OR_MISSING"] = (
                    reasons.get("REQUIRED_FIELD_INVALID_OR_MISSING", 0) + 1
                )
                continue
            key = _canonical(group_values)
            state = groups.get(key)
            if state is None:
                if len(groups) >= self._limits.max_groups:
                    raise VendorFlowPackError(
                        "VENDOR_FLOW_GROUP_LIMIT", "vendor aggregation group limit exceeded"
                    )
                state = {
                    "group_values": group_values,
                    "metrics": {},
                    "count": 0,
                    "hashes": [],
                }
                groups[key] = state
            metrics = state["metrics"]
            assert isinstance(metrics, dict)
            for metric in definition.metrics:
                value = numeric[metric.output_name]
                current = metrics.get(metric.output_name)
                if metric.operation in {
                    VendorAggregationOperation.COUNT,
                    VendorAggregationOperation.SUM,
                }:
                    metrics[metric.output_name] = (current or 0) + value
                elif metric.operation is VendorAggregationOperation.MIN:
                    metrics[metric.output_name] = value if current is None else min(current, value)
                else:
                    metrics[metric.output_name] = value if current is None else max(current, value)
            state["count"] = int(state["count"]) + 1
            hashes = state["hashes"]
            assert isinstance(hashes, list)
            hashes.append(raw_record.raw_record_hash)
            included += 1
        output_groups = tuple(
            VendorAggregationGroup(
                state["group_values"],  # type: ignore[arg-type]
                tuple(sorted(state["metrics"].items())),  # type: ignore[union-attr,arg-type]
                int(state["count"]),
                tuple(sorted(state["hashes"])),  # type: ignore[arg-type]
            )
            for _, state in sorted(groups.items())
        )
        result_payload = {
            "aggregation_id": aggregation_id,
            "groups": [asdict(group) for group in output_groups],
            "pack_hash": approved.pack_hash,
        }
        return VendorAggregationResult(
            approved.pack.vendor_id,
            approved.pack.format_id,
            aggregation_id,
            approved.pack_hash,
            approved.pack.format_spec_hash,
            approved.pack.decoder_fixture_hash,
            approved.pack.independent_interop_receipt_hash,
            len(records),
            included,
            len(records) - included,
            tuple(sorted(reasons.items())),
            output_groups,
            _sha256(result_payload),
        )

    @staticmethod
    def _decode_value(definition: VendorFieldDefinition, raw: bytes) -> int | bool | str | bytes:
        if definition.wire_type is VendorFieldType.UNSIGNED:
            return int.from_bytes(raw, "big", signed=False)
        if definition.wire_type is VendorFieldType.SIGNED:
            return int.from_bytes(raw, "big", signed=True)
        if definition.wire_type is VendorFieldType.BOOLEAN:
            if raw[0] not in {0, 1}:
                raise VendorFlowPackError("VENDOR_FLOW_BOOLEAN_INVALID", "boolean must be 0 or 1")
            return bool(raw[0])
        if definition.wire_type is VendorFieldType.IPV4:
            return str(ipaddress.IPv4Address(raw))
        if definition.wire_type is VendorFieldType.IPV6:
            return str(ipaddress.IPv6Address(raw))
        if definition.wire_type is VendorFieldType.UTF8:
            try:
                value = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise VendorFlowPackError(
                    "VENDOR_FLOW_UTF8_INVALID", "vendor string is invalid UTF-8"
                ) from exc
            if "\x00" in value:
                raise VendorFlowPackError("VENDOR_FLOW_UTF8_NUL", "vendor string contains NUL")
            return value
        return raw

    @staticmethod
    def _group_value(value: int | bool | str | bytes) -> int | bool | str:
        if isinstance(value, bytes):
            return "base64:" + base64.b64encode(value).decode("ascii")
        return value

    @staticmethod
    def _metric_input(
        metric: VendorAggregationMetric,
        values: Mapping[str, int | bool | str | bytes],
    ) -> int:
        if metric.operation is VendorAggregationOperation.COUNT:
            return 1
        assert metric.field_name is not None
        value = values[metric.field_name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("numeric aggregation requires an integer field")
        return value


def vendor_record_from_ipfix(
    data_set: IpfixDataSet,
    record: IpfixDataRecord,
    *,
    enterprise_number: int,
) -> VendorRawRecord:
    fields = tuple(
        VendorRawField(field.specifier.element_id, field.raw)
        for field in record.fields
        if field.specifier.enterprise_number == enterprise_number
    )
    if not fields:
        raise VendorFlowPackError(
            "VENDOR_FLOW_PRIVATE_FIELDS_ABSENT", "record has no fields for the requested PEN"
        )
    template_hash = _sha256(
        [
            {
                "element_id": field.specifier.element_id,
                "length": field.specifier.length,
                "pen": field.specifier.enterprise_number,
                "specifier_sha256": hashlib.sha256(field.specifier.raw).hexdigest(),
            }
            for field in record.fields
        ]
    )
    return VendorRawRecord(
        VendorFlowProtocol.IPFIX,
        enterprise_number,
        _sha256(asdict(data_set.template_key)),
        template_hash,
        data_set.original_message_sha256,
        record.index,
        fields,
        hashlib.sha256(record.raw).hexdigest(),
    )


def vendor_record_from_netflow_v9(
    data_set: NetFlowV9DataSet,
    record: NetFlowV9DataRecord,
    *,
    approved_element_ids: frozenset[int],
) -> VendorRawRecord:
    if not approved_element_ids:
        raise VendorFlowPackError(
            "VENDOR_FLOW_FIELD_ALLOWLIST_REQUIRED", "v9 vendor field ids must be approved"
        )
    fields = tuple(
        VendorRawField(field.specifier.element_id, field.raw)
        for field in record.fields
        if field.specifier.element_id in approved_element_ids
    )
    if not fields:
        raise VendorFlowPackError(
            "VENDOR_FLOW_PRIVATE_FIELDS_ABSENT", "record has no approved v9 vendor fields"
        )
    template_hash = _sha256(
        [
            {
                "element_id": field.specifier.element_id,
                "length": field.specifier.length,
                "specifier_sha256": hashlib.sha256(field.specifier.raw).hexdigest(),
            }
            for field in record.fields
        ]
    )
    return VendorRawRecord(
        VendorFlowProtocol.NETFLOW_V9,
        None,
        _sha256(asdict(data_set.template_key)),
        template_hash,
        data_set.original_packet_sha256,
        record.index,
        fields,
        hashlib.sha256(record.raw).hexdigest(),
    )


_NOKIA_V8_FIELD_IDS = {
    "flow_count": 1,
    "packet_count": 2,
    "octet_count": 3,
    "first_uptime_ms": 4,
    "last_uptime_ms": 5,
    "source_as": 10,
    "destination_as": 11,
    "input_interface": 12,
    "output_interface": 13,
    "protocol": 20,
    "source_port": 21,
    "destination_port": 22,
    "source_prefix": 30,
    "destination_prefix": 31,
    "source_prefix_length": 32,
    "destination_prefix_length": 33,
}


def vendor_record_from_nokia_cflowd_v8(
    packet: NokiaCflowdV8Packet,
    record_index: int,
    *,
    exporter_key: str,
) -> VendorRawRecord:
    """Preserve one already bounded Nokia v8 record for signed-pack aggregation."""

    if not exporter_key.strip():
        raise VendorFlowPackError("VENDOR_FLOW_EXPORTER_INVALID", "exporter key must not be blank")
    if isinstance(record_index, bool) or not 0 <= record_index < len(packet.records):
        raise VendorFlowPackError(
            "VENDOR_FLOW_RECORD_INDEX_INVALID", "Nokia v8 record index is out of range"
        )
    record = packet.records[record_index]
    raw_fields: list[VendorRawField] = []
    for name, element_id in _NOKIA_V8_FIELD_IDS.items():
        value = getattr(record, name)
        if value is None:
            continue
        if name in {"source_prefix", "destination_prefix"}:
            encoded = ipaddress.IPv4Address(value).packed
        else:
            sizes = {
                "flow_count": 4,
                "packet_count": 4,
                "octet_count": 4,
                "first_uptime_ms": 4,
                "last_uptime_ms": 4,
                "source_as": 2,
                "destination_as": 2,
                "input_interface": 2,
                "output_interface": 2,
                "protocol": 1,
                "source_port": 2,
                "destination_port": 2,
                "source_prefix_length": 1,
                "destination_prefix_length": 1,
            }
            encoded = int(value).to_bytes(sizes[name], "big")
        raw_fields.append(VendorRawField(element_id, encoded))
    template_hash = _sha256(
        {
            "vendor": "nokia",
            "family": "7750-sr",
            "protocol": "netflow-v8",
            "aggregation_version": packet.header.aggregation_version,
            "scheme": packet.header.aggregation_scheme.name,
            "field_ids": [field.element_id for field in raw_fields],
        }
    )
    return VendorRawRecord(
        VendorFlowProtocol.NETFLOW_V8,
        None,
        exporter_key,
        template_hash,
        packet.raw_sha256,
        record_index,
        tuple(raw_fields),
        record.raw_sha256,
    )


def nokia_cflowd_v8_pack(
    scheme: NokiaCflowdV8AggregationScheme,
    *,
    format_spec_hash: str,
    decoder_fixture_hash: str,
    independent_interop_receipt_hash: str,
    owner: str,
    signing_key_id: str,
    approved_at: datetime,
    expires_at: datetime,
) -> VendorFlowPack:
    """Build an unsigned, scheme-specific Nokia pack ready for owner signing."""

    common = (
        VendorFieldDefinition(1, "flow_count", VendorFieldType.UNSIGNED, (4,)),
        VendorFieldDefinition(2, "packet_count", VendorFieldType.UNSIGNED, (4,)),
        VendorFieldDefinition(3, "octet_count", VendorFieldType.UNSIGNED, (4,)),
        VendorFieldDefinition(4, "first_uptime_ms", VendorFieldType.UNSIGNED, (4,)),
        VendorFieldDefinition(5, "last_uptime_ms", VendorFieldType.UNSIGNED, (4,)),
    )
    scheme_fields = {
        NokiaCflowdV8AggregationScheme.AS_MATRIX: (
            VendorFieldDefinition(10, "source_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(11, "destination_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(12, "input_interface", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(13, "output_interface", VendorFieldType.UNSIGNED, (2,)),
        ),
        NokiaCflowdV8AggregationScheme.PROTOCOL_PORT: (
            VendorFieldDefinition(20, "protocol", VendorFieldType.UNSIGNED, (1,)),
            VendorFieldDefinition(21, "source_port", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(22, "destination_port", VendorFieldType.UNSIGNED, (2,)),
        ),
        NokiaCflowdV8AggregationScheme.SOURCE_PREFIX: (
            VendorFieldDefinition(30, "source_prefix", VendorFieldType.IPV4, (4,)),
            VendorFieldDefinition(32, "source_prefix_length", VendorFieldType.UNSIGNED, (1,)),
            VendorFieldDefinition(10, "source_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(12, "input_interface", VendorFieldType.UNSIGNED, (2,)),
        ),
        NokiaCflowdV8AggregationScheme.DESTINATION_PREFIX: (
            VendorFieldDefinition(31, "destination_prefix", VendorFieldType.IPV4, (4,)),
            VendorFieldDefinition(33, "destination_prefix_length", VendorFieldType.UNSIGNED, (1,)),
            VendorFieldDefinition(11, "destination_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(13, "output_interface", VendorFieldType.UNSIGNED, (2,)),
        ),
        NokiaCflowdV8AggregationScheme.SOURCE_DESTINATION_PREFIX: (
            VendorFieldDefinition(30, "source_prefix", VendorFieldType.IPV4, (4,)),
            VendorFieldDefinition(31, "destination_prefix", VendorFieldType.IPV4, (4,)),
            VendorFieldDefinition(32, "source_prefix_length", VendorFieldType.UNSIGNED, (1,)),
            VendorFieldDefinition(33, "destination_prefix_length", VendorFieldType.UNSIGNED, (1,)),
            VendorFieldDefinition(10, "source_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(11, "destination_as", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(12, "input_interface", VendorFieldType.UNSIGNED, (2,)),
            VendorFieldDefinition(13, "output_interface", VendorFieldType.UNSIGNED, (2,)),
        ),
    }[scheme]
    group_by = {
        NokiaCflowdV8AggregationScheme.AS_MATRIX: (
            "source_as",
            "destination_as",
            "input_interface",
            "output_interface",
        ),
        NokiaCflowdV8AggregationScheme.PROTOCOL_PORT: (
            "protocol",
            "source_port",
            "destination_port",
        ),
        NokiaCflowdV8AggregationScheme.SOURCE_PREFIX: (
            "source_prefix",
            "source_prefix_length",
            "source_as",
            "input_interface",
        ),
        NokiaCflowdV8AggregationScheme.DESTINATION_PREFIX: (
            "destination_prefix",
            "destination_prefix_length",
            "destination_as",
            "output_interface",
        ),
        NokiaCflowdV8AggregationScheme.SOURCE_DESTINATION_PREFIX: (
            "source_prefix",
            "source_prefix_length",
            "destination_prefix",
            "destination_prefix_length",
            "source_as",
            "destination_as",
            "input_interface",
            "output_interface",
        ),
    }[scheme]
    metrics = (
        VendorAggregationMetric("flow_sum", VendorAggregationOperation.SUM, "flow_count"),
        VendorAggregationMetric("packet_sum", VendorAggregationOperation.SUM, "packet_count"),
        VendorAggregationMetric("octet_sum", VendorAggregationOperation.SUM, "octet_count"),
        VendorAggregationMetric(
            "first_uptime_min", VendorAggregationOperation.MIN, "first_uptime_ms"
        ),
        VendorAggregationMetric(
            "last_uptime_max", VendorAggregationOperation.MAX, "last_uptime_ms"
        ),
    )
    slug = scheme.name.lower().replace("_", "-")
    return VendorFlowPack(
        schema_version="netverify-vendor-flow-pack/v1",
        vendor_id="nokia-7750-sr-os",
        format_id=f"cflowd-netflow-v8-{slug}",
        format_version="aggregation-v2",
        protocol=VendorFlowProtocol.NETFLOW_V8,
        enterprise_number=None,
        format_requirement_id=f"FR-FLO-NOKIA-7750-V8-{int(scheme):02d}",
        format_acceptance_id=f"AC-FLOW-NOKIA-7750-V8-{int(scheme):02d}",
        format_spec_hash=format_spec_hash,
        decoder_fixture_hash=decoder_fixture_hash,
        independent_interop_receipt_hash=independent_interop_receipt_hash,
        fields=common + scheme_fields,
        aggregations=(
            VendorAggregationDefinition(f"nokia_{scheme.name.lower()}", group_by, metrics),
        ),
        owner=owner,
        signing_key_id=signing_key_id,
        approved_at=approved_at,
        expires_at=expires_at,
    )
