"""Hash-bound enterprise SBOM and redistribution approval gate."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from netverify.platform_runtime import PortableBundleManifest, verify_bundle

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_VULNERABILITY_STATES = frozenset({"affected", "fixed", "not_affected"})
_MAX_PACKAGE_BYTES = 8 * 1024**3


class SupplyChainError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class SupplyFileKind(str, Enum):
    BINARY = "binary"
    NATIVE_DLL = "native_dll"
    RUNTIME = "runtime"
    CONFIG = "config"
    SCHEMA = "schema"
    DATA = "data"
    DRIVER = "driver"
    DOCUMENTATION = "documentation"
    VENDOR_MIB = "vendor_mib"
    VENDOR_YANG = "vendor_yang"
    DICTIONARY = "dictionary"


class VendorAssetKind(str, Enum):
    MIB = "mib"
    YANG = "yang"
    DICTIONARY = "dictionary"
    PACKET_DRIVER = "packet_driver"


@dataclass(frozen=True, slots=True)
class PackageSignatureEvidence:
    package_sha256: str
    signature_receipt_sha256: str
    publisher: str
    certificate_thumbprint_sha256: str
    verification_provider: str
    verified_at_ns: int
    status: str = "valid"

    def __post_init__(self) -> None:
        _hash(self.package_sha256, "package_sha256")
        _hash(self.signature_receipt_sha256, "signature_receipt_sha256")
        _hash(self.certificate_thumbprint_sha256, "certificate_thumbprint_sha256")
        _text(self.publisher, "publisher")
        _text(self.verification_provider, "verification_provider")
        _nonnegative(self.verified_at_ns, "verified_at_ns")
        if self.status != "valid":
            raise SupplyChainError(
                "SUPPLY_PACKAGE_SIGNATURE_INVALID",
                "signed package evidence must have valid status",
            )


@dataclass(frozen=True, slots=True)
class SupplyFile:
    path: str
    size: int
    sha256: str
    kind: SupplyFileKind
    component: str

    def __post_init__(self) -> None:
        _relative(self.path, "supply file path")
        _nonnegative(self.size, "supply file size")
        _hash(self.sha256, "supply file sha256")
        if not isinstance(self.kind, SupplyFileKind):
            raise TypeError("supply file kind must be SupplyFileKind")
        _text(self.component, "supply file component")


@dataclass(frozen=True, slots=True)
class SupplyComponent:
    name: str
    version: str
    license_id: str
    files: tuple[str, ...]
    license_files: tuple[str, ...]

    def __post_init__(self) -> None:
        _text(self.name, "component name")
        _text(self.version, "component version")
        _text(self.license_id, "component license")
        _sorted_paths(self.files, "component files")
        _sorted_paths(self.license_files, "component license files")
        if not set(self.license_files).issubset(self.files):
            raise SupplyChainError(
                "SUPPLY_COMPONENT_LICENSE_FILE_INVALID",
                "component license files must belong to the component",
            )


@dataclass(frozen=True, slots=True)
class VulnerabilityFinding:
    component: str
    cve_id: str
    status: str
    source: str
    observed_at_ns: int

    def __post_init__(self) -> None:
        _text(self.component, "vulnerability component")
        if not _CVE.fullmatch(self.cve_id):
            raise ValueError("vulnerability cve_id must be canonical CVE syntax")
        if self.status not in _VULNERABILITY_STATES:
            raise ValueError("vulnerability status is unsupported")
        _text(self.source, "vulnerability source")
        _nonnegative(self.observed_at_ns, "vulnerability observed_at_ns")


@dataclass(frozen=True, slots=True)
class VendorRedistributionApproval:
    asset_path: str
    asset_kind: VendorAssetKind
    asset_sha256: str
    approval_id: str
    owner: str
    issued_at_ns: int
    expires_at_ns: int
    redistribution_allowed: bool

    def __post_init__(self) -> None:
        _relative(self.asset_path, "vendor asset path")
        if not isinstance(self.asset_kind, VendorAssetKind):
            raise TypeError("vendor asset kind must be VendorAssetKind")
        _hash(self.asset_sha256, "vendor asset sha256")
        _text(self.approval_id, "vendor approval_id")
        _text(self.owner, "vendor approval owner")
        _window(self.issued_at_ns, self.expires_at_ns, "vendor approval")
        if self.redistribution_allowed is not True:
            raise SupplyChainError(
                "SUPPLY_VENDOR_REDISTRIBUTION_FORBIDDEN",
                "vendor asset redistribution must be explicitly allowed",
            )


@dataclass(frozen=True, slots=True)
class CveException:
    component: str
    cve_id: str
    owner: str
    mitigation: str
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        _text(self.component, "CVE exception component")
        if not _CVE.fullmatch(self.cve_id):
            raise ValueError("CVE exception id must be canonical CVE syntax")
        _text(self.owner, "CVE exception owner")
        _text(self.mitigation, "CVE exception mitigation")
        _window(self.issued_at_ns, self.expires_at_ns, "CVE exception")


@dataclass(frozen=True, slots=True)
class EnterpriseSbom:
    schema_version: str
    product: str
    version: str
    build_id: str
    created_utc: str
    document_namespace: str
    bundle_manifest_sha256: str
    notice_path: str
    notice_sha256: str
    package_signature: PackageSignatureEvidence
    files: tuple[SupplyFile, ...]
    components: tuple[SupplyComponent, ...]
    vulnerabilities: tuple[VulnerabilityFinding, ...]

    def __post_init__(self) -> None:
        if self.schema_version != "netverify-enterprise-sbom/v1":
            raise SupplyChainError(
                "SUPPLY_SBOM_SCHEMA_UNSUPPORTED",
                "enterprise SBOM schema is unsupported",
            )
        for value, label in (
            (self.product, "product"),
            (self.version, "version"),
            (self.build_id, "build_id"),
        ):
            _text(value, label)
        _utc_timestamp(self.created_utc)
        if self.document_namespace != f"urn:netverify:sbom:{self.bundle_manifest_sha256}":
            raise SupplyChainError(
                "SUPPLY_SBOM_NAMESPACE_INVALID",
                "SBOM namespace must bind the portable manifest hash",
            )
        _hash(self.bundle_manifest_sha256, "bundle_manifest_sha256")
        _relative(self.notice_path, "notice path")
        _hash(self.notice_sha256, "notice_sha256")
        if not isinstance(self.package_signature, PackageSignatureEvidence):
            raise TypeError("package_signature must be PackageSignatureEvidence")
        _unique_sorted(self.files, "files", lambda item: item.path.casefold())
        _unique_sorted(self.components, "components", lambda item: item.name.casefold())
        _unique_sorted(
            self.vulnerabilities,
            "vulnerabilities",
            lambda item: (item.component.casefold(), item.cve_id),
        )
        file_paths = {item.path for item in self.files}
        component_names = {item.name for item in self.components}
        for component in self.components:
            if not set(component.files).issubset(file_paths):
                raise SupplyChainError(
                    "SUPPLY_COMPONENT_FILE_MISSING",
                    "SBOM component references a missing installed file",
                )
        if {item.component for item in self.files}.difference(component_names):
            raise SupplyChainError(
                "SUPPLY_FILE_COMPONENT_MISSING",
                "installed file has no SBOM component",
            )
        if {item.component for item in self.vulnerabilities}.difference(component_names):
            raise SupplyChainError(
                "SUPPLY_VULNERABILITY_COMPONENT_MISSING",
                "vulnerability references an unknown component",
            )

    @property
    def sha256(self) -> str:
        return hashlib.sha256(enterprise_sbom_bytes(self)).hexdigest()


@dataclass(frozen=True, slots=True)
class SupplyChainApproval:
    schema_version: str
    policy_id: str
    sbom_sha256: str
    package_sha256: str
    bundle_manifest_sha256: str
    notice_sha256: str
    owner: str
    issued_at_ns: int
    expires_at_ns: int
    vendor_approvals: tuple[VendorRedistributionApproval, ...]
    cve_exceptions: tuple[CveException, ...]
    signature: bytes

    def __post_init__(self) -> None:
        if self.schema_version != "netverify-supply-approval/v1":
            raise ValueError("supply-chain approval schema is unsupported")
        _text(self.policy_id, "supply policy_id")
        _hash(self.sbom_sha256, "approved sbom sha256")
        _hash(self.package_sha256, "approved package sha256")
        _hash(self.bundle_manifest_sha256, "approved bundle manifest sha256")
        _hash(self.notice_sha256, "approved notice sha256")
        _text(self.owner, "supply approval owner")
        _window(self.issued_at_ns, self.expires_at_ns, "supply approval")
        _unique_sorted(
            self.vendor_approvals,
            "vendor approvals",
            lambda item: item.asset_path.casefold(),
        )
        _unique_sorted(
            self.cve_exceptions,
            "CVE exceptions",
            lambda item: (item.component.casefold(), item.cve_id),
        )
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("supply-chain approval signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return _canonical_json(_approval_payload(self))


@dataclass(frozen=True, slots=True)
class SupplyChainVerificationReceipt:
    sbom_sha256: str
    package_sha256: str
    bundle_manifest_sha256: str
    file_count: int
    component_count: int
    vendor_asset_count: int
    cve_exception_count: int


def create_enterprise_sbom(
    bundle_root: Path,
    package_path: Path,
    package_signature: PackageSignatureEvidence,
    *,
    created_utc: str,
    vulnerabilities: tuple[VulnerabilityFinding, ...] = (),
) -> EnterpriseSbom:
    manifest = verify_bundle(bundle_root)
    package_hash = _file_hash(package_path, maximum=_MAX_PACKAGE_BYTES)
    if package_hash != package_signature.package_sha256:
        raise SupplyChainError(
            "SUPPLY_PACKAGE_HASH_MISMATCH",
            "signed package evidence does not match the actual package bytes",
        )
    files, components = _inventory_supply_files(bundle_root.resolve(), manifest)
    notice_path = "licenses/THIRD_PARTY_LICENSES.json"
    notice = next((item for item in files if item.path == notice_path), None)
    if notice is None:
        raise SupplyChainError(
            "SUPPLY_NOTICE_MISSING",
            "portable bundle has no dependency notice inventory",
        )
    return EnterpriseSbom(
        schema_version="netverify-enterprise-sbom/v1",
        product=manifest.product,
        version=manifest.version,
        build_id=manifest.build_id,
        created_utc=created_utc,
        document_namespace=f"urn:netverify:sbom:{manifest.sha256}",
        bundle_manifest_sha256=manifest.sha256,
        notice_path=notice_path,
        notice_sha256=notice.sha256,
        package_signature=package_signature,
        files=files,
        components=components,
        vulnerabilities=tuple(
            sorted(vulnerabilities, key=lambda item: (item.component.casefold(), item.cve_id))
        ),
    )


def sign_supply_chain_approval(
    sbom: EnterpriseSbom,
    *,
    policy_id: str,
    owner: str,
    issued_at_ns: int,
    expires_at_ns: int,
    vendor_approvals: tuple[VendorRedistributionApproval, ...],
    cve_exceptions: tuple[CveException, ...],
    private_key: Ed25519PrivateKey,
) -> SupplyChainApproval:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("supply approval signer must be Ed25519PrivateKey")
    values = {
        "schema_version": "netverify-supply-approval/v1",
        "policy_id": policy_id,
        "sbom_sha256": sbom.sha256,
        "package_sha256": sbom.package_signature.package_sha256,
        "bundle_manifest_sha256": sbom.bundle_manifest_sha256,
        "notice_sha256": sbom.notice_sha256,
        "owner": owner,
        "issued_at_ns": issued_at_ns,
        "expires_at_ns": expires_at_ns,
        "vendor_approvals": tuple(
            sorted(vendor_approvals, key=lambda item: item.asset_path.casefold())
        ),
        "cve_exceptions": tuple(
            sorted(cve_exceptions, key=lambda item: (item.component.casefold(), item.cve_id))
        ),
    }
    payload = _canonical_json(_approval_payload_values(values))
    return SupplyChainApproval(**values, signature=private_key.sign(payload))


def verify_enterprise_supply_chain(
    bundle_root: Path,
    package_path: Path,
    sbom_payload: bytes,
    approval: SupplyChainApproval,
    public_key: Ed25519PublicKey,
    *,
    now_ns: int,
) -> SupplyChainVerificationReceipt:
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("supply approval verifier must be Ed25519PublicKey")
    _nonnegative(now_ns, "now_ns")
    sbom = load_enterprise_sbom(sbom_payload)
    regenerated = create_enterprise_sbom(
        bundle_root,
        package_path,
        sbom.package_signature,
        created_utc=sbom.created_utc,
        vulnerabilities=sbom.vulnerabilities,
    )
    if enterprise_sbom_bytes(regenerated) != sbom_payload:
        raise SupplyChainError(
            "SUPPLY_SBOM_CONTENT_MISMATCH",
            "approved SBOM does not match actual installed bytes and classifications",
        )
    if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
        raise SupplyChainError(
            "SUPPLY_APPROVAL_EXPIRED",
            "supply-chain approval is not current",
        )
    try:
        public_key.verify(approval.signature, approval.canonical_bytes())
    except InvalidSignature as cause:
        raise SupplyChainError(
            "SUPPLY_APPROVAL_SIGNATURE_INVALID",
            "supply-chain approval signature is invalid",
        ) from cause
    expected = (
        sbom.sha256,
        sbom.package_signature.package_sha256,
        sbom.bundle_manifest_sha256,
        sbom.notice_sha256,
    )
    approved = (
        approval.sbom_sha256,
        approval.package_sha256,
        approval.bundle_manifest_sha256,
        approval.notice_sha256,
    )
    if approved != expected:
        raise SupplyChainError(
            "SUPPLY_APPROVAL_BINDING_MISMATCH",
            "approval does not bind the exact package, bundle, SBOM, and NOTICE",
        )
    vendor_files = {
        item.path: (_vendor_kind(item.kind), item.sha256)
        for item in sbom.files
        if _vendor_kind(item.kind) is not None
    }
    approved_vendor = {
        item.asset_path: (item.asset_kind, item.asset_sha256)
        for item in approval.vendor_approvals
        if item.issued_at_ns <= now_ns < item.expires_at_ns
    }
    if vendor_files != approved_vendor:
        raise SupplyChainError(
            "SUPPLY_VENDOR_APPROVAL_MISMATCH",
            "vendor MIB/YANG/dictionary/driver approvals do not match installed assets",
        )
    affected = {
        (item.component, item.cve_id) for item in sbom.vulnerabilities if item.status == "affected"
    }
    exceptions = {
        (item.component, item.cve_id)
        for item in approval.cve_exceptions
        if item.issued_at_ns <= now_ns < item.expires_at_ns
    }
    if affected != exceptions:
        raise SupplyChainError(
            "SUPPLY_CVE_EXCEPTION_MISMATCH",
            "every affected CVE requires one current owner/expiry/mitigation exception",
        )
    return SupplyChainVerificationReceipt(
        sbom_sha256=sbom.sha256,
        package_sha256=sbom.package_signature.package_sha256,
        bundle_manifest_sha256=sbom.bundle_manifest_sha256,
        file_count=len(sbom.files),
        component_count=len(sbom.components),
        vendor_asset_count=len(vendor_files),
        cve_exception_count=len(exceptions),
    )


def enterprise_sbom_bytes(sbom: EnterpriseSbom) -> bytes:
    return _canonical_json(
        {
            "build_id": sbom.build_id,
            "bundle_manifest_sha256": sbom.bundle_manifest_sha256,
            "components": [
                {
                    "files": list(item.files),
                    "license_files": list(item.license_files),
                    "license_id": item.license_id,
                    "name": item.name,
                    "version": item.version,
                }
                for item in sbom.components
            ],
            "created_utc": sbom.created_utc,
            "document_namespace": sbom.document_namespace,
            "files": [
                {
                    "component": item.component,
                    "kind": item.kind.value,
                    "path": item.path,
                    "sha256": item.sha256,
                    "size": item.size,
                }
                for item in sbom.files
            ],
            "notice_path": sbom.notice_path,
            "notice_sha256": sbom.notice_sha256,
            "package_signature": {
                "certificate_thumbprint_sha256": (
                    sbom.package_signature.certificate_thumbprint_sha256
                ),
                "package_sha256": sbom.package_signature.package_sha256,
                "publisher": sbom.package_signature.publisher,
                "signature_receipt_sha256": (sbom.package_signature.signature_receipt_sha256),
                "status": sbom.package_signature.status,
                "verification_provider": sbom.package_signature.verification_provider,
                "verified_at_ns": sbom.package_signature.verified_at_ns,
            },
            "product": sbom.product,
            "schema_version": sbom.schema_version,
            "version": sbom.version,
            "vulnerabilities": [
                {
                    "component": item.component,
                    "cve_id": item.cve_id,
                    "observed_at_ns": item.observed_at_ns,
                    "source": item.source,
                    "status": item.status,
                }
                for item in sbom.vulnerabilities
            ],
        }
    )


def load_enterprise_sbom(payload: bytes) -> EnterpriseSbom:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise SupplyChainError("SUPPLY_SBOM_INVALID", "SBOM is not valid UTF-8 JSON") from cause
    expected = {
        "build_id",
        "bundle_manifest_sha256",
        "components",
        "created_utc",
        "document_namespace",
        "files",
        "notice_path",
        "notice_sha256",
        "package_signature",
        "product",
        "schema_version",
        "version",
        "vulnerabilities",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise SupplyChainError("SUPPLY_SBOM_INVALID", "SBOM fields are incomplete or unknown")
    try:
        package = _object(
            value["package_signature"],
            {
                "certificate_thumbprint_sha256",
                "package_sha256",
                "publisher",
                "signature_receipt_sha256",
                "status",
                "verification_provider",
                "verified_at_ns",
            },
        )
        return EnterpriseSbom(
            schema_version=value["schema_version"],
            product=value["product"],
            version=value["version"],
            build_id=value["build_id"],
            created_utc=value["created_utc"],
            document_namespace=value["document_namespace"],
            bundle_manifest_sha256=value["bundle_manifest_sha256"],
            notice_path=value["notice_path"],
            notice_sha256=value["notice_sha256"],
            package_signature=PackageSignatureEvidence(**package),
            files=tuple(
                SupplyFile(
                    item["path"],
                    item["size"],
                    item["sha256"],
                    SupplyFileKind(item["kind"]),
                    item["component"],
                )
                for item in _objects(
                    value["files"],
                    {"component", "kind", "path", "sha256", "size"},
                )
            ),
            components=tuple(
                SupplyComponent(
                    item["name"],
                    item["version"],
                    item["license_id"],
                    _strings(item["files"]),
                    _strings(item["license_files"]),
                )
                for item in _objects(
                    value["components"],
                    {"files", "license_files", "license_id", "name", "version"},
                )
            ),
            vulnerabilities=tuple(
                VulnerabilityFinding(**item)
                for item in _objects(
                    value["vulnerabilities"],
                    {"component", "cve_id", "observed_at_ns", "source", "status"},
                )
            ),
        )
    except (KeyError, TypeError, ValueError) as cause:
        if isinstance(cause, SupplyChainError):
            raise
        raise SupplyChainError("SUPPLY_SBOM_INVALID", "SBOM contains an invalid value") from cause


def _inventory_supply_files(
    root: Path,
    manifest: PortableBundleManifest,
) -> tuple[tuple[SupplyFile, ...], tuple[SupplyComponent, ...]]:
    dependency_owner: dict[str, str] = {}
    for dependency in manifest.dependencies:
        for path in (*dependency.files, *dependency.license_files):
            if path in dependency_owner and dependency_owner[path] != dependency.name:
                raise SupplyChainError(
                    "SUPPLY_FILE_OWNER_AMBIGUOUS",
                    "portable file belongs to more than one dependency",
                )
            dependency_owner[path] = dependency.name
    records = [
        SupplyFile(
            item.path,
            item.size,
            item.sha256,
            _classify(item.path, dependency_owner.get(item.path)),
            dependency_owner.get(item.path, "netverify-studio"),
        )
        for item in manifest.files
    ]
    for relative in ("bundle-manifest.json", "bundle-manifest.sha256"):
        path = root / relative
        records.append(
            SupplyFile(
                relative,
                path.stat().st_size,
                _file_hash(path),
                SupplyFileKind.CONFIG,
                "netverify-studio",
            )
        )
    records.sort(key=lambda item: item.path.casefold())
    by_component: dict[str, list[str]] = {}
    for item in records:
        by_component.setdefault(item.component, []).append(item.path)
    components = [
        SupplyComponent(
            "netverify-studio",
            manifest.version,
            "LicenseRef-Proprietary",
            tuple(sorted(by_component["netverify-studio"], key=str.casefold)),
            (),
        )
    ]
    for dependency in manifest.dependencies:
        files = tuple(sorted(by_component.get(dependency.name, ()), key=str.casefold))
        components.append(
            SupplyComponent(
                dependency.name,
                dependency.version,
                dependency.license_id,
                files,
                dependency.license_files,
            )
        )
    components.sort(key=lambda item: item.name.casefold())
    return tuple(records), tuple(components)


def _classify(path: str, component: str | None) -> SupplyFileKind:
    lowered = path.casefold()
    suffix = PurePosixPath(lowered).suffix
    if suffix == ".sys":
        return SupplyFileKind.DRIVER
    if suffix in {".mib", ".smi"} or "/mib" in lowered or lowered.startswith("mibs/"):
        return SupplyFileKind.VENDOR_MIB
    if suffix == ".yang" or "/yang" in lowered or lowered.startswith("yang/"):
        return SupplyFileKind.VENDOR_YANG
    if (
        suffix in {".dic", ".dict"}
        or "/dictionaries/" in f"/{lowered}"
        or lowered.startswith("dictionaries/")
    ):
        return SupplyFileKind.DICTIONARY
    if suffix == ".exe":
        return SupplyFileKind.BINARY
    if suffix in {".dll", ".pyd"}:
        return SupplyFileKind.NATIVE_DLL
    if lowered.startswith("schemas/") or suffix == ".xsd":
        return SupplyFileKind.SCHEMA
    if suffix in {".md", ".txt", ".html", ".pdf"} or lowered.startswith("licenses/"):
        return SupplyFileKind.DOCUMENTATION
    if suffix in {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".config"}:
        return SupplyFileKind.CONFIG
    if component is not None:
        return SupplyFileKind.RUNTIME
    return SupplyFileKind.DATA


def _vendor_kind(kind: SupplyFileKind) -> VendorAssetKind | None:
    return {
        SupplyFileKind.VENDOR_MIB: VendorAssetKind.MIB,
        SupplyFileKind.VENDOR_YANG: VendorAssetKind.YANG,
        SupplyFileKind.DICTIONARY: VendorAssetKind.DICTIONARY,
        SupplyFileKind.DRIVER: VendorAssetKind.PACKET_DRIVER,
    }.get(kind)


def _approval_payload(approval: SupplyChainApproval) -> dict[str, object]:
    return _approval_payload_values(
        {
            "schema_version": approval.schema_version,
            "policy_id": approval.policy_id,
            "sbom_sha256": approval.sbom_sha256,
            "package_sha256": approval.package_sha256,
            "bundle_manifest_sha256": approval.bundle_manifest_sha256,
            "notice_sha256": approval.notice_sha256,
            "owner": approval.owner,
            "issued_at_ns": approval.issued_at_ns,
            "expires_at_ns": approval.expires_at_ns,
            "vendor_approvals": approval.vendor_approvals,
            "cve_exceptions": approval.cve_exceptions,
        }
    )


def _approval_payload_values(values: dict[str, object]) -> dict[str, object]:
    return {
        "bundle_manifest_sha256": values["bundle_manifest_sha256"],
        "cve_exceptions": [
            {
                "component": item.component,
                "cve_id": item.cve_id,
                "expires_at_ns": item.expires_at_ns,
                "issued_at_ns": item.issued_at_ns,
                "mitigation": item.mitigation,
                "owner": item.owner,
            }
            for item in values["cve_exceptions"]
        ],
        "expires_at_ns": values["expires_at_ns"],
        "issued_at_ns": values["issued_at_ns"],
        "notice_sha256": values["notice_sha256"],
        "owner": values["owner"],
        "package_sha256": values["package_sha256"],
        "policy_id": values["policy_id"],
        "sbom_sha256": values["sbom_sha256"],
        "schema_version": values["schema_version"],
        "vendor_approvals": [
            {
                "approval_id": item.approval_id,
                "asset_kind": item.asset_kind.value,
                "asset_path": item.asset_path,
                "asset_sha256": item.asset_sha256,
                "expires_at_ns": item.expires_at_ns,
                "issued_at_ns": item.issued_at_ns,
                "owner": item.owner,
                "redistribution_allowed": item.redistribution_allowed,
            }
            for item in values["vendor_approvals"]
        ],
    }


def _file_hash(path: Path, *, maximum: int | None = None) -> str:
    if not path.is_file():
        raise SupplyChainError("SUPPLY_FILE_MISSING", "supply-chain input file is missing")
    size = path.stat().st_size
    if maximum is not None and size > maximum:
        raise SupplyChainError("SUPPLY_FILE_LIMIT_EXCEEDED", "supply-chain file is oversized")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        raise TypeError("object fields are incomplete or unknown")
    return value


def _objects(value: object, fields: set[str]) -> tuple[dict[str, object], ...]:
    if not isinstance(value, list):
        raise TypeError("value must be a list")
    return tuple(_object(item, fields) for item in value)


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise TypeError("value must be a string list")
    return tuple(value)


def _text(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be non-empty and trimmed")


def _hash(value: object, label: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _nonnegative(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")


def _window(issued_at_ns: int, expires_at_ns: int, label: str) -> None:
    _nonnegative(issued_at_ns, f"{label} issued_at_ns")
    _nonnegative(expires_at_ns, f"{label} expires_at_ns")
    if expires_at_ns <= issued_at_ns:
        raise ValueError(f"{label} expiry must be after issue time")


def _relative(value: object, label: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    path = PurePosixPath(value)
    if (
        not value
        or value.startswith("/")
        or "\\" in value
        or ":" in value
        or any(part in {"", ".", ".."} for part in path.parts)
        or path.as_posix() != value
    ):
        raise ValueError(f"{label} is unsafe")


def _sorted_paths(values: tuple[str, ...], label: str) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{label} must be a tuple")
    for value in values:
        _relative(value, label)
    if values != tuple(sorted(set(values), key=str.casefold)):
        raise ValueError(f"{label} must be unique and canonically sorted")


def _unique_sorted(values: tuple[object, ...], label: str, key) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{label} must be a tuple")
    keys = tuple(key(item) for item in values)
    if keys != tuple(sorted(set(keys))):
        raise ValueError(f"{label} must be unique and canonically sorted")


def _utc_timestamp(value: str) -> None:
    _text(value, "created_utc")
    if not value.endswith("Z"):
        raise ValueError("created_utc must use UTC Z notation")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as cause:
        raise ValueError("created_utc must be ISO-8601") from cause
    if parsed.tzinfo != UTC:
        raise ValueError("created_utc must be UTC")
