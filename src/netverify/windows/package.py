"""POST-V1 signed MSI build and owner-scoped lifecycle boundary."""

from __future__ import annotations

import gc
import hashlib
import json
import re
import subprocess
import time
import uuid
import warnings
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Protocol

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    import _msi
    import msilib
    import msilib.schema as msi_schema
    import msilib.sequence as msi_sequence

from netverify.platform_runtime import verify_bundle
from netverify.supply import PackageSignatureEvidence

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_GUID = re.compile(r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$")
_GUID_NAMESPACE = uuid.UUID("9efad695-2a9a-5d11-a7b6-3bf73accb836")
_UPGRADE_CODES = {
    "main": "{5E4E2270-6DB9-50B7-AE09-1C89CF66308D}",
    "service": "{C1E4A2EA-D82B-5C18-98C9-8C273D79F4F0}",
}


class WindowsPackageError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class PackageKind(str, Enum):
    MAIN = "main"
    SERVICE = "service"


class PackageOperation(str, Enum):
    INSTALL = "install"
    REPAIR = "repair"
    UPGRADE = "upgrade"
    UNINSTALL = "uninstall"


class OwnedResourceKind(str, Enum):
    SERVICE = "service"
    FIREWALL_RULE = "firewall_rule"
    TEMP = "temp"


@dataclass(frozen=True, slots=True)
class MsiPackagePlan:
    bundle_root: Path
    destination: Path
    version: str
    build_id: str
    kind: PackageKind = PackageKind.MAIN
    manufacturer: str = "NetVerify Studio"
    minimum_windows_build: int = 22_000

    def __post_init__(self) -> None:
        if not isinstance(self.kind, PackageKind):
            raise TypeError("package kind must be PackageKind")
        _version(self.version)
        _text(self.build_id, "package build_id")
        _text(self.manufacturer, "package manufacturer")
        if (
            isinstance(self.minimum_windows_build, bool)
            or not isinstance(self.minimum_windows_build, int)
            or self.minimum_windows_build < 22_000
        ):
            raise ValueError("minimum Windows build must be a Windows 11 build")
        root = self.bundle_root.resolve()
        destination = self.destination.resolve()
        if destination.suffix.casefold() != ".msi":
            raise ValueError("package destination must use .msi")
        if destination == root or root in destination.parents:
            raise WindowsPackageError(
                "PACKAGE_DESTINATION_INVALID",
                "MSI output must remain outside the source bundle",
            )

    @property
    def product_code(self) -> str:
        return _guid(f"{self.kind.value}:product:{self.version}")

    @property
    def upgrade_code(self) -> str:
        return _UPGRADE_CODES[self.kind.value]

    @property
    def owner_id(self) -> str:
        return f"netverify-studio-{self.kind.value}"


@dataclass(frozen=True, slots=True)
class MsiBuildReceipt:
    package_path: str
    package_sha256: str
    package_size: int
    product_code: str
    upgrade_code: str
    package_code: str
    bundle_manifest_sha256: str
    file_count: int
    embedded_cabinet: bool
    minimum_windows_build: int
    kind: PackageKind

    def __post_init__(self) -> None:
        path = Path(self.package_path)
        if path.suffix.casefold() != ".msi":
            raise ValueError("MSI receipt path must use .msi")
        _hash(self.package_sha256, "MSI package hash")
        _hash(self.bundle_manifest_sha256, "MSI bundle manifest hash")
        if (
            isinstance(self.package_size, bool)
            or not isinstance(self.package_size, int)
            or self.package_size < 1
        ):
            raise ValueError("MSI package size must be positive")
        for value, label in (
            (self.product_code, "MSI product code"),
            (self.upgrade_code, "MSI upgrade code"),
            (self.package_code, "MSI package code"),
        ):
            if not isinstance(value, str) or _GUID.fullmatch(value) is None:
                raise ValueError(f"{label} must be a canonical uppercase GUID")
        if (
            isinstance(self.file_count, bool)
            or not isinstance(self.file_count, int)
            or self.file_count < 1
        ):
            raise ValueError("MSI file count must be positive")
        if self.embedded_cabinet is not True:
            raise WindowsPackageError(
                "PACKAGE_CABINET_NOT_EMBEDDED",
                "offline MSI must contain an embedded cabinet",
            )
        if (
            isinstance(self.minimum_windows_build, bool)
            or not isinstance(self.minimum_windows_build, int)
            or self.minimum_windows_build < 22_000
        ):
            raise ValueError("MSI minimum Windows build must target Windows 11")
        if not isinstance(self.kind, PackageKind):
            raise TypeError("MSI receipt kind must be PackageKind")


@dataclass(frozen=True, slots=True)
class SupportedPackageHostMatrix:
    editions: tuple[str, ...]
    builds: tuple[int, ...]
    locales: tuple[str, ...]
    gpo_profile_hashes: tuple[str, ...]
    require_ipv4: bool = True
    require_ipv6: bool = True

    def __post_init__(self) -> None:
        _sorted_texts(self.editions, "supported editions")
        _sorted_ints(self.builds, "supported builds")
        _sorted_texts(self.locales, "supported locales")
        _sorted_hashes(self.gpo_profile_hashes, "supported GPO profiles")
        if not isinstance(self.require_ipv4, bool) or not isinstance(self.require_ipv6, bool):
            raise TypeError("host matrix IP flags must be boolean")


@dataclass(frozen=True, slots=True)
class ObservedPackageHost:
    edition: str
    build: int
    architecture: str
    locale: str
    gpo_profile_sha256: str
    ipv4_enabled: bool
    ipv6_enabled: bool

    def __post_init__(self) -> None:
        _text(self.edition, "host edition")
        if isinstance(self.build, bool) or not isinstance(self.build, int) or self.build < 1:
            raise ValueError("host build must be positive")
        _text(self.architecture, "host architecture")
        _text(self.locale, "host locale")
        _hash(self.gpo_profile_sha256, "host GPO profile")
        if not isinstance(self.ipv4_enabled, bool) or not isinstance(self.ipv6_enabled, bool):
            raise TypeError("host IP flags must be boolean")


@dataclass(frozen=True, slots=True)
class OwnedPackageResource:
    kind: OwnedResourceKind
    resource_id: str
    owner_id: str
    path: Path | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, OwnedResourceKind):
            raise TypeError("owned resource kind must be OwnedResourceKind")
        _text(self.resource_id, "owned resource id")
        _text(self.owner_id, "owned resource owner")
        if self.kind is OwnedResourceKind.TEMP and self.path is None:
            raise ValueError("owned temp resource requires a path")
        if self.kind is not OwnedResourceKind.TEMP and self.path is not None:
            raise ValueError("only owned temp resources may declare paths")


@dataclass(frozen=True, slots=True)
class WriterDrainReceipt:
    owner_id: str
    open_writers: int
    receipt_sha256: str

    def __post_init__(self) -> None:
        _text(self.owner_id, "writer drain owner")
        if self.open_writers != 0:
            raise WindowsPackageError(
                "PACKAGE_WRITER_DRAIN_INCOMPLETE",
                "upgrade requires zero open writers",
            )
        _hash(self.receipt_sha256, "writer drain receipt")


@dataclass(frozen=True, slots=True)
class UpgradeBackupReceipt:
    owner_id: str
    backup_sha256: str
    source_state_sha256: str

    def __post_init__(self) -> None:
        _text(self.owner_id, "upgrade backup owner")
        _hash(self.backup_sha256, "upgrade backup")
        _hash(self.source_state_sha256, "upgrade source state")


@dataclass(frozen=True, slots=True)
class MigrationReceipt:
    migration_id: str
    before_state_sha256: str
    after_state_sha256: str

    def __post_init__(self) -> None:
        _text(self.migration_id, "migration id")
        _hash(self.before_state_sha256, "migration before state")
        _hash(self.after_state_sha256, "migration after state")
        if self.before_state_sha256 == self.after_state_sha256:
            raise ValueError("migration must produce a distinct after-state hash")


class PackageLifecycleAdapter(Protocol):
    def drain_writers(self, owner_id: str) -> WriterDrainReceipt: ...

    def create_closed_backup(self, owner_id: str) -> UpgradeBackupReceipt: ...

    def migrate(self, owner_id: str, backup: UpgradeBackupReceipt) -> MigrationReceipt: ...

    def restore_backup(self, owner_id: str, backup: UpgradeBackupReceipt) -> None: ...

    def run_msiexec(self, command: tuple[str, ...]) -> int: ...

    def remove_owned_resources(
        self,
        owner_id: str,
        resources: tuple[OwnedPackageResource, ...],
    ) -> tuple[str, ...]: ...


@dataclass(frozen=True, slots=True)
class PackageLifecyclePlan:
    operation: PackageOperation
    package: MsiBuildReceipt
    host: ObservedPackageHost
    supported_hosts: SupportedPackageHostMatrix
    signature: PackageSignatureEvidence
    log_path: Path
    project_root: Path
    vault_root: Path
    owned_resources: tuple[OwnedPackageResource, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.operation, PackageOperation):
            raise TypeError("package operation must be PackageOperation")
        if not isinstance(self.package, MsiBuildReceipt):
            raise TypeError("package must be MsiBuildReceipt")
        if not isinstance(self.host, ObservedPackageHost) or not isinstance(
            self.supported_hosts, SupportedPackageHostMatrix
        ):
            raise TypeError("package host and support matrix are required")
        if not isinstance(self.signature, PackageSignatureEvidence):
            raise TypeError("verified package signature evidence is required")
        if self.signature.package_sha256 != self.package.package_sha256:
            raise WindowsPackageError(
                "PACKAGE_SIGNATURE_HASH_MISMATCH",
                "signature evidence does not bind the package receipt",
            )
        if self.project_root.resolve() == self.vault_root.resolve():
            raise ValueError("project and vault roots must remain distinct")


@dataclass(frozen=True, slots=True)
class PackageLifecycleReceipt:
    operation: PackageOperation
    command: tuple[str, ...]
    exit_code: int
    writer_drain_sha256: str | None
    backup_sha256: str | None
    migration_id: str | None
    preserved_roots: tuple[str, str]
    removed_resource_ids: tuple[str, ...]


class PackageSigner(Protocol):
    def sign(self, package_path: Path) -> None: ...


def build_msi_package(plan: MsiPackagePlan) -> MsiBuildReceipt:
    manifest = verify_bundle(plan.bundle_root)
    destination = plan.destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    package_code = _guid(
        f"{plan.kind.value}:package:{plan.version}:{plan.build_id}:{manifest.sha256}"
    )
    _reset_msilib_state()
    database = msilib.init_database(
        str(destination),
        msi_schema,
        "NetVerify Studio" if plan.kind is PackageKind.MAIN else "NetVerify Studio Service",
        plan.product_code,
        plan.version,
        plan.manufacturer,
    )
    summary = database.GetSummaryInformation(20)
    summary.SetProperty(msilib.PID_REVNUMBER, package_code)
    summary.Persist()
    summary = None
    _add_standard_sequences(database)
    msilib.add_data(
        database,
        "Property",
        [
            ("ALLUSERS", "1"),
            ("ARPCONTACT", plan.manufacturer),
            ("ARPINSTALLLOCATION", "[INSTALLDIR]"),
            ("NETVERIFY_BUNDLE_MANIFEST_SHA256", manifest.sha256),
            ("NETVERIFY_MIN_WINDOWS_BUILD", str(plan.minimum_windows_build)),
            ("SecureCustomProperties", "NEWERVERSIONDETECTED;OLDERVERSIONBEINGUPGRADED"),
            ("UpgradeCode", plan.upgrade_code),
        ],
    )
    msilib.add_data(
        database,
        "RegLocator",
        [
            (
                "NetVerifyWindowsBuild",
                2,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuildNumber",
                2,
            )
        ],
    )
    msilib.add_data(database, "AppSearch", [("NETVERIFY_WINDOWS_BUILD", "NetVerifyWindowsBuild")])
    msilib.add_data(
        database,
        "LaunchCondition",
        [
            ("VersionNT64", "NetVerify Studio requires 64-bit Windows."),
            (
                f"NETVERIFY_WINDOWS_BUILD >= {plan.minimum_windows_build}",
                "This NetVerify Studio release does not support the current Windows build.",
            ),
            (
                "NOT NEWERVERSIONDETECTED",
                "A newer NetVerify Studio package is already installed.",
            ),
        ],
    )
    msilib.add_data(
        database,
        "Upgrade",
        [
            (
                plan.upgrade_code,
                "0.0.0",
                plan.version,
                None,
                256,
                None,
                "OLDERVERSIONBEINGUPGRADED",
            ),
            (plan.upgrade_code, plan.version, None, None, 258, None, "NEWERVERSIONDETECTED"),
        ],
    )
    cabinet = msilib.CAB("product")
    source = msilib.Directory(
        database,
        cabinet,
        None,
        str(plan.bundle_root.resolve()),
        "TARGETDIR",
        "SourceDir",
    )
    program_files = msilib.Directory(
        database,
        cabinet,
        source,
        "",
        "ProgramFiles64Folder",
        ".",
    )
    install = msilib.Directory(
        database,
        cabinet,
        program_files,
        "",
        "INSTALLDIR",
        "NETVER~1|NetVerify Studio",
    )
    feature = msilib.Feature(
        database,
        "Complete",
        "NetVerify Studio",
        "Windows-native network verification workbench",
        1,
        directory=install.logical,
    )
    feature.set_current()
    directories = {PurePosixPath("."): install}
    main_file_id: str | None = None
    main_component_id: str | None = None
    program_menu = None
    menu = None
    directory = None
    package_files = (
        *(item.path for item in manifest.files),
        "bundle-manifest.json",
        "bundle-manifest.sha256",
    )
    for file_path in sorted(package_files, key=str.casefold):
        relative = PurePosixPath(file_path)
        directory = _source_directory(database, cabinet, install, directories, relative.parent)
        component_id = f"C_{hashlib.sha256(file_path.encode()).hexdigest()[:24]}"
        component_guid = _guid(f"{plan.kind.value}:component:{file_path.casefold()}")
        directory.start_component(
            component=component_id,
            feature=feature,
            flags=0,
            keyfile=relative.name,
            uuid=component_guid,
        )
        file_id = directory.add_file(relative.name)
        if relative.name.casefold() == "netverifystudio.exe":
            main_file_id = file_id
            main_component_id = component_id
    if plan.kind is PackageKind.MAIN:
        if main_file_id is None or main_component_id is None:
            raise WindowsPackageError(
                "PACKAGE_MAIN_ENTRYPOINT_MISSING",
                "main MSI requires NetVerifyStudio.exe",
            )
        program_menu = msilib.Directory(
            database,
            cabinet,
            source,
            "",
            "ProgramMenuFolder",
            ".",
        )
        menu = msilib.Directory(
            database,
            cabinet,
            program_menu,
            "",
            "NetVerifyMenu",
            "NETVER~1|NetVerify Studio",
        )
        msilib.add_data(
            database,
            "Shortcut",
            [
                (
                    "NetVerifyStudioShortcut",
                    menu.logical,
                    "NETVER~1|NetVerify Studio",
                    main_component_id,
                    f"[#{main_file_id}]",
                    None,
                    "NetVerify Studio",
                    None,
                    None,
                    None,
                    1,
                    install.logical,
                )
            ],
        )
    cabinet.commit(database)
    database.Commit()
    msilib.current_feature = None
    directories.clear()
    source = program_files = install = program_menu = menu = directory = None
    database = None
    gc.collect()
    receipt = verify_msi_package(destination)
    if (
        receipt.product_code != plan.product_code
        or receipt.upgrade_code != plan.upgrade_code
        or receipt.package_code != package_code
        or receipt.bundle_manifest_sha256 != manifest.sha256
        or receipt.file_count != len(package_files)
    ):
        raise WindowsPackageError(
            "PACKAGE_BUILD_RECEIPT_MISMATCH",
            "built MSI identity or file inventory differs from its build plan",
        )
    return MsiBuildReceipt(
        package_path=str(destination),
        package_sha256=receipt.package_sha256,
        package_size=receipt.package_size,
        product_code=receipt.product_code,
        upgrade_code=receipt.upgrade_code,
        package_code=receipt.package_code,
        bundle_manifest_sha256=manifest.sha256,
        file_count=receipt.file_count,
        embedded_cabinet=receipt.embedded_cabinet,
        minimum_windows_build=plan.minimum_windows_build,
        kind=plan.kind,
    )


def build_signed_msi_package(
    plan: MsiPackagePlan,
    signer: PackageSigner,
) -> tuple[MsiBuildReceipt, PackageSignatureEvidence]:
    receipt = build_msi_package(plan)
    signer.sign(Path(receipt.package_path))
    signed = verify_msi_package(Path(receipt.package_path))
    evidence = inspect_authenticode_package(Path(receipt.package_path))
    if evidence.package_sha256 != signed.package_sha256:
        raise WindowsPackageError(
            "PACKAGE_SIGNATURE_HASH_MISMATCH",
            "Authenticode evidence does not bind the signed MSI bytes",
        )
    return (
        MsiBuildReceipt(
            package_path=receipt.package_path,
            package_sha256=signed.package_sha256,
            package_size=signed.package_size,
            product_code=signed.product_code,
            upgrade_code=signed.upgrade_code,
            package_code=signed.package_code,
            bundle_manifest_sha256=receipt.bundle_manifest_sha256,
            file_count=signed.file_count,
            embedded_cabinet=signed.embedded_cabinet,
            minimum_windows_build=receipt.minimum_windows_build,
            kind=receipt.kind,
        ),
        evidence,
    )


def verify_msi_package(path: Path) -> MsiBuildReceipt:
    target = path.resolve()
    package_hash = _file_hash(target)
    database = _msi.OpenDatabase(str(target), _msi.MSIDBOPEN_READONLY)
    properties = _query_pairs(database, "Property", "Property", "Value")
    product_code = properties.get("ProductCode")
    upgrade_code = properties.get("UpgradeCode")
    manifest_hash = properties.get("NETVERIFY_BUNDLE_MANIFEST_SHA256")
    minimum_build = properties.get("NETVERIFY_MIN_WINDOWS_BUILD")
    if (
        product_code is None
        or upgrade_code is None
        or manifest_hash is None
        or minimum_build is None
    ):
        raise WindowsPackageError(
            "PACKAGE_DATABASE_INVALID",
            "MSI is missing product, upgrade, bundle, or Windows build properties",
        )
    try:
        _hash(manifest_hash, "MSI bundle manifest hash")
    except ValueError as cause:
        raise WindowsPackageError(
            "PACKAGE_BUNDLE_MANIFEST_HASH_INVALID",
            "MSI bundle manifest hash property is invalid",
        ) from cause
    launch_conditions = _query_column(database, "LaunchCondition", "Condition")
    if "VersionNT64" not in launch_conditions or not any(
        item.startswith("NETVERIFY_WINDOWS_BUILD >= ") for item in launch_conditions
    ):
        raise WindowsPackageError(
            "PACKAGE_LAUNCH_CONDITION_MISSING",
            "MSI must reject unsupported OS and architecture before installation",
        )
    media_cabinets = _query_column(database, "Media", "Cabinet")
    file_count = _query_count(database, "File")
    summary = database.GetSummaryInformation(0)
    package_code = _decode_summary(summary.GetProperty(msilib.PID_REVNUMBER))
    database = None
    try:
        kind = next(item for item in PackageKind if upgrade_code == _UPGRADE_CODES[item.value])
    except StopIteration as cause:
        raise WindowsPackageError(
            "PACKAGE_UPGRADE_CODE_UNKNOWN",
            "MSI upgrade code is not owned by a NetVerify Studio package",
        ) from cause
    return MsiBuildReceipt(
        package_path=str(target),
        package_sha256=package_hash,
        package_size=target.stat().st_size,
        product_code=product_code,
        upgrade_code=upgrade_code,
        package_code=package_code,
        bundle_manifest_sha256=manifest_hash,
        file_count=file_count,
        embedded_cabinet="#product" in media_cabinets,
        minimum_windows_build=int(minimum_build),
        kind=kind,
    )


def inspect_authenticode_package(path: Path) -> PackageSignatureEvidence:
    target = path.resolve()
    package_hash = _file_hash(target)
    script = (
        "$s=Get-AuthenticodeSignature -LiteralPath $args[0];"
        "$c=$s.SignerCertificate;"
        "if($null -eq $c){throw 'Signer certificate missing'};"
        "[ordered]@{status=$s.Status.ToString();publisher=$c.Subject;"
        "thumbprint=$c.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)}"
        "|ConvertTo-Json -Compress"
    )
    completed = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, str(target)],
        check=False,
        capture_output=True,
        timeout=15,
    )
    if completed.returncode != 0 or len(completed.stdout) > 64 * 1024:
        raise WindowsPackageError(
            "PACKAGE_AUTHENTICODE_INSPECTION_FAILED",
            "Authenticode inspection failed",
        )
    try:
        result = json.loads(completed.stdout)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise WindowsPackageError(
            "PACKAGE_AUTHENTICODE_INSPECTION_FAILED",
            "Authenticode inspection returned invalid data",
        ) from cause
    if (
        not isinstance(result, dict)
        or set(result) != {"publisher", "status", "thumbprint"}
        or result["status"] != "Valid"
    ):
        raise WindowsPackageError(
            "PACKAGE_SIGNATURE_INVALID",
            "MSI Authenticode signature is not valid",
        )
    receipt_payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    return PackageSignatureEvidence(
        package_sha256=package_hash,
        signature_receipt_sha256=hashlib.sha256(receipt_payload).hexdigest(),
        publisher=result["publisher"],
        certificate_thumbprint_sha256=result["thumbprint"].casefold(),
        verification_provider="PowerShell Get-AuthenticodeSignature",
        verified_at_ns=time.time_ns(),
    )


def validate_package_host(
    observed: ObservedPackageHost,
    supported: SupportedPackageHostMatrix,
) -> None:
    if observed.architecture != "x86_64":
        raise WindowsPackageError(
            "PACKAGE_HOST_ARCHITECTURE_UNSUPPORTED",
            "MSI supports only Windows x64",
        )
    if (
        observed.edition not in supported.editions
        or observed.build not in supported.builds
        or observed.locale not in supported.locales
        or observed.gpo_profile_sha256 not in supported.gpo_profile_hashes
        or (supported.require_ipv4 and not observed.ipv4_enabled)
        or (supported.require_ipv6 and not observed.ipv6_enabled)
    ):
        raise WindowsPackageError(
            "PACKAGE_HOST_MATRIX_UNSUPPORTED",
            "host edition/build/GPO/locale/IP matrix is not release-approved",
        )


def execute_package_lifecycle(
    plan: PackageLifecyclePlan,
    adapter: PackageLifecycleAdapter,
) -> PackageLifecycleReceipt:
    validate_package_host(plan.host, plan.supported_hosts)
    if plan.host.build < plan.package.minimum_windows_build:
        raise WindowsPackageError(
            "PACKAGE_HOST_BUILD_UNSUPPORTED",
            "host build is below the package minimum Windows build",
        )
    _verify_package_receipt(plan.package)
    current_signature = inspect_authenticode_package(Path(plan.package.package_path))
    signature_fields = (
        "package_sha256",
        "signature_receipt_sha256",
        "publisher",
        "certificate_thumbprint_sha256",
        "verification_provider",
        "status",
    )
    if any(
        getattr(current_signature, field) != getattr(plan.signature, field)
        for field in signature_fields
    ):
        raise WindowsPackageError(
            "PACKAGE_SIGNATURE_RECEIPT_MISMATCH",
            "current Authenticode evidence differs from the approved signature receipt",
        )
    owner_id = f"netverify-studio-{plan.package.kind.value}"
    for resource in plan.owned_resources:
        if resource.owner_id != owner_id:
            raise WindowsPackageError(
                "PACKAGE_RESOURCE_OWNER_MISMATCH",
                "uninstall may remove only package-owned resources",
            )
        if resource.path is not None and _inside_preserved(
            resource.path,
            plan.project_root,
            plan.vault_root,
        ):
            raise WindowsPackageError(
                "PACKAGE_USER_DATA_DELETE_FORBIDDEN",
                "project and vault data must be preserved by default",
            )
    command = _msiexec_command(plan)
    drain: WriterDrainReceipt | None = None
    backup: UpgradeBackupReceipt | None = None
    migration: MigrationReceipt | None = None
    removed: tuple[str, ...] = ()
    if plan.operation is PackageOperation.UPGRADE:
        drain = adapter.drain_writers(owner_id)
        if drain.owner_id != owner_id:
            raise WindowsPackageError(
                "PACKAGE_WRITER_DRAIN_OWNER_MISMATCH",
                "writer drain receipt owner does not match package owner",
            )
        backup = adapter.create_closed_backup(owner_id)
        if backup.owner_id != owner_id:
            raise WindowsPackageError(
                "PACKAGE_BACKUP_OWNER_MISMATCH",
                "upgrade backup receipt owner does not match package owner",
            )
        try:
            migration = adapter.migrate(owner_id, backup)
            if migration.before_state_sha256 != backup.source_state_sha256:
                raise WindowsPackageError(
                    "PACKAGE_MIGRATION_SOURCE_MISMATCH",
                    "migration did not start from the closed backup source state",
                )
            exit_code = adapter.run_msiexec(command)
            if exit_code not in {0, 3010}:
                raise WindowsPackageError(
                    "PACKAGE_MSIEXEC_FAILED",
                    f"upgrade msiexec failed with exit code {exit_code}",
                )
        except BaseException:
            adapter.restore_backup(owner_id, backup)
            raise
    else:
        exit_code = adapter.run_msiexec(command)
        if exit_code not in {0, 3010}:
            raise WindowsPackageError(
                "PACKAGE_MSIEXEC_FAILED",
                f"{plan.operation.value} msiexec failed with exit code {exit_code}",
            )
        if plan.operation is PackageOperation.UNINSTALL:
            removed = adapter.remove_owned_resources(owner_id, plan.owned_resources)
            expected = tuple(sorted(item.resource_id for item in plan.owned_resources))
            if tuple(sorted(removed)) != expected:
                raise WindowsPackageError(
                    "PACKAGE_RESOURCE_CLEANUP_INCOMPLETE",
                    "uninstall did not clean the exact package-owned resource set",
                )
    return PackageLifecycleReceipt(
        operation=plan.operation,
        command=command,
        exit_code=exit_code,
        writer_drain_sha256=None if drain is None else drain.receipt_sha256,
        backup_sha256=None if backup is None else backup.backup_sha256,
        migration_id=None if migration is None else migration.migration_id,
        preserved_roots=(str(plan.project_root.resolve()), str(plan.vault_root.resolve())),
        removed_resource_ids=tuple(sorted(removed)),
    )


def _add_standard_sequences(database) -> None:
    for table, records in (
        ("AdminExecuteSequence", msi_sequence.AdminExecuteSequence),
        ("AdminUISequence", msi_sequence.AdminUISequence),
        ("AdvtExecuteSequence", msi_sequence.AdvtExecuteSequence),
        ("InstallExecuteSequence", msi_sequence.InstallExecuteSequence),
        ("InstallUISequence", msi_sequence.InstallUISequence),
    ):
        msilib.add_data(database, table, records)


def _source_directory(database, cabinet, install, directories, relative):
    if relative == PurePosixPath("."):
        return install
    current = PurePosixPath(".")
    parent = install
    for part in relative.parts:
        current /= part
        if current not in directories:
            short = parent.make_short(part)
            default = short if short == part else f"{short}|{part}"
            directories[current] = msilib.Directory(
                database,
                cabinet,
                parent,
                part,
                f"D_{hashlib.sha256(current.as_posix().encode()).hexdigest()[:24]}",
                default,
            )
        parent = directories[current]
    return parent


def _reset_msilib_state() -> None:
    msilib._directories.clear()
    msilib.current_feature = None


def _query_pairs(database, table: str, key: str, value: str) -> dict[str, str]:
    view = database.OpenView(f"SELECT `{key}`, `{value}` FROM `{table}`")
    view.Execute(None)
    result: dict[str, str] = {}
    while record := view.Fetch():
        result[record.GetString(1)] = record.GetString(2)
    return result


def _query_column(database, table: str, column: str) -> tuple[str, ...]:
    view = database.OpenView(f"SELECT `{column}` FROM `{table}`")
    view.Execute(None)
    result: list[str] = []
    while record := view.Fetch():
        result.append(record.GetString(1))
    return tuple(result)


def _query_count(database, table: str) -> int:
    view = database.OpenView(f"SELECT `File` FROM `{table}`")
    view.Execute(None)
    count = 0
    while view.Fetch():
        count += 1
    return count


def _decode_summary(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("ascii")
    if isinstance(value, str):
        return value
    raise WindowsPackageError("PACKAGE_SUMMARY_INVALID", "MSI package code is invalid")


def _msiexec_command(plan: PackageLifecyclePlan) -> tuple[str, ...]:
    package_path = plan.package.package_path
    common = ("/qn", "/norestart", "/L*V", str(plan.log_path.resolve()))
    if plan.operation in {PackageOperation.INSTALL, PackageOperation.UPGRADE}:
        return ("msiexec.exe", "/i", package_path, *common)
    if plan.operation is PackageOperation.REPAIR:
        return ("msiexec.exe", "/fa", package_path, *common)
    return ("msiexec.exe", "/x", plan.package.product_code, *common)


def _inside_preserved(path: Path, project_root: Path, vault_root: Path) -> bool:
    target = path.resolve()
    return any(
        target == root.resolve() or root.resolve() in target.parents
        for root in (project_root, vault_root)
    )


def _verify_package_receipt(expected: MsiBuildReceipt) -> None:
    actual = verify_msi_package(Path(expected.package_path))
    compared = (
        "package_sha256",
        "package_size",
        "product_code",
        "upgrade_code",
        "package_code",
        "file_count",
        "embedded_cabinet",
        "minimum_windows_build",
        "kind",
    )
    if any(getattr(actual, field) != getattr(expected, field) for field in compared):
        raise WindowsPackageError(
            "PACKAGE_RECEIPT_MISMATCH",
            "MSI bytes or database identity differ from the approved receipt",
        )


def _guid(value: str) -> str:
    return "{" + str(uuid.uuid5(_GUID_NAMESPACE, value)).upper() + "}"


def _file_hash(path: Path) -> str:
    if not path.is_file():
        raise WindowsPackageError("PACKAGE_FILE_MISSING", "package file is missing")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version(value: str) -> None:
    match = _VERSION.fullmatch(value)
    if match is None or any(int(item) > 65_535 for item in match.groups()):
        raise ValueError("MSI version must be three numeric fields up to 65535")


def _text(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be non-empty and trimmed")


def _hash(value: object, label: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _sorted_texts(values: tuple[str, ...], label: str) -> None:
    if not values or values != tuple(sorted(set(values), key=str.casefold)):
        raise ValueError(f"{label} must be non-empty, unique, and sorted")
    for value in values:
        _text(value, label)


def _sorted_ints(values: tuple[int, ...], label: str) -> None:
    if not values or any(isinstance(item, bool) or not isinstance(item, int) for item in values):
        raise ValueError(f"{label} must contain integers")
    if values != tuple(sorted(set(values))):
        raise ValueError(f"{label} must be unique and sorted")


def _sorted_hashes(values: tuple[str, ...], label: str) -> None:
    if not values or values != tuple(sorted(set(values))):
        raise ValueError(f"{label} must be non-empty, unique, and sorted")
    for value in values:
        _hash(value, label)
