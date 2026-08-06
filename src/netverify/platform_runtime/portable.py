"""Windows-native runtime and deterministic portable bundle contract."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import struct
import sys
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

_MANIFEST_NAME = "bundle-manifest.json"
_MANIFEST_HASH_NAME = "bundle-manifest.sha256"
_MAX_BUNDLE_FILES = 50_000
_MAX_BUNDLE_BYTES = 16 * 1024**3
_REQUIRED_ROLES = frozenset({"ui", "engine", "worker", "storage", "cli"})
_REQUIRED_ASSET_KINDS = frozenset(
    {"readme", "schema", "fixture", "profile", "manifest_verifier", "dependency_licenses"}
)
_REQUIRED_DEPENDENCIES = frozenset(
    {"cpython", "pyside6", "asyncssh", "cryptography", "duckdb", "pyarrow", "pyyaml"}
)


class PlatformRuntimeError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class RuntimeRole(str, Enum):
    UI = "ui"
    ENGINE = "engine"
    WORKER = "worker"
    STORAGE = "storage"
    CLI = "cli"


@dataclass(frozen=True, slots=True)
class RuntimeProbe:
    python_implementation: str
    python_major: int
    python_minor: int
    pointer_bits: int
    os_system: str
    windows_build: int | None
    wsl_detected: bool
    container_detected: bool
    executable_sha256: str

    def __post_init__(self) -> None:
        _text(self.python_implementation, "python_implementation")
        _positive_int(self.python_major, "python_major")
        _nonnegative_int(self.python_minor, "python_minor")
        _positive_int(self.pointer_bits, "pointer_bits")
        _text(self.os_system, "os_system")
        if self.windows_build is not None:
            _positive_int(self.windows_build, "windows_build")
        if not isinstance(self.wsl_detected, bool) or not isinstance(self.container_detected, bool):
            raise TypeError("runtime environment flags must be booleans")
        _sha256(self.executable_sha256, "executable_sha256")


@dataclass(frozen=True, slots=True)
class BundleFile:
    path: str
    size: int
    sha256: str

    def __post_init__(self) -> None:
        _relative_path(self.path, "bundle file path")
        _nonnegative_int(self.size, "bundle file size")
        _sha256(self.sha256, "bundle file sha256")


@dataclass(frozen=True, slots=True)
class BundleEntryPoint:
    role: RuntimeRole
    path: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, RuntimeRole):
            raise TypeError("entry point role must be RuntimeRole")
        _relative_path(self.path, "entry point path")


@dataclass(frozen=True, slots=True)
class BundleAsset:
    kind: str
    path: str

    def __post_init__(self) -> None:
        _text(self.kind, "asset kind")
        _relative_path(self.path, "asset path")


@dataclass(frozen=True, slots=True)
class BundledDependency:
    name: str
    version: str
    license_id: str
    files: tuple[str, ...]
    license_files: tuple[str, ...]

    def __post_init__(self) -> None:
        _text(self.name, "dependency name")
        _text(self.version, "dependency version")
        _text(self.license_id, "dependency license_id")
        _sorted_paths(self.files, "dependency files")
        _sorted_paths(self.license_files, "dependency license_files")


@dataclass(frozen=True, slots=True)
class OptionalInteropOracle:
    oracle_id: str
    platform: str
    bundled: bool
    required_for_product_runtime: bool

    def __post_init__(self) -> None:
        _text(self.oracle_id, "oracle_id")
        _text(self.platform, "oracle platform")
        if not isinstance(self.bundled, bool) or not isinstance(
            self.required_for_product_runtime, bool
        ):
            raise TypeError("oracle flags must be booleans")
        if self.bundled or self.required_for_product_runtime:
            raise PlatformRuntimeError(
                "PLATFORM_ORACLE_RUNTIME_DEPENDENCY_FORBIDDEN",
                "interop oracles must be optional and outside the product bundle",
            )


@dataclass(frozen=True, slots=True)
class PortableBundleManifest:
    schema_version: str
    product: str
    version: str
    build_id: str
    target_os: str
    target_architecture: str
    python_abi: str
    bundle_mode: str
    offline_capable: bool
    data_root_policy: str
    windows_optional_features: tuple[str, ...]
    external_runtime_endpoints: tuple[str, ...]
    entry_points: tuple[BundleEntryPoint, ...]
    assets: tuple[BundleAsset, ...]
    dependencies: tuple[BundledDependency, ...]
    optional_interop_oracles: tuple[OptionalInteropOracle, ...]
    files: tuple[BundleFile, ...]

    def __post_init__(self) -> None:
        if self.schema_version != "netverify-portable-bundle/v1":
            raise PlatformRuntimeError(
                "PLATFORM_MANIFEST_SCHEMA_UNSUPPORTED",
                "portable bundle manifest schema is unsupported",
            )
        for value, label in (
            (self.product, "product"),
            (self.version, "version"),
            (self.build_id, "build_id"),
        ):
            _text(value, label)
        if self.target_os != "windows" or self.target_architecture != "x86_64":
            raise PlatformRuntimeError(
                "PLATFORM_TARGET_UNSUPPORTED",
                "V1 portable bundle target must be Windows x64",
            )
        if self.python_abi != "cp312":
            raise PlatformRuntimeError(
                "PLATFORM_PYTHON_ABI_UNSUPPORTED",
                "V1 portable bundle must contain CPython 3.12",
            )
        if self.bundle_mode != "one-dir" or self.offline_capable is not True:
            raise PlatformRuntimeError(
                "PLATFORM_BUNDLE_MODE_INVALID",
                "V1 requires an offline-capable one-dir bundle",
            )
        if self.data_root_policy != "localappdata-or-user-local-fixed-workspace":
            raise PlatformRuntimeError(
                "PLATFORM_DATA_ROOT_POLICY_INVALID",
                "user data must remain outside the program directory",
            )
        if self.windows_optional_features:
            raise PlatformRuntimeError(
                "PLATFORM_WINDOWS_FEATURE_DEPENDENCY_FORBIDDEN",
                "Windows optional features cannot be product runtime dependencies",
            )
        if self.external_runtime_endpoints:
            raise PlatformRuntimeError(
                "PLATFORM_EXTERNAL_RUNTIME_DEPENDENCY_FORBIDDEN",
                "portable product runtime cannot require external endpoints",
            )
        _typed_unique_sorted(self.entry_points, "entry_points", lambda item: item.role.value)
        if {item.role.value for item in self.entry_points} != _REQUIRED_ROLES:
            raise PlatformRuntimeError(
                "PLATFORM_ENTRYPOINT_COVERAGE_INVALID",
                "bundle must expose UI, Engine, worker, storage, and CLI processes",
            )
        if len({item.path.casefold() for item in self.entry_points}) != len(self.entry_points):
            raise PlatformRuntimeError(
                "PLATFORM_ENTRYPOINT_PROCESS_BOUNDARY_INVALID",
                "each product process role must have a distinct bundle entry point",
            )
        _typed_unique_sorted(
            self.assets,
            "assets",
            lambda item: (item.kind, item.path),
        )
        if not _REQUIRED_ASSET_KINDS.issubset({item.kind for item in self.assets}):
            raise PlatformRuntimeError(
                "PLATFORM_ASSET_COVERAGE_INVALID",
                "bundle is missing a required readme/schema/fixture/profile/verifier/license asset",
            )
        if not any(
            item.kind == "readme" and item.path == "README_FIRST.md" for item in self.assets
        ):
            raise PlatformRuntimeError(
                "PLATFORM_README_FIRST_MISSING",
                "README_FIRST.md must be a declared bundle asset",
            )
        _typed_unique_sorted(
            self.dependencies,
            "dependencies",
            lambda item: item.name.casefold(),
        )
        dependency_names = {item.name.casefold() for item in self.dependencies}
        if not _REQUIRED_DEPENDENCIES.issubset(dependency_names):
            raise PlatformRuntimeError(
                "PLATFORM_DEPENDENCY_COVERAGE_INVALID",
                "bundle dependency inventory does not include every required runtime",
            )
        if any(
            not isinstance(item, OptionalInteropOracle) for item in self.optional_interop_oracles
        ):
            raise TypeError("optional_interop_oracles has an invalid item")
        if self.optional_interop_oracles:
            _typed_unique_sorted(
                self.optional_interop_oracles,
                "optional_interop_oracles",
                lambda item: item.oracle_id,
            )
        _typed_unique_sorted(self.files, "files", lambda item: item.path.casefold())
        file_paths = {item.path for item in self.files}
        referenced = {
            *(item.path for item in self.entry_points),
            *(item.path for item in self.assets),
            *(path for item in self.dependencies for path in item.files),
            *(path for item in self.dependencies for path in item.license_files),
        }
        missing = sorted(referenced.difference(file_paths))
        if missing:
            raise PlatformRuntimeError(
                "PLATFORM_MANIFEST_FILE_MISSING",
                f"manifest references a missing bundle file: {missing[0]}",
            )
        unclassified = sorted(file_paths.difference(referenced))
        if unclassified:
            raise PlatformRuntimeError(
                "PLATFORM_BUNDLE_FILE_UNCLASSIFIED",
                f"bundle file is absent from product/asset/dependency inventory: {unclassified[0]}",
            )

    @property
    def sha256(self) -> str:
        return hashlib.sha256(manifest_bytes(self)).hexdigest()


@dataclass(frozen=True, slots=True)
class RuntimeProcessReceipt:
    role: RuntimeRole
    pid: int
    runtime_probe: RuntimeProbe

    def __post_init__(self) -> None:
        if not isinstance(self.role, RuntimeRole):
            raise TypeError("process role must be RuntimeRole")
        _positive_int(self.pid, "process pid")
        if not isinstance(self.runtime_probe, RuntimeProbe):
            raise TypeError("runtime_probe must be RuntimeProbe")


@dataclass(frozen=True, slots=True)
class OfflineSmokeReceipt:
    processes: tuple[RuntimeProcessReceipt, ...]
    health_ok: bool
    loopback_syslog_ok: bool
    external_endpoint_requests: tuple[str, ...]
    linux_runtime_requests: tuple[str, ...]
    program_directory_writes: tuple[str, ...]
    program_root: str
    data_root: str

    def __post_init__(self) -> None:
        if any(not isinstance(item, RuntimeProcessReceipt) for item in self.processes):
            raise TypeError("processes must contain RuntimeProcessReceipt values")
        _typed_unique_sorted(self.processes, "processes", lambda item: item.role.value)
        if len({item.pid for item in self.processes}) != len(self.processes):
            raise PlatformRuntimeError(
                "PLATFORM_PROCESS_ISOLATION_INVALID",
                "UI, Engine, worker, storage, and CLI must use distinct process IDs",
            )
        for value, label in (
            (self.health_ok, "health_ok"),
            (self.loopback_syslog_ok, "loopback_syslog_ok"),
        ):
            if not isinstance(value, bool):
                raise TypeError(f"{label} must be bool")
        _sorted_texts(self.external_endpoint_requests, "external_endpoint_requests")
        _sorted_texts(self.linux_runtime_requests, "linux_runtime_requests")
        _sorted_texts(self.program_directory_writes, "program_directory_writes")
        _text(self.program_root, "program_root")
        _text(self.data_root, "data_root")


@dataclass(frozen=True, slots=True)
class PortableArchiveReceipt:
    archive_sha256: str
    archive_size: int
    manifest_sha256: str
    file_count: int


def capture_runtime_probe(executable: Path | None = None) -> RuntimeProbe:
    target = Path(sys.executable if executable is None else executable)
    if not target.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_EXECUTABLE_MISSING",
            "runtime executable does not exist",
        )
    windows_build = None
    if sys.platform == "win32":
        windows_build = sys.getwindowsversion().build
    env_keys = {key.casefold() for key in os.environ}
    wsl = "wsl_interop" in env_keys or "microsoft" in platform.release().casefold()
    container = any(
        key in env_keys for key in {"container", "container_id", "kubernetes_service_host"}
    )
    return RuntimeProbe(
        python_implementation=sys.implementation.name,
        python_major=sys.version_info.major,
        python_minor=sys.version_info.minor,
        pointer_bits=struct.calcsize("P") * 8,
        os_system=platform.system(),
        windows_build=windows_build,
        wsl_detected=wsl,
        container_detected=container,
        executable_sha256=_file_hash(target),
    )


def validate_runtime_probe(probe: RuntimeProbe) -> str:
    if probe.python_implementation.casefold() != "cpython" or (
        probe.python_major,
        probe.python_minor,
    ) != (3, 12):
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_PYTHON_INVALID",
            "product processes must use CPython 3.12",
        )
    if probe.pointer_bits != 64:
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_ARCH_INVALID",
            "product processes must use a 64-bit runtime",
        )
    if probe.os_system != "Windows" or probe.windows_build is None:
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_OS_INVALID",
            "product runtime must be native Windows",
        )
    if probe.wsl_detected or probe.container_detected:
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_VIRTUALIZATION_FORBIDDEN",
            "WSL and containers cannot host the product runtime",
        )
    return "windows11-baseline" if probe.windows_build >= 22_000 else "best-effort-windows"


def runtime_probe_payload(probe: RuntimeProbe) -> dict[str, object]:
    if not isinstance(probe, RuntimeProbe):
        raise TypeError("probe must be RuntimeProbe")
    return {
        "container_detected": probe.container_detected,
        "executable_sha256": probe.executable_sha256,
        "os_system": probe.os_system,
        "pointer_bits": probe.pointer_bits,
        "python_implementation": probe.python_implementation,
        "python_major": probe.python_major,
        "python_minor": probe.python_minor,
        "windows_build": probe.windows_build,
        "wsl_detected": probe.wsl_detected,
    }


def load_runtime_probe(value: object) -> RuntimeProbe:
    fields = {
        "container_detected",
        "executable_sha256",
        "os_system",
        "pointer_bits",
        "python_implementation",
        "python_major",
        "python_minor",
        "windows_build",
        "wsl_detected",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_PROBE_INVALID",
            "runtime probe payload fields are incomplete or unknown",
        )
    try:
        return RuntimeProbe(**value)
    except (TypeError, ValueError) as cause:
        raise PlatformRuntimeError(
            "PLATFORM_RUNTIME_PROBE_INVALID",
            "runtime probe payload contains an invalid value",
        ) from cause


def create_manifest(
    root: Path,
    *,
    version: str,
    build_id: str,
    entry_points: tuple[BundleEntryPoint, ...],
    assets: tuple[BundleAsset, ...],
    dependencies: tuple[BundledDependency, ...],
    optional_interop_oracles: tuple[OptionalInteropOracle, ...] = (),
) -> PortableBundleManifest:
    return PortableBundleManifest(
        schema_version="netverify-portable-bundle/v1",
        product="NetVerify Studio",
        version=version,
        build_id=build_id,
        target_os="windows",
        target_architecture="x86_64",
        python_abi="cp312",
        bundle_mode="one-dir",
        offline_capable=True,
        data_root_policy="localappdata-or-user-local-fixed-workspace",
        windows_optional_features=(),
        external_runtime_endpoints=(),
        entry_points=entry_points,
        assets=assets,
        dependencies=dependencies,
        optional_interop_oracles=optional_interop_oracles,
        files=inventory_bundle(root),
    )


def inventory_bundle(root: Path) -> tuple[BundleFile, ...]:
    resolved = _bundle_root(root)
    records: list[BundleFile] = []
    total = 0
    seen_casefold: set[str] = set()
    for path in sorted(resolved.rglob("*"), key=lambda item: item.as_posix().casefold()):
        if path.is_symlink():
            raise PlatformRuntimeError(
                "PLATFORM_BUNDLE_LINK_FORBIDDEN",
                "portable bundle cannot contain symbolic links or junction entries",
            )
        if not path.is_file():
            continue
        relative = path.relative_to(resolved).as_posix()
        if relative in {_MANIFEST_NAME, _MANIFEST_HASH_NAME}:
            continue
        _relative_path(relative, "bundle file path")
        folded = relative.casefold()
        if folded in seen_casefold:
            raise PlatformRuntimeError(
                "PLATFORM_BUNDLE_CASE_COLLISION",
                "portable bundle paths collide under Windows case folding",
            )
        seen_casefold.add(folded)
        size = path.stat().st_size
        total += size
        if len(records) >= _MAX_BUNDLE_FILES or total > _MAX_BUNDLE_BYTES:
            raise PlatformRuntimeError(
                "PLATFORM_BUNDLE_LIMIT_EXCEEDED",
                "portable bundle exceeds its file-count or byte bound",
            )
        records.append(BundleFile(relative, size, _file_hash(path)))
    if not records:
        raise PlatformRuntimeError("PLATFORM_BUNDLE_EMPTY", "portable bundle is empty")
    return tuple(sorted(records, key=lambda item: item.path.casefold()))


def write_manifest(root: Path, manifest: PortableBundleManifest) -> None:
    resolved = _bundle_root(root)
    if inventory_bundle(resolved) != manifest.files:
        raise PlatformRuntimeError(
            "PLATFORM_BUNDLE_CONTENT_CHANGED",
            "bundle content differs from the manifest inventory",
        )
    payload = manifest_bytes(manifest)
    _atomic_write(resolved / _MANIFEST_NAME, payload)
    _atomic_write(resolved / _MANIFEST_HASH_NAME, f"{manifest.sha256}\n".encode())


def load_manifest(payload: bytes) -> PortableBundleManifest:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_INVALID",
            "portable manifest is not valid UTF-8 JSON",
        ) from cause
    if not isinstance(value, dict):
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_INVALID",
            "portable manifest root must be an object",
        )
    expected = {
        "assets",
        "build_id",
        "bundle_mode",
        "data_root_policy",
        "dependencies",
        "entry_points",
        "external_runtime_endpoints",
        "files",
        "offline_capable",
        "optional_interop_oracles",
        "product",
        "python_abi",
        "schema_version",
        "target_architecture",
        "target_os",
        "version",
        "windows_optional_features",
    }
    if set(value) != expected:
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_FIELDS_INVALID",
            "portable manifest fields are incomplete or unknown",
        )
    try:
        return PortableBundleManifest(
            schema_version=value["schema_version"],
            product=value["product"],
            version=value["version"],
            build_id=value["build_id"],
            target_os=value["target_os"],
            target_architecture=value["target_architecture"],
            python_abi=value["python_abi"],
            bundle_mode=value["bundle_mode"],
            offline_capable=value["offline_capable"],
            data_root_policy=value["data_root_policy"],
            windows_optional_features=_string_tuple(value["windows_optional_features"]),
            external_runtime_endpoints=_string_tuple(value["external_runtime_endpoints"]),
            entry_points=tuple(
                BundleEntryPoint(RuntimeRole(item["role"]), item["path"])
                for item in _object_list(value["entry_points"], {"path", "role"})
            ),
            assets=tuple(
                BundleAsset(item["kind"], item["path"])
                for item in _object_list(value["assets"], {"kind", "path"})
            ),
            dependencies=tuple(
                BundledDependency(
                    item["name"],
                    item["version"],
                    item["license_id"],
                    _string_tuple(item["files"]),
                    _string_tuple(item["license_files"]),
                )
                for item in _object_list(
                    value["dependencies"],
                    {"files", "license_files", "license_id", "name", "version"},
                )
            ),
            optional_interop_oracles=tuple(
                OptionalInteropOracle(
                    item["oracle_id"],
                    item["platform"],
                    item["bundled"],
                    item["required_for_product_runtime"],
                )
                for item in _object_list(
                    value["optional_interop_oracles"],
                    {
                        "bundled",
                        "oracle_id",
                        "platform",
                        "required_for_product_runtime",
                    },
                )
            ),
            files=tuple(
                BundleFile(item["path"], item["size"], item["sha256"])
                for item in _object_list(value["files"], {"path", "sha256", "size"})
            ),
        )
    except (KeyError, TypeError, ValueError) as cause:
        if isinstance(cause, PlatformRuntimeError):
            raise
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_INVALID",
            "portable manifest contains an invalid value",
        ) from cause


def verify_bundle(root: Path) -> PortableBundleManifest:
    resolved = _bundle_root(root)
    manifest_path = resolved / _MANIFEST_NAME
    hash_path = resolved / _MANIFEST_HASH_NAME
    if not manifest_path.is_file() or not hash_path.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_MISSING",
            "portable bundle manifest or hash sidecar is missing",
        )
    payload = manifest_path.read_bytes()
    manifest = load_manifest(payload)
    expected_hash = _read_hash_sidecar(hash_path.read_bytes())
    actual_hash = hashlib.sha256(payload).hexdigest()
    if actual_hash != expected_hash or actual_hash != manifest.sha256:
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_HASH_MISMATCH",
            "portable bundle manifest hash does not match",
        )
    actual_files = inventory_bundle(resolved)
    if actual_files != manifest.files:
        raise PlatformRuntimeError(
            "PLATFORM_BUNDLE_CONTENT_MISMATCH",
            "portable bundle file inventory or hash differs from the manifest",
        )
    return manifest


def create_portable_zip(root: Path, destination: Path) -> PortableArchiveReceipt:
    resolved = _bundle_root(root)
    manifest = verify_bundle(resolved)
    target = destination.resolve()
    if target == resolved or resolved in target.parents:
        raise PlatformRuntimeError(
            "PLATFORM_ARCHIVE_DESTINATION_INVALID",
            "portable ZIP must be written outside the staged one-dir bundle",
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f"{target.name}.partial")
    try:
        with zipfile.ZipFile(
            temporary,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
            strict_timestamps=True,
        ) as archive:
            for path in sorted(resolved.rglob("*"), key=lambda item: item.as_posix().casefold()):
                if not path.is_file():
                    continue
                relative = path.relative_to(resolved).as_posix()
                info = zipfile.ZipInfo(relative, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(info, path.read_bytes(), compresslevel=9)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    receipt = verify_portable_zip(target)
    if receipt.manifest_sha256 != manifest.sha256:
        raise PlatformRuntimeError(
            "PLATFORM_ARCHIVE_MANIFEST_MISMATCH",
            "portable ZIP manifest differs from the staged one-dir bundle",
        )
    return receipt


def verify_portable_zip(path: Path) -> PortableArchiveReceipt:
    target = path.resolve()
    if not target.is_file():
        raise PlatformRuntimeError("PLATFORM_ARCHIVE_MISSING", "portable ZIP is missing")
    try:
        with zipfile.ZipFile(target, "r") as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if (
                len(infos) > _MAX_BUNDLE_FILES + 2
                or sum(info.file_size for info in infos) > _MAX_BUNDLE_BYTES
            ):
                raise PlatformRuntimeError(
                    "PLATFORM_ARCHIVE_LIMIT_EXCEEDED",
                    "portable ZIP exceeds its file-count or expanded-byte bound",
                )
            if len(names) != len(set(name.casefold() for name in names)):
                raise PlatformRuntimeError(
                    "PLATFORM_ARCHIVE_PATH_COLLISION",
                    "portable ZIP contains duplicate or case-colliding paths",
                )
            for info in infos:
                _relative_path(info.filename, "archive path")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK or info.is_dir():
                    raise PlatformRuntimeError(
                        "PLATFORM_ARCHIVE_ENTRY_INVALID",
                        "portable ZIP must contain regular files only",
                    )
            by_name = {info.filename: info for info in infos}
            if _MANIFEST_NAME not in by_name or _MANIFEST_HASH_NAME not in by_name:
                raise PlatformRuntimeError(
                    "PLATFORM_MANIFEST_MISSING",
                    "portable ZIP manifest or hash sidecar is missing",
                )
            payload = archive.read(_MANIFEST_NAME)
            manifest = load_manifest(payload)
            expected_hash = _read_hash_sidecar(archive.read(_MANIFEST_HASH_NAME))
            actual_hash = hashlib.sha256(payload).hexdigest()
            if expected_hash != actual_hash or manifest.sha256 != actual_hash:
                raise PlatformRuntimeError(
                    "PLATFORM_MANIFEST_HASH_MISMATCH",
                    "portable ZIP manifest hash does not match",
                )
            expected_names = {
                *(item.path for item in manifest.files),
                _MANIFEST_NAME,
                _MANIFEST_HASH_NAME,
            }
            if set(names) != expected_names:
                raise PlatformRuntimeError(
                    "PLATFORM_ARCHIVE_CONTENT_MISMATCH",
                    "portable ZIP file set differs from its manifest",
                )
            for item in manifest.files:
                content = archive.read(item.path)
                if len(content) != item.size or hashlib.sha256(content).hexdigest() != item.sha256:
                    raise PlatformRuntimeError(
                        "PLATFORM_ARCHIVE_FILE_HASH_MISMATCH",
                        f"portable ZIP file hash differs: {item.path}",
                    )
    except zipfile.BadZipFile as cause:
        raise PlatformRuntimeError(
            "PLATFORM_ARCHIVE_INVALID",
            "portable archive is not a valid ZIP",
        ) from cause
    return PortableArchiveReceipt(
        archive_sha256=_file_hash(target),
        archive_size=target.stat().st_size,
        manifest_sha256=manifest.sha256,
        file_count=len(infos),
    )


def verify_offline_smoke(receipt: OfflineSmokeReceipt) -> str:
    if {item.role.value for item in receipt.processes} != _REQUIRED_ROLES:
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_ROLE_COVERAGE_INVALID",
            "offline smoke must start every product process role",
        )
    support_levels = tuple(validate_runtime_probe(item.runtime_probe) for item in receipt.processes)
    if not receipt.health_ok or not receipt.loopback_syslog_ok:
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_FAILED",
            "offline health and loopback Syslog smoke must pass",
        )
    if receipt.external_endpoint_requests or receipt.linux_runtime_requests:
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_EXTERNAL_DEPENDENCY_DETECTED",
            "offline smoke attempted an external or Linux runtime dependency",
        )
    if receipt.program_directory_writes:
        raise PlatformRuntimeError(
            "PLATFORM_PROGRAM_DIRECTORY_MUTATED",
            "runtime must not write user data into the program directory",
        )
    program_root = Path(receipt.program_root).resolve()
    data_root = Path(receipt.data_root).resolve()
    if data_root == program_root or program_root in data_root.parents:
        raise PlatformRuntimeError(
            "PLATFORM_DATA_ROOT_INSIDE_PROGRAM",
            "user data root must be outside the portable program directory",
        )
    return (
        "windows11-baseline"
        if all(value == "windows11-baseline" for value in support_levels)
        else "best-effort-windows"
    )


def manifest_bytes(manifest: PortableBundleManifest) -> bytes:
    return json.dumps(
        _manifest_payload(manifest),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _manifest_payload(manifest: PortableBundleManifest) -> dict[str, object]:
    return {
        "assets": [{"kind": item.kind, "path": item.path} for item in manifest.assets],
        "build_id": manifest.build_id,
        "bundle_mode": manifest.bundle_mode,
        "data_root_policy": manifest.data_root_policy,
        "dependencies": [
            {
                "files": list(item.files),
                "license_files": list(item.license_files),
                "license_id": item.license_id,
                "name": item.name,
                "version": item.version,
            }
            for item in manifest.dependencies
        ],
        "entry_points": [
            {"path": item.path, "role": item.role.value} for item in manifest.entry_points
        ],
        "external_runtime_endpoints": list(manifest.external_runtime_endpoints),
        "files": [
            {"path": item.path, "sha256": item.sha256, "size": item.size} for item in manifest.files
        ],
        "offline_capable": manifest.offline_capable,
        "optional_interop_oracles": [
            {
                "bundled": item.bundled,
                "oracle_id": item.oracle_id,
                "platform": item.platform,
                "required_for_product_runtime": item.required_for_product_runtime,
            }
            for item in manifest.optional_interop_oracles
        ],
        "product": manifest.product,
        "python_abi": manifest.python_abi,
        "schema_version": manifest.schema_version,
        "target_architecture": manifest.target_architecture,
        "target_os": manifest.target_os,
        "version": manifest.version,
        "windows_optional_features": list(manifest.windows_optional_features),
    }


def _bundle_root(root: Path) -> Path:
    if not isinstance(root, Path):
        raise TypeError("bundle root must be Path")
    resolved = root.resolve()
    if not resolved.is_dir():
        raise PlatformRuntimeError(
            "PLATFORM_BUNDLE_ROOT_INVALID",
            "portable one-dir bundle root does not exist",
        )
    return resolved


def _relative_path(value: object, label: str) -> str:
    _text(value, label)
    assert isinstance(value, str)
    if "\\" in value or value.startswith("/") or ":" in value:
        raise PlatformRuntimeError(
            "PLATFORM_PATH_INVALID",
            f"{label} must be a canonical POSIX relative path",
        )
    path = PurePosixPath(value)
    if any(part in {"", ".", ".."} for part in path.parts) or path.as_posix() != value:
        raise PlatformRuntimeError(
            "PLATFORM_PATH_INVALID",
            f"{label} must not contain empty, dot, or parent segments",
        )
    return value


def _sorted_paths(value: object, label: str) -> None:
    if not isinstance(value, tuple) or not value:
        raise ValueError(f"{label} must be a non-empty tuple")
    for item in value:
        _relative_path(item, label)
    if value != tuple(sorted(set(value), key=str.casefold)):
        raise ValueError(f"{label} must contain unique case-insensitive sorted paths")


def _sorted_texts(value: object, label: str) -> None:
    if not isinstance(value, tuple):
        raise TypeError(f"{label} must be tuple")
    for item in value:
        _text(item, label)
    if value != tuple(sorted(set(value))):
        raise ValueError(f"{label} must contain unique sorted strings")


def _typed_unique_sorted(value: object, label: str, key) -> None:
    if not isinstance(value, tuple) or not value:
        raise ValueError(f"{label} must be a non-empty tuple")
    keys = tuple(key(item) for item in value)
    if keys != tuple(sorted(set(keys))):
        raise ValueError(f"{label} must contain unique values in canonical order")


def _text(value: object, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty trimmed string")


def _sha256(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")


def _positive_int(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")


def _nonnegative_int(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f"{path.name}.partial")
    try:
        with temporary.open("wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_hash_sidecar(payload: bytes) -> str:
    try:
        value = payload.decode("ascii").strip()
    except UnicodeError as cause:
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_HASH_INVALID",
            "manifest hash sidecar must be ASCII",
        ) from cause
    try:
        _sha256(value, "manifest hash")
    except ValueError as cause:
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_HASH_INVALID",
            "manifest hash sidecar is invalid",
        ) from cause
    return value


def _string_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_INVALID",
            "manifest string list is invalid",
        )
    return tuple(value)


def _object_list(value: object, fields: set[str]) -> tuple[Mapping[str, object], ...]:
    if not isinstance(value, list):
        raise PlatformRuntimeError(
            "PLATFORM_MANIFEST_INVALID",
            "manifest object list is invalid",
        )
    result: list[Mapping[str, object]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != fields:
            raise PlatformRuntimeError(
                "PLATFORM_MANIFEST_INVALID",
                "manifest object fields are incomplete or unknown",
            )
        result.append(item)
    return tuple(result)
