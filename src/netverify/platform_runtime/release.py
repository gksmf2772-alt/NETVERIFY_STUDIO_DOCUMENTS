"""Prepare and finalize the Windows PyInstaller portable distribution."""

from __future__ import annotations

import json
import platform
import shutil
import sys
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path, PurePosixPath

from .portable import (
    BundleAsset,
    BundledDependency,
    BundleEntryPoint,
    OptionalInteropOracle,
    PlatformRuntimeError,
    PortableBundleManifest,
    RuntimeRole,
    create_manifest,
    write_manifest,
)

PYINSTALLER_VERSION = "6.21.0"
_BUNDLE_NAME = "NetVerifyStudio"
_CONSOLE_ALIASES = ("nvs-bundle.exe", "nvs-engine.exe", "nvs-storage.exe", "nvs-worker.exe")
_DISTRIBUTIONS = (
    "asyncssh",
    "cffi",
    "cryptography",
    "duckdb",
    "pyarrow",
    "pycparser",
    "pyside6",
    "pyside6-addons",
    "pyside6-essentials",
    "pyyaml",
    "shiboken6",
    "typing-extensions",
)
_LICENSE_OVERRIDES = {"duckdb": "MIT"}
_RUNTIME_PREFIXES = {
    "asyncssh": ("_internal/asyncssh/",),
    "cffi": ("_internal/cffi/", "_internal/_cffi_backend"),
    "cryptography": ("_internal/cryptography/",),
    "duckdb": ("_internal/duckdb/", "_internal/_duckdb"),
    "pyarrow": ("_internal/pyarrow/",),
    "pycparser": ("_internal/pycparser/",),
    "pyside6": ("_internal/pyside6/", "_internal/qt6"),
    "pyyaml": ("_internal/yaml/", "_internal/_yaml"),
    "shiboken6": ("_internal/shiboken6/", "_internal/shiboken6"),
    "typing-extensions": ("_internal/typing_extensions",),
}
_FIXTURE_SUFFIXES = frozenset(
    {".bin", ".json", ".pcap", ".pcapng", ".txt", ".wire", ".xml", ".yaml", ".yml"}
)


@dataclass(frozen=True, slots=True)
class PortableBuildPlan:
    repository_root: Path
    output_root: Path
    version: str
    build_id: str

    def __post_init__(self) -> None:
        repository = self.repository_root.resolve()
        output = self.output_root.resolve()
        if not (repository / "pyproject.toml").is_file():
            raise PlatformRuntimeError(
                "PLATFORM_BUILD_REPOSITORY_INVALID",
                "portable build repository has no pyproject.toml",
            )
        if output == repository or output in repository.parents:
            raise PlatformRuntimeError(
                "PLATFORM_BUILD_OUTPUT_UNSAFE",
                "portable build output cannot be the repository or its parent",
            )
        for value, label in ((self.version, "version"), (self.build_id, "build_id")):
            invalid_character = any(character in value for character in "\\/:")
            if not value or value != value.strip() or invalid_character:
                raise PlatformRuntimeError(
                    "PLATFORM_BUILD_ID_INVALID",
                    f"portable build {label} is invalid",
                )

    @property
    def spec_path(self) -> Path:
        return self.repository_root.resolve() / "packaging/pyinstaller/netverify-studio.spec"

    @property
    def bundle_root(self) -> Path:
        return self.output_root.resolve() / "dist" / _BUNDLE_NAME

    @property
    def archive_path(self) -> Path:
        return self.output_root.resolve() / f"{_BUNDLE_NAME}-{self.version}-windows-x64.zip"


@dataclass(frozen=True, slots=True)
class DependencyNotice:
    name: str
    version: str
    license_id: str
    documents: tuple[tuple[str, bytes], ...]

    def __post_init__(self) -> None:
        if not self.name or self.name != self.name.strip() or self.name != self.name.casefold():
            raise ValueError("dependency notice name must be canonical lowercase")
        if not self.version or not self.license_id or not self.documents:
            raise ValueError("dependency notice fields cannot be empty")
        names = tuple(item[0] for item in self.documents)
        if names != tuple(sorted(set(names), key=str.casefold)):
            raise ValueError("dependency notice document names must be unique and sorted")
        for name, content in self.documents:
            _safe_relative(name)
            if not isinstance(content, bytes) or not content:
                raise ValueError("dependency notice documents cannot be empty")


def ensure_pyinstaller_version() -> None:
    try:
        installed = metadata.version("pyinstaller")
    except metadata.PackageNotFoundError as cause:
        raise PlatformRuntimeError(
            "PLATFORM_PYINSTALLER_MISSING",
            f"PyInstaller {PYINSTALLER_VERSION} build dependency is not installed",
        ) from cause
    if installed != PYINSTALLER_VERSION:
        raise PlatformRuntimeError(
            "PLATFORM_PYINSTALLER_VERSION_INVALID",
            f"PyInstaller {PYINSTALLER_VERSION} is required for the portable build",
        )


def pyinstaller_command(plan: PortableBuildPlan) -> tuple[str, ...]:
    if not plan.spec_path.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_PYINSTALLER_SPEC_MISSING",
            "portable PyInstaller spec file is missing",
        )
    return (
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--noconfirm",
        "--distpath",
        str(plan.output_root.resolve() / "dist"),
        "--workpath",
        str(plan.output_root.resolve() / "work"),
        str(plan.spec_path),
    )


def collect_dependency_notices() -> tuple[DependencyNotice, ...]:
    notices = [_cpython_notice()]
    for name in _DISTRIBUTIONS:
        try:
            distribution = metadata.distribution(name)
        except metadata.PackageNotFoundError as cause:
            raise PlatformRuntimeError(
                "PLATFORM_DEPENDENCY_METADATA_MISSING",
                f"installed dependency metadata is missing: {name}",
            ) from cause
        license_id = (
            distribution.metadata.get("License-Expression")
            or _LICENSE_OVERRIDES.get(name)
            or distribution.metadata.get("License")
        )
        if not isinstance(license_id, str) or not license_id.strip() or "\n" in license_id:
            raise PlatformRuntimeError(
                "PLATFORM_DEPENDENCY_LICENSE_MISSING",
                f"dependency license expression is missing: {name}",
            )
        documents: list[tuple[str, bytes]] = []
        for item in distribution.files or ():
            lowered = str(item).casefold()
            if not any(token in lowered for token in ("license", "copying", "notice")):
                continue
            source = Path(distribution.locate_file(item))
            if not source.is_file():
                continue
            content = source.read_bytes()
            if not content or len(content) > 2 * 1024 * 1024:
                continue
            relative = PurePosixPath(str(item).replace("\\", "/"))
            document_name = "-".join(relative.parts[-2:])
            documents.append((document_name, content))
        if not documents:
            raise PlatformRuntimeError(
                "PLATFORM_DEPENDENCY_LICENSE_FILE_MISSING",
                f"dependency license file is missing: {name}",
            )
        notices.append(
            DependencyNotice(
                name=name,
                version=distribution.version,
                license_id=license_id.strip(),
                documents=tuple(sorted(set(documents), key=lambda item: item[0].casefold())),
            )
        )
    return tuple(sorted(notices, key=lambda item: item.name.casefold()))


def finalize_pyinstaller_bundle(
    plan: PortableBuildPlan,
    *,
    notices: tuple[DependencyNotice, ...] | None = None,
) -> PortableBundleManifest:
    root = plan.bundle_root
    if not root.is_dir():
        raise PlatformRuntimeError(
            "PLATFORM_PYINSTALLER_OUTPUT_MISSING",
            "PyInstaller one-dir output is missing",
        )
    _materialize_console_aliases(root)
    assets = _stage_release_assets(root, plan.repository_root.resolve())
    resolved_notices = collect_dependency_notices() if notices is None else notices
    dependencies = _stage_dependency_notices(root, resolved_notices)
    manifest = create_manifest(
        root,
        version=plan.version,
        build_id=plan.build_id,
        entry_points=_entry_points(),
        assets=assets,
        dependencies=_classify_runtime_files(root, assets, dependencies),
        optional_interop_oracles=(
            OptionalInteropOracle("freeradius", "linux-vm", False, False),
            OptionalInteropOracle("tac-plus", "linux-vm", False, False),
        ),
    )
    write_manifest(root, manifest)
    return manifest


def _materialize_console_aliases(root: Path) -> None:
    source = root / "nvs.exe"
    ui = root / "NetVerifyStudio.exe"
    if not source.is_file() or not ui.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_PYINSTALLER_ENTRYPOINT_MISSING",
            "PyInstaller output must contain NetVerifyStudio.exe and nvs.exe",
        )
    for name in _CONSOLE_ALIASES:
        destination = root / name
        if destination.exists():
            raise PlatformRuntimeError(
                "PLATFORM_PYINSTALLER_ALIAS_COLLISION",
                f"portable console alias already exists: {name}",
            )
        shutil.copy2(source, destination)


def _stage_release_assets(root: Path, repository: Path) -> tuple[BundleAsset, ...]:
    records: list[BundleAsset] = [BundleAsset("manifest_verifier", "nvs-bundle.exe")]
    files = (
        (repository / "packaging/README_FIRST.md", "README_FIRST.md", "readme"),
        (repository / "DESIGN.md", "DESIGN.md", "design_tokens"),
        (
            repository / "docs/requirements/build-capability-manifest.json",
            "data/build-capability-manifest.json",
            "build_capability_manifest",
        ),
    )
    for source, relative, kind in files:
        _copy_required(source, root / relative)
        records.append(BundleAsset(kind, relative))
    records.extend(_copy_tree(repository / "schemas", root / "schemas", "schema"))
    records.extend(_copy_tree(repository / "tests/cases", root / "profiles", "profile"))
    records.extend(
        _copy_tree(
            repository / "tests/fixtures",
            root / "fixtures",
            "fixture",
            allowed_suffixes=_FIXTURE_SUFFIXES,
        )
    )
    records.append(BundleAsset("dependency_licenses", "licenses/THIRD_PARTY_LICENSES.json"))
    return tuple(sorted(records, key=lambda item: (item.kind, item.path.casefold())))


def _stage_dependency_notices(
    root: Path,
    notices: tuple[DependencyNotice, ...],
) -> tuple[BundledDependency, ...]:
    if not notices or tuple(item.name for item in notices) != tuple(
        sorted({item.name for item in notices}, key=str.casefold)
    ):
        raise PlatformRuntimeError(
            "PLATFORM_DEPENDENCY_NOTICE_INVALID",
            "dependency notices must be unique and canonically sorted",
        )
    dependencies: list[BundledDependency] = []
    index: list[dict[str, object]] = []
    for notice in notices:
        license_files: list[str] = []
        for document_name, content in notice.documents:
            relative = f"licenses/{notice.name}/{document_name}"
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                raise PlatformRuntimeError(
                    "PLATFORM_RELEASE_ASSET_COLLISION",
                    f"portable release asset already exists: {relative}",
                )
            destination.write_bytes(content)
            license_files.append(relative)
        ordered_files = tuple(sorted(license_files, key=str.casefold))
        dependencies.append(
            BundledDependency(
                notice.name,
                notice.version,
                notice.license_id,
                ordered_files,
                ordered_files,
            )
        )
        index.append(
            {
                "license_files": list(ordered_files),
                "license_id": notice.license_id,
                "name": notice.name,
                "version": notice.version,
            }
        )
    destination = root / "licenses/THIRD_PARTY_LICENSES.json"
    destination.write_bytes(_canonical_json({"dependencies": index}))
    return tuple(dependencies)


def _classify_runtime_files(
    root: Path,
    assets: tuple[BundleAsset, ...],
    dependencies: tuple[BundledDependency, ...],
) -> tuple[BundledDependency, ...]:
    from .portable import inventory_bundle

    reserved = {item.path for item in assets}
    reserved.update(item.path for item in _entry_points())
    license_paths = {path for item in dependencies for path in item.license_files}
    owners: dict[str, list[str]] = {item.name: list(item.files) for item in dependencies}
    for item in inventory_bundle(root):
        if item.path in reserved or item.path in license_paths:
            continue
        owner = _runtime_owner(item.path)
        owners.setdefault(owner, []).append(item.path)
    result = tuple(
        BundledDependency(
            item.name,
            item.version,
            item.license_id,
            tuple(sorted(set(owners[item.name]), key=str.casefold)),
            item.license_files,
        )
        for item in dependencies
    )
    required_names = {"cpython", *(_DISTRIBUTIONS)}
    if {item.name for item in result} != required_names:
        raise PlatformRuntimeError(
            "PLATFORM_DEPENDENCY_NOTICE_COVERAGE_INVALID",
            "dependency notice inventory does not match the locked runtime set",
        )
    return result


def _runtime_owner(path: str) -> str:
    lowered = path.casefold()
    for name, prefixes in _RUNTIME_PREFIXES.items():
        if any(lowered.startswith(prefix) for prefix in prefixes):
            return name
    return "cpython"


def _entry_points() -> tuple[BundleEntryPoint, ...]:
    return (
        BundleEntryPoint(RuntimeRole.CLI, "nvs.exe"),
        BundleEntryPoint(RuntimeRole.ENGINE, "nvs-engine.exe"),
        BundleEntryPoint(RuntimeRole.STORAGE, "nvs-storage.exe"),
        BundleEntryPoint(RuntimeRole.UI, "NetVerifyStudio.exe"),
        BundleEntryPoint(RuntimeRole.WORKER, "nvs-worker.exe"),
    )


def _cpython_notice() -> DependencyNotice:
    source = Path(sys.base_prefix) / "LICENSE.txt"
    if not source.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_CPYTHON_LICENSE_MISSING",
            "CPython LICENSE.txt is missing from the build runtime",
        )
    return DependencyNotice(
        "cpython",
        platform.python_version(),
        "PSF-2.0",
        (("LICENSE.txt", source.read_bytes()),),
    )


def _copy_tree(
    source_root: Path,
    destination_root: Path,
    kind: str,
    *,
    allowed_suffixes: frozenset[str] | None = None,
) -> tuple[BundleAsset, ...]:
    if not source_root.is_dir():
        raise PlatformRuntimeError(
            "PLATFORM_RELEASE_ASSET_MISSING",
            f"portable release asset directory is missing: {source_root.name}",
        )
    records: list[BundleAsset] = []
    for source in sorted(source_root.rglob("*"), key=lambda item: item.as_posix().casefold()):
        if not source.is_file() or (
            allowed_suffixes is not None and source.suffix.casefold() not in allowed_suffixes
        ):
            continue
        relative_from_source = source.relative_to(source_root)
        destination = destination_root / relative_from_source
        _copy_required(source, destination)
        relative = destination.relative_to(destination_root.parent).as_posix()
        records.append(BundleAsset(kind, relative))
    if not records:
        raise PlatformRuntimeError(
            "PLATFORM_RELEASE_ASSET_EMPTY",
            f"portable release asset directory is empty: {source_root.name}",
        )
    return tuple(records)


def _copy_required(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise PlatformRuntimeError(
            "PLATFORM_RELEASE_ASSET_MISSING",
            f"portable release asset is missing: {source.name}",
        )
    if destination.exists():
        raise PlatformRuntimeError(
            "PLATFORM_RELEASE_ASSET_COLLISION",
            f"portable release asset already exists: {destination.name}",
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def _safe_relative(value: str) -> None:
    path = PurePosixPath(value)
    if (
        not value
        or value.startswith("/")
        or "\\" in value
        or ":" in value
        or any(part in {"", ".", ".."} for part in path.parts)
        or path.as_posix() != value
    ):
        raise ValueError("dependency notice document path is unsafe")


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
