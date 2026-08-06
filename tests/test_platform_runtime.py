from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from netverify.platform_runtime import (
    BundleAsset,
    BundledDependency,
    BundleEntryPoint,
    OfflineSmokeReceipt,
    OptionalInteropOracle,
    PlatformRuntimeError,
    RuntimeProbe,
    RuntimeProcessReceipt,
    RuntimeRole,
    create_manifest,
    create_portable_zip,
    validate_runtime_probe,
    verify_bundle,
    verify_offline_smoke,
    verify_portable_zip,
    write_manifest,
)


def _write(root: Path, relative: str, content: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _entry_points() -> tuple[BundleEntryPoint, ...]:
    return (
        BundleEntryPoint(RuntimeRole.CLI, "bin/nvs-cli.exe"),
        BundleEntryPoint(RuntimeRole.ENGINE, "bin/nvs-engine.exe"),
        BundleEntryPoint(RuntimeRole.STORAGE, "bin/nvs-storage.exe"),
        BundleEntryPoint(RuntimeRole.UI, "bin/netverify-studio.exe"),
        BundleEntryPoint(RuntimeRole.WORKER, "bin/nvs-worker.exe"),
    )


def _assets() -> tuple[BundleAsset, ...]:
    return (
        BundleAsset("dependency_licenses", "licenses/THIRD_PARTY_LICENSES.json"),
        BundleAsset("fixture", "fixtures/syslog-smoke.json"),
        BundleAsset("manifest_verifier", "tools/verify-bundle.exe"),
        BundleAsset("profile", "profiles/default.json"),
        BundleAsset("readme", "README_FIRST.md"),
        BundleAsset("schema", "schemas/scenario.schema.json"),
    )


def _dependencies() -> tuple[BundledDependency, ...]:
    versions = {
        "asyncssh": ("2.24.0", "EPL-2.0"),
        "cpython": ("3.12.13", "PSF-2.0"),
        "cryptography": ("48.0.1", "Apache-2.0 OR BSD-3-Clause"),
        "duckdb": ("1.5.5", "MIT"),
        "pyarrow": ("25.0.0", "Apache-2.0"),
        "pyside6": ("6.10.1", "LGPL-3.0-only OR GPL-3.0-only"),
        "pyyaml": ("6.0.3", "MIT"),
    }
    return tuple(
        BundledDependency(
            name=name,
            version=version,
            license_id=license_id,
            files=(f"runtime/{name}.bin",),
            license_files=(f"licenses/{name}.txt",),
        )
        for name, (version, license_id) in versions.items()
    )


def _stage(root: Path) -> None:
    for item in _entry_points():
        _write(root, item.path, f"entry:{item.role.value}".encode())
    for item in _assets():
        _write(root, item.path, f"asset:{item.kind}".encode())
    for item in _dependencies():
        _write(root, item.files[0], f"dependency:{item.name}".encode())
        _write(root, item.license_files[0], f"license:{item.license_id}".encode())


def _probe(*, system: str = "Windows", wsl: bool = False) -> RuntimeProbe:
    return RuntimeProbe(
        python_implementation="cpython",
        python_major=3,
        python_minor=12,
        pointer_bits=64,
        os_system=system,
        windows_build=26_200 if system == "Windows" else None,
        wsl_detected=wsl,
        container_detected=False,
        executable_sha256=hashlib.sha256(b"python.exe").hexdigest(),
    )


class PlatformRuntimeTest(unittest.TestCase):
    def test_one_dir_manifest_and_deterministic_zip_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            stage = base / "NetVerifyStudio"
            stage.mkdir()
            _stage(stage)
            manifest = create_manifest(
                stage,
                version="1.0.0",
                build_id="build-1",
                entry_points=_entry_points(),
                assets=_assets(),
                dependencies=_dependencies(),
                optional_interop_oracles=(
                    OptionalInteropOracle("freeradius", "linux-vm", False, False),
                    OptionalInteropOracle("tac-plus", "linux-vm", False, False),
                ),
            )
            write_manifest(stage, manifest)
            self.assertEqual(verify_bundle(stage), manifest)

            first = create_portable_zip(stage, base / "first.zip")
            second = create_portable_zip(stage, base / "second.zip")
            self.assertEqual(first.archive_sha256, second.archive_sha256)
            self.assertEqual(first.manifest_sha256, manifest.sha256)
            self.assertEqual(verify_portable_zip(base / "first.zip"), first)

            (stage / "bin/nvs-engine.exe").write_bytes(b"tampered")
            with self.assertRaises(PlatformRuntimeError) as raised:
                verify_bundle(stage)
            self.assertEqual(raised.exception.code, "PLATFORM_BUNDLE_CONTENT_MISMATCH")

    def test_runtime_and_offline_smoke_reject_non_native_dependencies(self) -> None:
        self.assertEqual(validate_runtime_probe(_probe()), "windows11-baseline")
        with self.assertRaises(PlatformRuntimeError) as raised:
            validate_runtime_probe(_probe(system="Linux"))
        self.assertEqual(raised.exception.code, "PLATFORM_RUNTIME_OS_INVALID")

        roles = tuple(sorted(RuntimeRole, key=lambda item: item.value))
        receipt = OfflineSmokeReceipt(
            processes=tuple(
                RuntimeProcessReceipt(role, 100 + index, _probe())
                for index, role in enumerate(roles)
            ),
            health_ok=True,
            loopback_syslog_ok=True,
            external_endpoint_requests=(),
            linux_runtime_requests=(),
            program_directory_writes=(),
            program_root="C:/Apps/NetVerifyStudio",
            data_root="C:/Users/test/AppData/Local/NetVerifyStudio",
        )
        self.assertEqual(verify_offline_smoke(receipt), "windows11-baseline")
        with self.assertRaises(PlatformRuntimeError) as raised:
            verify_offline_smoke(replace(receipt, linux_runtime_requests=("wsl://freeradius",)))
        self.assertEqual(
            raised.exception.code,
            "PLATFORM_SMOKE_EXTERNAL_DEPENDENCY_DETECTED",
        )

    def test_required_dependency_and_optional_oracle_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            _stage(stage)
            with self.assertRaises(PlatformRuntimeError) as raised:
                create_manifest(
                    stage,
                    version="1.0.0",
                    build_id="build-1",
                    entry_points=_entry_points(),
                    assets=_assets(),
                    dependencies=tuple(item for item in _dependencies() if item.name != "pyside6"),
                )
            self.assertEqual(
                raised.exception.code,
                "PLATFORM_DEPENDENCY_COVERAGE_INVALID",
            )
        with self.assertRaises(PlatformRuntimeError) as raised:
            OptionalInteropOracle("freeradius", "linux-vm", True, False)
        self.assertEqual(
            raised.exception.code,
            "PLATFORM_ORACLE_RUNTIME_DEPENDENCY_FORBIDDEN",
        )


if __name__ == "__main__":
    unittest.main()
