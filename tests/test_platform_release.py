from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netverify.platform_runtime import PlatformRuntimeError, verify_bundle
from netverify.platform_runtime.frozen_console import main as frozen_console_main
from netverify.platform_runtime.release import (
    DependencyNotice,
    PortableBuildPlan,
    ensure_pyinstaller_version,
    finalize_pyinstaller_bundle,
    pyinstaller_command,
)

_DEPENDENCIES = (
    "asyncssh",
    "cffi",
    "cpython",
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


def _write(path: Path, content: bytes = b"fixture") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _repository(root: Path) -> None:
    _write(root / "pyproject.toml", b"[project]\nname='test'\n")
    _write(root / "DESIGN.md")
    _write(root / "packaging/README_FIRST.md")
    _write(root / "packaging/pyinstaller/netverify-studio.spec")
    _write(root / "docs/requirements/build-capability-manifest.json", b"{}")
    _write(root / "schemas/scenario.schema.json", b"{}")
    _write(root / "tests/cases/default.json", b"{}")
    _write(root / "tests/fixtures/netconf/hello.wire")
    _write(root / "tests/fixtures/worker.py", b"raise RuntimeError")


def _notices() -> tuple[DependencyNotice, ...]:
    return tuple(
        DependencyNotice(name, "1.0.0", "LicenseRef-Test", (("LICENSE.txt", name.encode()),))
        for name in _DEPENDENCIES
    )


class PlatformReleaseTest(unittest.TestCase):
    def test_shared_console_dispatches_only_known_executable_names(self) -> None:
        with (
            patch("netverify.platform_runtime.frozen_console.cli_main", return_value=11) as cli,
            patch(
                "netverify.platform_runtime.frozen_console.bundle_main", return_value=12
            ) as bundle,
            patch(
                "netverify.platform_runtime.frozen_console.engine_main", return_value=13
            ) as engine,
        ):
            self.assertEqual(frozen_console_main(("capability", "list"), executable="nvs.exe"), 11)
            self.assertEqual(frozen_console_main(("probe",), executable="nvs-bundle.exe"), 12)
            self.assertEqual(frozen_console_main((), executable="nvs-engine.exe"), 13)
            cli.assert_called_once_with(("capability", "list"))
            bundle.assert_called_once_with(["probe"])
            engine.assert_called_once_with()
            with self.assertRaises(SystemExit):
                frozen_console_main((), executable="renamed.exe")
            with self.assertRaises(SystemExit):
                frozen_console_main(("unexpected",), executable="nvs-engine.exe")

    def test_build_plan_pins_pyinstaller_and_safe_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "repository"
            repository.mkdir()
            _repository(repository)
            plan = PortableBuildPlan(
                repository,
                repository / ".codex-tmp/portable",
                "1.0.0",
                "build-1",
            )
            command = pyinstaller_command(plan)
            self.assertIn("PyInstaller", command)
            self.assertEqual(command[-1], str(plan.spec_path))
            with patch(
                "netverify.platform_runtime.release.metadata.version",
                return_value="6.20.0",
            ):
                with self.assertRaises(PlatformRuntimeError) as raised:
                    ensure_pyinstaller_version()
            self.assertEqual(raised.exception.code, "PLATFORM_PYINSTALLER_VERSION_INVALID")
            with self.assertRaises(PlatformRuntimeError) as raised:
                PortableBuildPlan(repository, repository, "1.0.0", "build-1")
            self.assertEqual(raised.exception.code, "PLATFORM_BUILD_OUTPUT_UNSAFE")

    def test_finalize_stages_assets_licenses_aliases_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            repository.mkdir()
            _repository(repository)
            plan = PortableBuildPlan(repository, base / "output", "1.0.0", "build-1")
            root = plan.bundle_root
            _write(root / "NetVerifyStudio.exe", b"ui")
            _write(root / "nvs.exe", b"console")
            _write(root / "_internal/base_library.zip", b"python")
            _write(root / "_internal/PySide6/Qt6Core.dll", b"qt")

            manifest = finalize_pyinstaller_bundle(plan, notices=_notices())
            self.assertEqual(verify_bundle(root), manifest)
            self.assertEqual((root / "nvs-engine.exe").read_bytes(), b"console")
            self.assertFalse((root / "fixtures/worker.py").exists())
            self.assertTrue((root / "fixtures/netconf/hello.wire").is_file())
            self.assertEqual(
                {item.name for item in manifest.dependencies},
                set(_DEPENDENCIES),
            )
            index = json.loads((root / "licenses/THIRD_PARTY_LICENSES.json").read_text())
            self.assertEqual(len(index["dependencies"]), len(_DEPENDENCIES))
            pyside = next(item for item in manifest.dependencies if item.name == "pyside6")
            self.assertIn("_internal/PySide6/Qt6Core.dll", pyside.files)
            cpython = next(item for item in manifest.dependencies if item.name == "cpython")
            self.assertIn("_internal/base_library.zip", cpython.files)


if __name__ == "__main__":
    unittest.main()
