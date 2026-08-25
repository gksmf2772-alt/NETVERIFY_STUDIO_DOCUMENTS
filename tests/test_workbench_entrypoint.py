from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netverify.ui.app import _runtime_smoke
from netverify.workbench import runtime as runtime_module


@unittest.skipUnless(os.name == "nt", "Workbench desktop entry point requires Windows")
class WorkbenchEntrypointTests(unittest.TestCase):
    def test_frozen_runtime_uses_staged_portable_manifest(self) -> None:
        executable = Path("C:/Apps/NetVerifyStudio/NetVerifyStudio.exe")
        with (
            patch.object(runtime_module.sys, "frozen", True, create=True),
            patch.object(runtime_module.sys, "executable", str(executable)),
        ):
            self.assertEqual(
                runtime_module._manifest_path(),
                executable.parent / "data/build-capability-manifest.json",
            )

    def test_runtime_smoke_opens_ready_product_workbench(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            root = Path(directory).resolve()
            data = root / "data"
            receipt = root / "ui-smoke.json"
            release = root / "ui-smoke.release"
            release.touch()
            environment = {
                "NVS_DATA_DIR": str(data),
                "NVS_RUNTIME_SMOKE_RECEIPT": str(receipt),
                "NVS_RUNTIME_SMOKE_RELEASE": str(release),
            }
            with patch.dict(os.environ, environment, clear=False):
                self.assertEqual(_runtime_smoke(), 0)

            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertTrue(payload["window_visible"])
            self.assertEqual(payload["window_kind"], "WorkbenchWindow")
            self.assertEqual(payload["workbench_page_count"], 19)
            self.assertTrue(payload["initial_tasks_complete"])
            self.assertTrue(payload["loopback_api_ready"])
            self.assertTrue((data / "netverify.sqlite3").is_file())


if __name__ == "__main__":
    unittest.main()
