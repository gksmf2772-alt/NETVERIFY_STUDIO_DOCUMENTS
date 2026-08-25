"""NetVerify Studio Qt application entry point."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox

from netverify.platform_runtime import (
    PlatformRuntimeError,
    capture_runtime_probe,
    runtime_probe_payload,
    validate_runtime_probe,
)
from netverify.workbench import WorkbenchRuntime

from .capabilities import load_capability_snapshot
from .shell import MainWindow
from .tokens import apply_theme, load_design_tokens
from .workbench_window import WorkbenchWindow


def build_window(
    *,
    manifest_path: Path | None = None,
    design_path: Path | None = None,
) -> MainWindow:
    tokens = load_design_tokens(design_path)
    path = _manifest_path() if manifest_path is None else manifest_path.resolve()

    def provider():
        return load_capability_snapshot(path)

    window = MainWindow(provider, tokens)
    return window


def build_workbench_window(
    runtime: WorkbenchRuntime,
    *,
    design_path: Path | None = None,
    close_runtime: bool = True,
) -> WorkbenchWindow:
    """Build the executable product window while keeping runtime ownership explicit."""

    return WorkbenchWindow(
        runtime,
        load_design_tokens(design_path),
        close_runtime=close_runtime,
    )


def main(argv: list[str] | None = None) -> int:
    requested = list(sys.argv[1:] if argv is None else argv)
    if requested == ["--runtime-smoke"]:
        return _runtime_smoke()
    arguments = sys.argv if argv is None else [sys.argv[0], *requested]
    application = QApplication.instance() or QApplication(arguments)
    application.setApplicationName("NetVerify Studio")
    application.setOrganizationName("NetVerify Studio")
    tokens = load_design_tokens()
    dark = application.styleHints().colorScheme() == Qt.ColorScheme.Dark
    apply_theme(application, tokens, dark=dark)
    runtime: WorkbenchRuntime | None = None
    try:
        runtime = WorkbenchRuntime()
        window = build_workbench_window(runtime)
    except Exception as error:
        if runtime is not None:
            runtime.close()
        QMessageBox.critical(
            None,
            "NetVerify Studio 시작 실패",
            f"로컬 실행 환경을 시작하지 못했습니다.\n\n{error}",
        )
        return 1
    window.show()
    return application.exec()


def _runtime_smoke() -> int:
    receipt_value = os.environ.get("NVS_RUNTIME_SMOKE_RECEIPT")
    release_value = os.environ.get("NVS_RUNTIME_SMOKE_RELEASE")
    if not receipt_value or not release_value:
        raise PlatformRuntimeError(
            "PLATFORM_UI_SMOKE_ENV_MISSING",
            "UI runtime smoke requires receipt and release paths",
        )
    receipt = Path(receipt_value).resolve()
    release = Path(release_value).resolve()
    program_root = Path(sys.executable).resolve().parent
    if any(path == program_root or program_root in path.parents for path in (receipt, release)):
        raise PlatformRuntimeError(
            "PLATFORM_UI_SMOKE_PATH_INVALID",
            "UI runtime smoke files must remain outside the program directory",
        )
    application = QApplication.instance() or QApplication([sys.argv[0]])
    application.setApplicationName("NetVerify Studio")
    application.setOrganizationName("NetVerify Studio")
    tokens = load_design_tokens()
    dark = application.styleHints().colorScheme() == Qt.ColorScheme.Dark
    apply_theme(application, tokens, dark=dark)
    runtime: WorkbenchRuntime | None = None
    window: WorkbenchWindow | None = None
    try:
        runtime = WorkbenchRuntime()
        window = build_workbench_window(runtime, close_runtime=False)
        window.show()
        application.processEvents()
        _wait_for_workbench_ready(application, window)
        probe = capture_runtime_probe()
        validate_runtime_probe(probe)
        payload = {
            "event": "runtime_smoke",
            "initial_tasks_complete": True,
            "loopback_api_ready": runtime.base_url.startswith("http://127.0.0.1:"),
            "pid": os.getpid(),
            "role": "ui",
            "runtime_probe": runtime_probe_payload(probe),
            "schema_version": "netverify-runtime-smoke/v1",
            "window_kind": type(window).__name__,
            "window_visible": window.isVisible(),
            "workbench_page_count": window.pages.count(),
        }
        receipt.parent.mkdir(parents=True, exist_ok=True)
        temporary = receipt.with_name(f"{receipt.name}.partial")
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, allow_nan=False, sort_keys=True),
            encoding="utf-8",
        )
        os.replace(temporary, receipt)
        deadline = time.monotonic() + 20.0
        while not release.is_file() and time.monotonic() < deadline:
            application.processEvents()
            time.sleep(0.05)
        return 0 if release.is_file() else 2
    finally:
        if window is not None:
            if window._tasks:
                window.hide()
                window.deleteLater()
            else:
                window.close()
            application.processEvents()
        if runtime is not None:
            runtime.close()


def _wait_for_workbench_ready(
    application: QApplication,
    window: WorkbenchWindow,
    *,
    timeout_seconds: float = 20.0,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while window._tasks and time.monotonic() < deadline:
        application.processEvents()
        time.sleep(0.01)
    application.processEvents()
    if window._tasks:
        raise PlatformRuntimeError(
            "PLATFORM_UI_SMOKE_TIMEOUT",
            "Workbench UI did not finish its initial local API requests",
        )


def _manifest_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "data/build-capability-manifest.json"
    return Path(__file__).resolve().parents[3] / "docs/requirements/build-capability-manifest.json"
