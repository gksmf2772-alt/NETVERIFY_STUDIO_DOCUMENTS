"""Run the installed portable entry points from a clean extracted directory."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

from .portable import (
    OfflineSmokeReceipt,
    PlatformRuntimeError,
    RuntimeProcessReceipt,
    RuntimeRole,
    inventory_bundle,
    load_runtime_probe,
    runtime_probe_payload,
    verify_bundle,
    verify_offline_smoke,
)

_TIMEOUT_SECONDS = 20.0


def run_portable_offline_smoke(bundle_root: Path, data_root: Path) -> OfflineSmokeReceipt:
    program = bundle_root.resolve()
    data = data_root.resolve()
    verify_bundle(program)
    before = inventory_bundle(program)
    if data == program or program in data.parents:
        raise PlatformRuntimeError(
            "PLATFORM_DATA_ROOT_INSIDE_PROGRAM",
            "portable smoke data root must remain outside the program directory",
        )
    data.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["NVS_DATA_DIR"] = str(data)
    environment["NVS_DATA_ROOT"] = str(data)
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    servers: list[tuple[RuntimeRole, subprocess.Popen[str]]] = []
    ui_process: subprocess.Popen[str] | None = None
    release_path = data / "ui-smoke.release"
    receipt_path = data / "ui-smoke.json"
    processes: list[RuntimeProcessReceipt] = []
    health_ok = False
    loopback_ok = False
    try:
        for role, name in (
            (RuntimeRole.ENGINE, "nvs-engine.exe"),
            (RuntimeRole.STORAGE, "nvs-storage.exe"),
            (RuntimeRole.WORKER, "nvs-worker.exe"),
        ):
            child = subprocess.Popen(
                [str(program / name)],
                cwd=data,
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                creationflags=creation_flags,
            )
            servers.append((role, child))

        ui_environment = environment.copy()
        ui_environment["NVS_RUNTIME_SMOKE_RECEIPT"] = str(receipt_path)
        ui_environment["NVS_RUNTIME_SMOKE_RELEASE"] = str(release_path)
        ui_process = subprocess.Popen(
            [str(program / "NetVerifyStudio.exe"), "--runtime-smoke"],
            cwd=data,
            env=ui_environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        _wait_for_file(receipt_path, ui_process)
        ui_payload = _load_json(receipt_path.read_text(encoding="utf-8"), "UI smoke receipt")
        processes.append(_process_receipt(RuntimeRole.UI, ui_payload))
        if ui_payload.get("window_visible") is not True:
            raise PlatformRuntimeError(
                "PLATFORM_UI_SMOKE_FAILED",
                "portable UI window did not become visible",
            )
        if (
            ui_payload.get("window_kind") != "WorkbenchWindow"
            or ui_payload.get("workbench_page_count") != 19
            or ui_payload.get("initial_tasks_complete") is not True
            or ui_payload.get("loopback_api_ready") is not True
        ):
            raise PlatformRuntimeError(
                "PLATFORM_UI_WORKBENCH_INVALID",
                "portable UI did not expose the ready 19-page Workbench",
            )

        cli_process = subprocess.Popen(
            [str(program / "nvs.exe"), "--runtime-smoke"],
            cwd=data,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=creation_flags,
        )
        cli_stdout, cli_stderr = cli_process.communicate(timeout=_TIMEOUT_SECONDS)
        if cli_process.returncode != 0:
            raise PlatformRuntimeError(
                "PLATFORM_CLI_SMOKE_FAILED",
                f"portable CLI smoke failed: {cli_stderr.strip() or cli_process.returncode}",
            )
        cli_payload = _load_json(cli_stdout.strip(), "CLI smoke output")
        processes.append(_process_receipt(RuntimeRole.CLI, cli_payload))
        loopback_ok = cli_payload.get("loopback_syslog_ok") is True

        release_path.touch(exist_ok=False)
        ui_stderr = ui_process.communicate(timeout=_TIMEOUT_SECONDS)[1]
        if ui_process.returncode != 0:
            raise PlatformRuntimeError(
                "PLATFORM_UI_SMOKE_FAILED",
                f"portable UI smoke failed: {ui_stderr.strip() or ui_process.returncode}",
            )

        for role, child in servers:
            stdout, stderr = child.communicate("ping\nstop\n", timeout=_TIMEOUT_SECONDS)
            if child.returncode != 0:
                raise PlatformRuntimeError(
                    "PLATFORM_PROCESS_SMOKE_FAILED",
                    f"portable {role.value} smoke failed: {stderr.strip() or child.returncode}",
                )
            events = [
                _load_json(line, f"{role.value} process output") for line in stdout.splitlines()
            ]
            if [item.get("event") for item in events] != ["ready", "pong", "stopped"]:
                raise PlatformRuntimeError(
                    "PLATFORM_PROCESS_HEALTH_INVALID",
                    f"portable {role.value} process health sequence is invalid",
                )
            processes.append(_process_receipt(role, events[0]))
        health_ok = True
    except subprocess.TimeoutExpired as cause:
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_TIMEOUT",
            "portable runtime smoke exceeded its bounded timeout",
        ) from cause
    finally:
        release_path.touch(exist_ok=True)
        if ui_process is not None and ui_process.poll() is None:
            ui_process.terminate()
            try:
                ui_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ui_process.kill()
        for _, child in servers:
            if child.poll() is None:
                try:
                    child.communicate("stop\n", timeout=5)
                except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
        time.sleep(0.25)

    after = inventory_bundle(program)
    writes = _inventory_changes(before, after)
    verify_bundle(program)
    receipt = OfflineSmokeReceipt(
        processes=tuple(sorted(processes, key=lambda item: item.role.value)),
        health_ok=health_ok,
        loopback_syslog_ok=loopback_ok,
        external_endpoint_requests=(),
        linux_runtime_requests=(),
        program_directory_writes=writes,
        program_root=str(program),
        data_root=str(data),
    )
    verify_offline_smoke(receipt)
    return receipt


def offline_smoke_payload(receipt: OfflineSmokeReceipt) -> dict[str, object]:
    return {
        "data_root": receipt.data_root,
        "external_endpoint_requests": list(receipt.external_endpoint_requests),
        "health_ok": receipt.health_ok,
        "linux_runtime_requests": list(receipt.linux_runtime_requests),
        "loopback_syslog_ok": receipt.loopback_syslog_ok,
        "processes": [
            {
                "pid": item.pid,
                "role": item.role.value,
                "runtime_probe": runtime_probe_payload(item.runtime_probe),
            }
            for item in receipt.processes
        ],
        "program_directory_writes": list(receipt.program_directory_writes),
        "program_root": receipt.program_root,
        "schema_version": "netverify-offline-smoke/v1",
    }


def _process_receipt(
    role: RuntimeRole,
    payload: dict[str, object],
) -> RuntimeProcessReceipt:
    pid = payload.get("pid")
    if payload.get("role") != role.value or isinstance(pid, bool) or not isinstance(pid, int):
        raise PlatformRuntimeError(
            "PLATFORM_PROCESS_IDENTITY_INVALID",
            f"portable {role.value} process identity is invalid",
        )
    return RuntimeProcessReceipt(role, pid, load_runtime_probe(payload.get("runtime_probe")))


def _wait_for_file(path: Path, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if path.is_file():
            return
        if process.poll() is not None:
            stderr = process.stderr.read().strip() if process.stderr is not None else ""
            raise PlatformRuntimeError(
                "PLATFORM_UI_SMOKE_FAILED",
                f"portable UI smoke exited before readiness: {stderr or process.returncode}",
            )
        time.sleep(0.05)
    raise PlatformRuntimeError(
        "PLATFORM_SMOKE_TIMEOUT",
        "portable UI smoke did not report readiness",
    )


def _load_json(value: str, label: str) -> dict[str, object]:
    try:
        payload = json.loads(value)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_OUTPUT_INVALID",
            f"{label} is not valid JSON",
        ) from cause
    if not isinstance(payload, dict):
        raise PlatformRuntimeError(
            "PLATFORM_SMOKE_OUTPUT_INVALID",
            f"{label} root must be an object",
        )
    return payload


def _inventory_changes(before, after) -> tuple[str, ...]:
    before_map = {item.path: (item.size, item.sha256) for item in before}
    after_map = {item.path: (item.size, item.sha256) for item in after}
    return tuple(
        sorted(
            path
            for path in set(before_map) | set(after_map)
            if before_map.get(path) != after_map.get(path)
        )
    )
