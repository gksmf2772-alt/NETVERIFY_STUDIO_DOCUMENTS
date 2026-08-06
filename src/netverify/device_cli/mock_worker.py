"""Private stdin/stdout worker entry point for the process-isolated CLI mock."""

from __future__ import annotations

import asyncio
import base64
import json
import sys
from dataclasses import asdict
from typing import Any

from .mock_server import (
    CLI_MOCK_V1_UI_EXPOSED,
    CliMockReady,
    CliMockServerError,
    CliMockSnapshot,
    run_mock_worker,
)

_MAX_BOOTSTRAP_BYTES = 2_097_152


def _emit(value: dict[str, Any]) -> None:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    sys.stdout.buffer.write(encoded + b"\n")
    sys.stdout.buffer.flush()


def _ready_message(ready: CliMockReady) -> dict[str, Any]:
    return {
        "bind_host": ready.bind_host,
        "bind_port": ready.bind_port,
        "host_key_fingerprint": ready.host_key_fingerprint,
        "host_public_key_b64": (
            None
            if ready.host_public_key_openssh is None
            else base64.b64encode(ready.host_public_key_openssh).decode("ascii")
        ),
        "pid": ready.pid,
        "protocol": ready.protocol.value,
        "result_key": ready.result_key,
        "scenario_id": ready.scenario_id,
        "status": "ready",
        "v1_ui_exposed": CLI_MOCK_V1_UI_EXPOSED,
    }


def _snapshot_message(snapshot: CliMockSnapshot) -> dict[str, Any]:
    value = asdict(snapshot)
    value["protocol"] = snapshot.protocol.value
    value["status"] = "stopped"
    return value


async def _main() -> int:
    line = await asyncio.to_thread(sys.stdin.buffer.readline, _MAX_BOOTSTRAP_BYTES + 1)
    if not line or len(line) > _MAX_BOOTSTRAP_BYTES:
        _emit(
            {
                "code": "CLI_MOCK_BOOTSTRAP_LIMIT",
                "status": "error",
            }
        )
        return 2
    try:
        payload = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        _emit(
            {
                "code": "CLI_MOCK_BOOTSTRAP_INVALID",
                "status": "error",
            }
        )
        return 2
    runtime = None
    try:
        if not isinstance(payload, dict):
            raise CliMockServerError(
                "CLI_MOCK_BOOTSTRAP_INVALID", "CLI mock bootstrap must be an object."
            )
        runtime, ready = await run_mock_worker(payload)
        payload.clear()
        _emit(_ready_message(ready))
        command = await asyncio.to_thread(sys.stdin.buffer.readline, 64)
        if command != b"STOP\n":
            raise CliMockServerError("CLI_MOCK_CONTROL_INVALID", "CLI mock worker expected STOP.")
        snapshot = await runtime.stop()
        runtime = None
        _emit(_snapshot_message(snapshot))
        return 0
    except CliMockServerError as error:
        if runtime is not None:
            await runtime.stop()
        _emit({"code": error.code, "status": "error"})
        return 2
    except Exception:
        if runtime is not None:
            await runtime.stop()
        _emit({"code": "CLI_MOCK_WORKER_FAILED", "status": "error"})
        return 2


def main() -> int:
    return asyncio.run(_main())


if __name__ == "__main__":
    raise SystemExit(main())
