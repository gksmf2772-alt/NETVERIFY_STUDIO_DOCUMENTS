"""Native CPython process entry points for portable runtime roles."""

from __future__ import annotations

import json
import os
import sys

from .portable import (
    RuntimeRole,
    capture_runtime_probe,
    runtime_probe_payload,
    validate_runtime_probe,
)

_MAX_COMMAND_BYTES = 256


def engine_main() -> int:
    return _serve(RuntimeRole.ENGINE)


def worker_main() -> int:
    return _serve(RuntimeRole.WORKER)


def storage_main() -> int:
    return _serve(RuntimeRole.STORAGE)


def _serve(role: RuntimeRole) -> int:
    probe = capture_runtime_probe()
    support = validate_runtime_probe(probe)
    _emit(
        {
            "event": "ready",
            "pid": os.getpid(),
            "role": role.value,
            "runtime_probe": runtime_probe_payload(probe),
            "runtime_support": support,
            "schema_version": "netverify-process-control/v1",
        }
    )
    while True:
        command = sys.stdin.buffer.readline(_MAX_COMMAND_BYTES + 1)
        if not command:
            _emit({"event": "stdin_closed", "role": role.value})
            return 0
        if len(command) > _MAX_COMMAND_BYTES or not command.endswith(b"\n"):
            _emit({"error": "command_too_large", "event": "error", "role": role.value})
            return 2
        try:
            value = command.decode("ascii").strip()
        except UnicodeError:
            _emit({"error": "command_not_ascii", "event": "error", "role": role.value})
            return 2
        if value == "ping":
            _emit({"event": "pong", "pid": os.getpid(), "role": role.value})
            continue
        if value == "stop":
            _emit({"event": "stopped", "pid": os.getpid(), "role": role.value})
            return 0
        _emit({"error": "command_unknown", "event": "error", "role": role.value})
        return 2


def _emit(payload: dict[str, object]) -> None:
    sys.stdout.write(
        json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stdout.flush()
