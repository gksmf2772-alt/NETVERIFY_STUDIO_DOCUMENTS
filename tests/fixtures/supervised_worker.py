from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

_HEARTBEAT_SCHEMA = "worker-heartbeat/v1"


def _write_json_atomic(path: Path, value: object) -> None:
    content = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    temporary = path.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_bytes(content)
    temporary.replace(path)


def _append_descendant(path: Path, *, generation: int, instance_id: str, pid: int) -> None:
    content = json.dumps(
        {"generation": generation, "instance_id": instance_id, "pid": pid},
        separators=(",", ":"),
        sort_keys=True,
    )
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(content + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _sleeping_descendant() -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--descendant-only"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _heartbeat(args: argparse.Namespace, sequence: int) -> dict[str, object]:
    return {
        "emitted_monotonic_ns": time.monotonic_ns(),
        "generation": args.netverify_supervised_generation,
        "heartbeat_sequence": sequence,
        "last_accepted_sequence": sequence,
        "open_event_count": args.open_event_count,
        "queue_depth": args.queue_depth,
        "schema_version": _HEARTBEAT_SCHEMA,
        "worker_instance_id": args.netverify_supervised_instance,
        "worker_pid": os.getpid(),
    }


def _run(args: argparse.Namespace) -> None:
    heartbeat_path = args.netverify_supervised_heartbeat
    descendant = None
    if args.mode == "crash-with-descendant":
        descendant = _sleeping_descendant()
        if args.descendant_log is not None:
            _append_descendant(
                args.descendant_log,
                generation=args.netverify_supervised_generation,
                instance_id=args.netverify_supervised_instance,
                pid=descendant.pid,
            )
    if args.mode == "silent":
        time.sleep(300)
        return

    leaked_handles: list[object] = []
    leaked_memory: list[bytearray] = []
    sequence = 0
    while True:
        sequence += 1
        value = _heartbeat(args, sequence)
        if args.mode == "malformed" and sequence == 1:
            value["external_field"] = "untrusted"
        _write_json_atomic(heartbeat_path, value)
        if args.mode == "crash-with-descendant" and sequence >= 2:
            time.sleep(args.interval_seconds / 2)
            os._exit(73)
        if args.mode == "handle-leak" and sequence == 1:
            time.sleep(args.interval_seconds)
            leaked_handles.extend(open(os.devnull, "rb") for _ in range(128))
        if args.mode == "memory-leak" and sequence == 1:
            time.sleep(args.interval_seconds)
            leaked_memory.append(bytearray(24 * 1024 * 1024))
        time.sleep(args.interval_seconds)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--descendant-only", action="store_true")
    parser.add_argument(
        "--mode",
        choices=(
            "healthy",
            "crash-with-descendant",
            "handle-leak",
            "memory-leak",
            "malformed",
            "silent",
        ),
        default="healthy",
    )
    parser.add_argument("--interval-seconds", type=float, default=0.1)
    parser.add_argument("--queue-depth", type=int, default=0)
    parser.add_argument("--open-event-count", type=int, default=0)
    parser.add_argument("--descendant-log", type=Path)
    parser.add_argument("--netverify-supervised-instance")
    parser.add_argument("--netverify-supervised-generation", type=int)
    parser.add_argument("--netverify-supervised-heartbeat", type=Path)
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    if args.descendant_only:
        time.sleep(300)
        return
    if (
        not args.netverify_supervised_instance
        or args.netverify_supervised_generation is None
        or args.netverify_supervised_heartbeat is None
    ):
        raise SystemExit("supervision arguments are required")
    _run(args)


if __name__ == "__main__":
    main()
