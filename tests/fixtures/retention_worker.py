"""Subprocess fixture paused at a recoverable retention boundary."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from netverify.storage.retention import RetentionManager, RetentionPolicy


def _write_json(path: Path, payload: object) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=True, sort_keys=True),
        encoding="utf-8",
    )
    temporary.replace(path)


def _run(args: argparse.Namespace) -> None:
    descendant = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--descendant-only"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def pause_at_boundary(phase: str) -> None:
        if phase != args.phase:
            return
        _write_json(
            args.ready_path,
            {
                "descendant_pid": descendant.pid,
                "phase": phase,
            },
        )
        time.sleep(300)

    manager = RetentionManager(args.workspace_path, catalog_path=args.catalog_path)
    manager.sweep(
        RetentionPolicy(days=args.days, byte_quota=args.byte_quota),
        now_ns=args.now_ns,
        fault_hook=pause_at_boundary,
    )
    raise RuntimeError(f"retention did not pause at phase {args.phase!r}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", dest="workspace_path", type=Path, required=True)
    parser.add_argument("--catalog", dest="catalog_path", type=Path, required=True)
    parser.add_argument("--phase", required=True)
    parser.add_argument("--ready", dest="ready_path", type=Path, required=True)
    parser.add_argument("--days", type=int, required=True)
    parser.add_argument("--byte-quota", type=int, required=True)
    parser.add_argument("--now-ns", type=int, required=True)
    return parser


if __name__ == "__main__":
    if sys.argv[1:] == ["--descendant-only"]:
        time.sleep(300)
    else:
        _run(_parser().parse_args())
