"""Subprocess fixture paused at a recoverable closed-backup boundary."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from netverify.storage.backup import (
    ClosedBackupManager,
    NetworkShareInspection,
)
from netverify.storage.workspace_policy import DRIVE_REMOTE


class _LocalRemoteProbe:
    def inspect(self, path: Path) -> NetworkShareInspection:
        resolved = path.resolve()
        return NetworkShareInspection(
            path=resolved,
            remote=True,
            exists=resolved.exists(),
            is_directory=resolved.is_dir(),
            drive_type=DRIVE_REMOTE,
        )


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

    manager = ClosedBackupManager(
        args.workspace_path,
        catalog_path=args.catalog_path,
        target_probe=_LocalRemoteProbe(),
    )
    manager.backup(
        args.target_path,
        engine_shutdown_confirmed=True,
        now_ns=args.now_ns,
        fault_hook=pause_at_boundary,
    )
    raise RuntimeError(f"closed backup did not pause at phase {args.phase!r}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", dest="workspace_path", type=Path, required=True)
    parser.add_argument("--catalog", dest="catalog_path", type=Path, required=True)
    parser.add_argument("--target", dest="target_path", type=Path, required=True)
    parser.add_argument("--phase", required=True)
    parser.add_argument("--ready", dest="ready_path", type=Path, required=True)
    parser.add_argument("--now-ns", type=int, required=True)
    return parser


if __name__ == "__main__":
    if sys.argv[1:] == ["--descendant-only"]:
        time.sleep(300)
    else:
        _run(_parser().parse_args())
