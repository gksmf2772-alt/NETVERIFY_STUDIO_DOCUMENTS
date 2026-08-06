from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

from netverify.engine import RecoveryInspection, ScenarioRecoveryCoordinator
from netverify.storage import SqliteRepository

_SEGMENT_BYTES = b"netverify-complete-segment-v1\n"
_ARTIFACT_BYTES = b"netverify-complete-artifact-v1\n"


def _write_json(path: Path, payload: object) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=True, sort_keys=True),
        encoding="utf-8",
    )
    temporary.replace(path)


def _write_completed(path: Path, content: bytes) -> str:
    digest = hashlib.sha256(content).hexdigest()
    if path.exists():
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise RuntimeError("completed artifact hash changed")
        return digest
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(content)
    temporary.replace(path)
    return digest


async def _wait_for_start(path: Path) -> None:
    while not path.exists():
        await asyncio.sleep(0.01)


class _FilePostconditionAdapter:
    def __init__(self, effect_path: Path, ready_path: Path, descendant_pid: int) -> None:
        self.effect_path = effect_path
        self.ready_path = ready_path
        self.descendant_pid = descendant_pid

    async def inspect(self, request):
        converged = self.effect_path.exists()
        return RecoveryInspection(
            status="CONVERGED" if converged else "NEEDS_ACTION",
            residual_resources=() if converged else ({"target": request.target},),
            details={"effect_exists": converged},
        )

    async def execute(self, request):
        self.effect_path.write_text(request.idempotency_key, encoding="utf-8")
        _write_json(
            self.ready_path,
            {
                "descendant_pid": self.descendant_pid,
                "phase": "cleanup_execute",
                "run_id": request.run_id,
            },
        )
        await asyncio.sleep(300)


async def _run(args: argparse.Namespace) -> None:
    await _wait_for_start(args.start_path)
    descendant = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--descendant-only"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    args.descendant_path.write_text(str(descendant.pid), encoding="ascii")
    repository = SqliteRepository(args.database_path)
    try:
        if repository.get_run(args.run_id) is None:
            raise RuntimeError("fixture Run does not exist")
        if args.mode == "idle":
            _write_json(
                args.ready_path,
                {
                    "descendant_pid": descendant.pid,
                    "phase": "idle",
                    "run_id": args.run_id,
                },
            )
            await asyncio.sleep(300)
            return
        if args.mode == "cleanup":
            adapter = _FilePostconditionAdapter(
                args.effect_path,
                args.ready_path,
                descendant.pid,
            )
            coordinator = ScenarioRecoveryCoordinator(
                repository,
                adapters={"fixture.stop": adapter},
            )
            await coordinator.recover_run(args.run_id)
            raise RuntimeError("cleanup fixture unexpectedly completed")

        async def flush(run_id: str) -> None:
            args.artifact_dir.mkdir(parents=True, exist_ok=True)
            segment_hash = _write_completed(
                args.artifact_dir / "segment.complete",
                _SEGMENT_BYTES,
            )
            artifact_hash = _write_completed(
                args.artifact_dir / "artifact.complete",
                _ARTIFACT_BYTES,
            )
            _write_json(
                args.ready_path,
                {
                    "artifact_hash": artifact_hash,
                    "descendant_pid": descendant.pid,
                    "phase": "flush_complete",
                    "run_id": run_id,
                    "segment_hash": segment_hash,
                },
            )
            await asyncio.sleep(300)

        coordinator = ScenarioRecoveryCoordinator(
            repository,
            adapters={},
            flush=flush,
        )
        await coordinator.recover_run(args.run_id)
        raise RuntimeError("flush fixture unexpectedly completed")
    finally:
        repository.close()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--descendant-only", action="store_true")
    parser.add_argument("--database", dest="database_path", type=Path)
    parser.add_argument("--mode", choices=("idle", "cleanup", "flush"))
    parser.add_argument("--run-id")
    parser.add_argument("--start", dest="start_path", type=Path)
    parser.add_argument("--ready", dest="ready_path", type=Path)
    parser.add_argument("--descendant", dest="descendant_path", type=Path)
    parser.add_argument("--effect", dest="effect_path", type=Path)
    parser.add_argument("--artifact-dir", type=Path)
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    if args.descendant_only:
        time.sleep(300)
        return
    required = (
        args.database_path,
        args.mode,
        args.run_id,
        args.start_path,
        args.ready_path,
        args.descendant_path,
        args.effect_path,
        args.artifact_dir,
    )
    if any(value is None for value in required):
        raise SystemExit("fixture arguments are incomplete")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
