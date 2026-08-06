from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from netverify.platform_runtime import (
    PlatformRuntimeError,
    create_portable_zip,
    validate_runtime_probe,
)
from netverify.platform_runtime.portable import capture_runtime_probe
from netverify.platform_runtime.release import (
    PortableBuildPlan,
    ensure_pyinstaller_version,
    finalize_pyinstaller_bundle,
    pyinstaller_command,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build-portable")
    parser.add_argument("--version", required=True)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--output-root", type=Path, default=Path(".codex-tmp/portable-build"))
    args = parser.parse_args(argv)
    try:
        repository = Path(__file__).resolve().parents[1]
        plan = PortableBuildPlan(repository, args.output_root, args.version, args.build_id)
        validate_runtime_probe(capture_runtime_probe())
        ensure_pyinstaller_version()
        plan.output_root.mkdir(parents=True, exist_ok=True)
        completed = subprocess.run(pyinstaller_command(plan), cwd=repository, check=False)
        if completed.returncode != 0:
            return completed.returncode
        manifest = finalize_pyinstaller_bundle(plan)
        archive = create_portable_zip(plan.bundle_root, plan.archive_path)
        _print(
            {
                "archive_path": str(plan.archive_path),
                "archive_sha256": archive.archive_sha256,
                "bundle_root": str(plan.bundle_root),
                "file_count": archive.file_count,
                "manifest_sha256": manifest.sha256,
            }
        )
        return 0
    except PlatformRuntimeError as cause:
        sys.stderr.write(
            json.dumps(
                {"error": {"code": cause.code, "safe_message": str(cause)}},
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
        return 2


def _print(payload: dict[str, object]) -> None:
    print(
        json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
