"""Command-line portable bundle verifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .portable import (
    PlatformRuntimeError,
    capture_runtime_probe,
    create_portable_zip,
    validate_runtime_probe,
    verify_bundle,
    verify_portable_zip,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nvs-bundle")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("probe")
    verify = subparsers.add_parser("verify")
    verify.add_argument("root", type=Path)
    archive = subparsers.add_parser("zip")
    archive.add_argument("root", type=Path)
    archive.add_argument("destination", type=Path)
    verify_archive = subparsers.add_parser("verify-zip")
    verify_archive.add_argument("path", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "probe":
            probe = capture_runtime_probe()
            _print(
                {
                    "pointer_bits": probe.pointer_bits,
                    "python": f"{probe.python_major}.{probe.python_minor}",
                    "runtime_support": validate_runtime_probe(probe),
                    "system": probe.os_system,
                    "windows_build": probe.windows_build,
                }
            )
        elif args.command == "verify":
            manifest = verify_bundle(args.root)
            _print({"build_id": manifest.build_id, "manifest_sha256": manifest.sha256})
        elif args.command == "zip":
            _print(_receipt(create_portable_zip(args.root, args.destination)))
        else:
            _print(_receipt(verify_portable_zip(args.path)))
    except PlatformRuntimeError as cause:
        sys.stderr.write(
            json.dumps(
                {"error": {"code": cause.code, "safe_message": str(cause)}},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
        return 2
    return 0


def _receipt(value) -> dict[str, object]:
    return {
        "archive_sha256": value.archive_sha256,
        "archive_size": value.archive_size,
        "file_count": value.file_count,
        "manifest_sha256": value.manifest_sha256,
    }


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
