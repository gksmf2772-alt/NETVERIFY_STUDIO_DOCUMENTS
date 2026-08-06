from __future__ import annotations

import argparse
import json
import sys
import tempfile
import zipfile
from pathlib import Path

from netverify.platform_runtime import (
    PlatformRuntimeError,
    offline_smoke_payload,
    run_portable_offline_smoke,
    verify_portable_zip,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="smoke-portable")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        archive = args.archive.resolve()
        verify_portable_zip(archive)
        temporary_parent = Path(".codex-tmp").resolve()
        temporary_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="portable-smoke-", dir=temporary_parent) as value:
            root = Path(value)
            program = root / "program"
            data = root / "data"
            program.mkdir()
            with zipfile.ZipFile(archive, "r") as bundle:
                bundle.extractall(program)
            receipt = run_portable_offline_smoke(program, data)
            payload = offline_smoke_payload(receipt)
            if args.receipt is not None:
                destination = args.receipt.resolve()
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(
                    json.dumps(
                        payload,
                        ensure_ascii=False,
                        allow_nan=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    + "\n",
                    encoding="utf-8",
                )
            print(
                json.dumps(
                    payload,
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        return 0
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


if __name__ == "__main__":
    raise SystemExit(main())
