"""Dispatch the shared frozen console executable by its immutable file name."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path

from netverify.cli import main as cli_main

from .bundle_cli import main as bundle_main
from .processes import engine_main, storage_main, worker_main
from .smoke import cli_smoke_payload


def main(argv: Sequence[str] | None = None, *, executable: str | None = None) -> int:
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    executable_name = Path(sys.executable if executable is None else executable).stem.casefold()
    if executable_name == "nvs-bundle":
        return bundle_main(list(arguments))
    process_main = {
        "nvs-engine": engine_main,
        "nvs-storage": storage_main,
        "nvs-worker": worker_main,
    }.get(executable_name)
    if process_main is not None:
        if arguments:
            raise SystemExit(f"{executable_name} does not accept command arguments")
        return process_main()
    if executable_name != "nvs":
        raise SystemExit("portable console executable name is not recognized")
    if arguments == ("--runtime-smoke",):
        sys.stdout.write(
            json.dumps(
                cli_smoke_payload(),
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
        sys.stdout.flush()
        return 0
    return cli_main(arguments)
