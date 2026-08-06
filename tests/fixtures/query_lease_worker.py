"""Subprocess fixture holding one cross-process retention query lease."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from netverify.storage.retention import QueryLeaseRegistry


def _run(args: argparse.Namespace) -> None:
    registry = QueryLeaseRegistry(args.catalog_path)
    with registry.acquire((args.segment_id,)) as lease:
        temporary = args.ready_path.with_suffix(args.ready_path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "lease_id": lease.lease_id,
                    "process_id": lease.process_id,
                    "segment_id": args.segment_id,
                },
                ensure_ascii=True,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        temporary.replace(args.ready_path)
        time.sleep(300)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", dest="catalog_path", type=Path, required=True)
    parser.add_argument("--segment-id", required=True)
    parser.add_argument("--ready", dest="ready_path", type=Path, required=True)
    return parser


if __name__ == "__main__":
    _run(_parser().parse_args())
