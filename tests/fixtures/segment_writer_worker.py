"""Subprocess fixture paused at a segment publication crash boundary."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.repository import new_uuid7
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.segmented_ingest import CanonicalObservationRow, IngestProtocol

try:
    from .segment_codec_fixture import FixtureSegmentCodec
except ImportError:  # Direct script execution places this directory on sys.path.
    from segment_codec_fixture import FixtureSegmentCodec


def fixture_id(sequence: int) -> str:
    return new_uuid7(unix_ms=1_731_000_000_000 + sequence, random_bits=sequence)


def fixture_rows() -> tuple[CanonicalObservationRow, ...]:
    return tuple(
        CanonicalObservationRow(
            row_id=fixture_id(100 + sequence),
            project_id=fixture_id(1),
            run_id=fixture_id(2),
            device_id=fixture_id(3),
            listener_id=fixture_id(4),
            worker_instance_id=fixture_id(5),
            protocol=IngestProtocol.FLOW,
            schema_version=3,
            worker_generation=4,
            received_at_ns=1_731_000_000_000_000_000 + sequence,
            source_at_ns=1_730_999_999_000_000_000 + sequence,
            monotonic_ns=700_000 + sequence,
            source_sequence=sequence,
            segment_sequence=sequence,
            payload={"bytes": sequence * 10, "source": "process-kill-fixture"},
        )
        for sequence in (1, 2, 3)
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
                "segment_id": args.segment_id,
            },
        )
        time.sleep(300)

    with SegmentCatalog(args.catalog_path) as catalog:
        with SegmentedIngestWriter(
            args.workspace_path,
            catalog=catalog,
            codec=(ParquetSegmentCodec() if args.codec == "parquet" else FixtureSegmentCodec()),
        ) as writer:
            writer.publish(
                args.segment_id,
                fixture_rows(),
                fault_hook=pause_at_boundary,
                now_ns=1_731_000_000_100_000_000,
            )
    raise RuntimeError(f"publication did not pause at phase {args.phase!r}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", dest="workspace_path", type=Path, required=True)
    parser.add_argument("--catalog", dest="catalog_path", type=Path, required=True)
    parser.add_argument("--segment-id", required=True)
    parser.add_argument(
        "--phase",
        choices=(
            "after_prepare",
            "after_temp_write",
            "after_footer_validation",
            "after_atomic_rename",
            "after_catalog_commit",
        ),
        required=True,
    )
    parser.add_argument("--ready", dest="ready_path", type=Path, required=True)
    parser.add_argument("--codec", choices=("fixture", "parquet"), default="fixture")
    return parser


if __name__ == "__main__":
    if sys.argv[1:] == ["--descendant-only"]:
        time.sleep(300)
    else:
        _run(_parser().parse_args())
