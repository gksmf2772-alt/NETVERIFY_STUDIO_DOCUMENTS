"""Deterministic non-Parquet codec used to test the segment state machine."""

from __future__ import annotations

import hashlib
from pathlib import Path

from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    SegmentedIngestError,
    canonical_row_bytes,
    canonical_row_from_bytes,
)

_MAGIC = b"NETVERIFY-FIXTURE-SEGMENT-V1"
_FOOTER = b"NETVERIFY-FIXTURE-END:"


class FixtureSegmentCodec:
    """Exercise publication ordering without claiming to produce Parquet."""

    @property
    def format_id(self) -> str:
        return "fixture-not-parquet/v1"

    @property
    def file_extension(self) -> str:
        return ".fixture"

    def write_rows(self, path: Path, rows: tuple[CanonicalObservationRow, ...]) -> None:
        body = b"\n".join(canonical_row_bytes(row) for row in rows)
        content = (
            _MAGIC + b"\n" + body + b"\n" + _FOOTER + hashlib.sha256(body).hexdigest().encode()
        )
        path.write_bytes(content)

    def read_rows(self, path: Path) -> tuple[CanonicalObservationRow, ...]:
        self.validate_footer(path)
        content = path.read_bytes()
        body = content[len(_MAGIC) + 1 : -(len(_FOOTER) + 64 + 1)]
        return tuple(canonical_row_from_bytes(line) for line in body.splitlines())

    def validate_footer(self, path: Path) -> None:
        content = path.read_bytes()
        prefix = _MAGIC + b"\n"
        footer_size = len(_FOOTER) + 64 + 1
        if not content.startswith(prefix) or len(content) <= len(prefix) + footer_size:
            raise SegmentedIngestError(
                "FIXTURE_SEGMENT_INVALID",
                "fixture segment framing is invalid",
            )
        footer = content[-footer_size:]
        if not footer.startswith(b"\n" + _FOOTER):
            raise SegmentedIngestError(
                "FIXTURE_SEGMENT_INVALID",
                "fixture segment footer is missing",
            )
        body = content[len(prefix) : -footer_size]
        expected = hashlib.sha256(body).hexdigest().encode()
        if footer[1 + len(_FOOTER) :] != expected:
            raise SegmentedIngestError(
                "FIXTURE_SEGMENT_INVALID",
                "fixture segment footer hash changed",
            )
