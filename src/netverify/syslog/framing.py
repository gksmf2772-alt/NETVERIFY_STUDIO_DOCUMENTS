"""Bounded incremental RFC 6587 Syslog stream framing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum


class SyslogFraming(str, Enum):
    OCTET_COUNTING = "octet-counting"
    NON_TRANSPARENT = "non-transparent"
    AUTO_BOUNDED = "auto-bounded"


class SyslogFramingError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SyslogTcpProfile:
    framing: SyslogFraming
    max_frame_bytes: int = 8192
    max_prefix_digits: int = 8
    read_chunk_bytes: int = 16384

    def __post_init__(self) -> None:
        if not isinstance(self.framing, SyslogFraming):
            raise TypeError("framing must be SyslogFraming")
        for label, value in (
            ("max_frame_bytes", self.max_frame_bytes),
            ("max_prefix_digits", self.max_prefix_digits),
            ("read_chunk_bytes", self.read_chunk_bytes),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{label} must be a positive integer")
        if self.max_prefix_digits > 18:
            raise ValueError("max_prefix_digits cannot exceed 18")
        if self.read_chunk_bytes > 1024 * 1024:
            raise ValueError("read_chunk_bytes cannot exceed 1 MiB")

    def to_payload(self) -> dict[str, object]:
        return {
            "framing": self.framing.value,
            "max_frame_bytes": self.max_frame_bytes,
            "max_prefix_digits": self.max_prefix_digits,
            "read_chunk_bytes": self.read_chunk_bytes,
        }

    @property
    def profile_sha256(self) -> str:
        serialized = json.dumps(
            self.to_payload(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return hashlib.sha256(serialized).hexdigest()


class SyslogStreamDecoder:
    def __init__(self, profile: SyslogTcpProfile) -> None:
        if not isinstance(profile, SyslogTcpProfile):
            raise TypeError("profile must be SyslogTcpProfile")
        self._profile = profile
        self._buffer = bytearray()
        self._selected: SyslogFraming | None = (
            None if profile.framing is SyslogFraming.AUTO_BOUNDED else profile.framing
        )
        self._failed = False

    @property
    def effective_framing(self) -> SyslogFraming | None:
        return self._selected

    @property
    def buffered_bytes(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes) -> tuple[bytes, ...]:
        if self._failed:
            raise SyslogFramingError(
                "SYSLOG_FRAMING_CONNECTION_FAILED",
                "framing decoder cannot continue after a fatal error",
            )
        if not isinstance(data, bytes):
            raise TypeError("stream data must be bytes")
        if not data:
            return ()
        self._buffer.extend(data)
        try:
            if self._selected is None:
                self._select_auto_framing()
            if self._selected is None:
                self._enforce_unclassified_bound()
                return ()
            if self._selected is SyslogFraming.OCTET_COUNTING:
                return self._decode_octet_counting()
            return self._decode_non_transparent()
        except SyslogFramingError:
            self._failed = True
            raise

    def end_of_stream(self) -> None:
        if self._failed:
            return
        if self._buffer:
            self._failed = True
            raise SyslogFramingError(
                "SYSLOG_FRAME_TRUNCATED",
                "connection ended with an incomplete Syslog frame",
            )

    def _select_auto_framing(self) -> None:
        if not self._buffer:
            return
        line_feed = self._buffer.find(b"\n")
        if 0x30 <= self._buffer[0] <= 0x39:
            space = self._buffer.find(b" ")
            if space < 0:
                if line_feed >= 0:
                    self._selected = SyslogFraming.NON_TRANSPARENT
                return
            prefix = bytes(self._buffer[:space])
            if not prefix.isdigit():
                if line_feed >= 0:
                    self._selected = SyslogFraming.NON_TRANSPARENT
                return
            length = self._parse_length(prefix)
            frame_end = space + 1 + length
            if line_feed >= 0 and line_feed <= frame_end:
                raise SyslogFramingError(
                    "SYSLOG_AUTO_FRAMING_AMBIGUOUS",
                    "first complete frame matches both supported framing modes",
                )
            if len(self._buffer) >= frame_end:
                self._selected = SyslogFraming.OCTET_COUNTING
            return
        if line_feed >= 0:
            self._selected = SyslogFraming.NON_TRANSPARENT

    def _decode_octet_counting(self) -> tuple[bytes, ...]:
        frames: list[bytes] = []
        while self._buffer:
            space = self._buffer.find(b" ")
            if space < 0:
                if len(self._buffer) > self._profile.max_prefix_digits:
                    raise SyslogFramingError(
                        "SYSLOG_OCTET_PREFIX_INVALID",
                        "octet-counting prefix is missing a bounded separator",
                    )
                if any(not 0x30 <= octet <= 0x39 for octet in self._buffer):
                    raise SyslogFramingError(
                        "SYSLOG_OCTET_PREFIX_INVALID",
                        "octet-counting prefix must contain decimal digits",
                    )
                break
            prefix = bytes(self._buffer[:space])
            length = self._parse_length(prefix)
            frame_end = space + 1 + length
            if len(self._buffer) < frame_end:
                break
            frame = bytes(self._buffer[space + 1 : frame_end])
            del self._buffer[:frame_end]
            frames.append(frame)
        return tuple(frames)

    def _decode_non_transparent(self) -> tuple[bytes, ...]:
        frames: list[bytes] = []
        while True:
            line_feed = self._buffer.find(b"\n")
            if line_feed < 0:
                if len(self._buffer) > self._profile.max_frame_bytes:
                    raise SyslogFramingError(
                        "SYSLOG_FRAME_TOO_LARGE",
                        "non-transparent frame exceeds its configured bound",
                    )
                break
            if line_feed > self._profile.max_frame_bytes:
                raise SyslogFramingError(
                    "SYSLOG_FRAME_TOO_LARGE",
                    "non-transparent frame exceeds its configured bound",
                )
            frame = bytes(self._buffer[:line_feed])
            del self._buffer[: line_feed + 1]
            if not frame:
                raise SyslogFramingError(
                    "SYSLOG_FRAME_EMPTY",
                    "empty non-transparent Syslog frame is not allowed",
                )
            frames.append(frame)
        return tuple(frames)

    def _parse_length(self, prefix: bytes) -> int:
        if (
            not prefix
            or len(prefix) > self._profile.max_prefix_digits
            or not prefix.isdigit()
            or (len(prefix) > 1 and prefix.startswith(b"0"))
        ):
            raise SyslogFramingError(
                "SYSLOG_OCTET_PREFIX_INVALID",
                "octet-counting prefix is invalid",
            )
        length = int(prefix)
        if length < 1:
            raise SyslogFramingError(
                "SYSLOG_FRAME_EMPTY",
                "empty octet-counted Syslog frame is not allowed",
            )
        if length > self._profile.max_frame_bytes:
            raise SyslogFramingError(
                "SYSLOG_FRAME_TOO_LARGE",
                "octet-counted frame exceeds its configured bound",
            )
        return length

    def _enforce_unclassified_bound(self) -> None:
        maximum = self._profile.max_frame_bytes + self._profile.max_prefix_digits + 2
        if len(self._buffer) > maximum:
            raise SyslogFramingError(
                "SYSLOG_AUTO_FRAMING_UNDECIDABLE",
                "auto-bounded framing could not be selected within the configured bound",
            )
