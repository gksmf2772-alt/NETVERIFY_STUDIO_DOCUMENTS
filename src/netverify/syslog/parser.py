"""Bounded raw-preserving RFC 3164/5424 Syslog parser."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

_PRI = re.compile(rb"^<([0-9]{1,3})>")
_RFC3164_TIME = re.compile(
    rb"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ 0-9][0-9]) "
    rb"([0-9]{2}):([0-9]{2}):([0-9]{2}) "
)
_MONTHS = {
    b"Jan": 1,
    b"Feb": 2,
    b"Mar": 3,
    b"Apr": 4,
    b"May": 5,
    b"Jun": 6,
    b"Jul": 7,
    b"Aug": 8,
    b"Sep": 9,
    b"Oct": 10,
    b"Nov": 11,
    b"Dec": 12,
}
_CONTROL = frozenset(range(0x00, 0x09)) | frozenset({0x0B, 0x0C, *range(0x0E, 0x20), 0x7F})


@dataclass(frozen=True, slots=True)
class SyslogParserLimits:
    max_datagram_bytes: int = 65507
    max_message_bytes: int = 8192
    max_structured_elements: int = 64
    max_structured_parameters: int = 128

    def __post_init__(self) -> None:
        for value in (
            self.max_datagram_bytes,
            self.max_message_bytes,
            self.max_structured_elements,
            self.max_structured_parameters,
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("Syslog parser limits must be positive integers")
        if self.max_message_bytes > self.max_datagram_bytes:
            raise ValueError("message limit cannot exceed datagram limit")


@dataclass(frozen=True, slots=True)
class SyslogParserProfile:
    timezone_name: str
    timezone_offset_minutes: int
    limits: SyslogParserLimits = SyslogParserLimits()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timezone_name, str)
            or not self.timezone_name
            or self.timezone_name != self.timezone_name.strip()
        ):
            raise ValueError("timezone_name must be non-empty and trimmed")
        if (
            isinstance(self.timezone_offset_minutes, bool)
            or not isinstance(self.timezone_offset_minutes, int)
            or not -1439 <= self.timezone_offset_minutes <= 1439
        ):
            raise ValueError("timezone offset must be between -1439 and 1439 minutes")

    @property
    def timezone(self) -> timezone:
        return timezone(
            timedelta(minutes=self.timezone_offset_minutes),
            name=self.timezone_name,
        )


@dataclass(frozen=True, slots=True)
class SyslogIssue:
    code: str
    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class StructuredDataElement:
    element_id: str
    parameters: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class SyslogEvent:
    event_id: str
    format: str
    received_at_ns: int
    source_host: str
    source_port: int
    pri: int | None
    facility: int | None
    severity: int | None
    version: int | None
    source_timestamp: str | None
    source_timestamp_offset: int | None
    source_timestamp_length: int
    source_timezone: str | None
    timestamp_inferred: bool
    hostname: str | None
    app_name: str | None
    procid: str | None
    msgid: str | None
    structured_data: tuple[StructuredDataElement, ...]
    message: str
    message_bom: bool
    issues: tuple[SyslogIssue, ...]
    raw: bytes

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    def to_payload(self) -> dict[str, object]:
        return {
            "app_name": self.app_name,
            "event_id": self.event_id,
            "facility": self.facility,
            "format": self.format,
            "hostname": self.hostname,
            "issues": [
                {"code": issue.code, "length": issue.length, "offset": issue.offset}
                for issue in self.issues
            ],
            "message": self.message,
            "message_bom": self.message_bom,
            "msgid": self.msgid,
            "pri": self.pri,
            "procid": self.procid,
            "raw_base64": base64.b64encode(self.raw).decode("ascii"),
            "raw_sha256": self.raw_sha256,
            "received_at_ns": self.received_at_ns,
            "severity": self.severity,
            "source_host": self.source_host,
            "source_port": self.source_port,
            "source_timestamp": self.source_timestamp,
            "source_timestamp_length": self.source_timestamp_length,
            "source_timestamp_offset": self.source_timestamp_offset,
            "source_timezone": self.source_timezone,
            "structured_data": [
                {
                    "element_id": element.element_id,
                    "parameters": [
                        {"name": name, "value": value} for name, value in element.parameters
                    ],
                }
                for element in self.structured_data
            ],
            "timestamp_inferred": self.timestamp_inferred,
            "version": self.version,
        }


class SyslogParser:
    def __init__(self, profile: SyslogParserProfile) -> None:
        if not isinstance(profile, SyslogParserProfile):
            raise TypeError("profile must be SyslogParserProfile")
        self._profile = profile

    @property
    def profile(self) -> SyslogParserProfile:
        return self._profile

    def parse(
        self,
        raw: bytes,
        *,
        event_id: str,
        received_at_ns: int,
        source_host: str,
        source_port: int,
        truncated: bool = False,
    ) -> SyslogEvent:
        self._validate_envelope(
            raw,
            event_id=event_id,
            received_at_ns=received_at_ns,
            source_host=source_host,
            source_port=source_port,
        )
        issues: list[SyslogIssue] = []
        if len(raw) > self._profile.limits.max_message_bytes:
            issues.append(
                SyslogIssue(
                    "OVERSIZE",
                    self._profile.limits.max_message_bytes,
                    len(raw) - self._profile.limits.max_message_bytes,
                )
            )
        if truncated:
            issues.append(SyslogIssue("TRUNCATED", len(raw), 0))
        issues.extend(_byte_issues(raw))

        pri, payload_offset = _parse_pri(raw, issues)
        facility = pri // 8 if pri is not None else None
        severity = pri % 8 if pri is not None else None
        payload = raw[payload_offset:]
        if _looks_like_rfc5424(payload):
            parsed = self._parse_rfc5424(payload, payload_offset, received_at_ns, issues)
        else:
            parsed = self._parse_rfc3164(payload, payload_offset, received_at_ns, issues)
        timestamp_offset, timestamp_length = _timestamp_span(
            raw,
            payload_offset=payload_offset,
            format_name=str(parsed["format"]),
        )
        return SyslogEvent(
            event_id=event_id,
            received_at_ns=received_at_ns,
            source_host=source_host,
            source_port=source_port,
            pri=pri,
            facility=facility,
            severity=severity,
            source_timestamp_offset=timestamp_offset,
            source_timestamp_length=timestamp_length,
            raw=raw,
            issues=tuple(sorted(issues, key=lambda issue: (issue.offset, issue.code))),
            **parsed,
        )

    def _parse_rfc5424(
        self,
        payload: bytes,
        base_offset: int,
        received_at_ns: int,
        issues: list[SyslogIssue],
    ) -> dict[str, object]:
        tokens: list[tuple[bytes, int]] = []
        cursor = 0
        for _ in range(6):
            space = payload.find(b" ", cursor)
            if space < 0:
                issues.append(
                    SyslogIssue(
                        "RFC5424_HEADER_TRUNCATED",
                        base_offset + cursor,
                        len(payload) - cursor,
                    )
                )
                return self._malformed(payload, base_offset, issues)
            tokens.append((payload[cursor:space], base_offset + cursor))
            cursor = space + 1
        version_token, version_offset = tokens[0]
        try:
            version = int(version_token)
        except ValueError:
            version = None
            issues.append(SyslogIssue("VERSION_INVALID", version_offset, len(version_token)))
        timestamp, source_timezone, inferred = self._parse_timestamp(
            tokens[1][0],
            tokens[1][1],
            received_at_ns,
            issues,
        )
        hostname = _header_value(tokens[2], "HOSTNAME_INVALID", 255, issues)
        app_name = _header_value(tokens[3], "APP_NAME_INVALID", 48, issues)
        procid = _header_value(tokens[4], "PROCID_INVALID", 128, issues)
        msgid = _header_value(tokens[5], "MSGID_INVALID", 32, issues)
        structured_data, cursor = _parse_structured_data(
            payload,
            cursor,
            base_offset,
            self._profile.limits,
            issues,
        )
        message_raw = b""
        if cursor < len(payload):
            if payload[cursor : cursor + 1] == b" ":
                message_raw = payload[cursor + 1 :]
                message_offset = base_offset + cursor + 1
            else:
                issues.append(SyslogIssue("RFC5424_SEPARATOR_MISSING", base_offset + cursor, 1))
                message_raw = payload[cursor:]
                message_offset = base_offset + cursor
        else:
            message_offset = base_offset + cursor
        message, message_bom = _decode_message(message_raw, message_offset, issues)
        return {
            "format": "RFC5424",
            "version": version,
            "source_timestamp": timestamp,
            "source_timezone": source_timezone,
            "timestamp_inferred": inferred,
            "hostname": hostname,
            "app_name": app_name,
            "procid": procid,
            "msgid": msgid,
            "structured_data": structured_data,
            "message": message,
            "message_bom": message_bom,
        }

    def _parse_rfc3164(
        self,
        payload: bytes,
        base_offset: int,
        received_at_ns: int,
        issues: list[SyslogIssue],
    ) -> dict[str, object]:
        match = _RFC3164_TIME.match(payload)
        if match is None:
            issues.append(SyslogIssue("RFC3164_HEADER_INVALID", base_offset, min(len(payload), 16)))
            return self._malformed(payload, base_offset, issues)
        received = datetime.fromtimestamp(received_at_ns / 1_000_000_000, UTC)
        received_local = received.astimezone(self._profile.timezone)
        try:
            timestamp = datetime(
                received_local.year,
                _MONTHS[match.group(1)],
                int(match.group(2)),
                int(match.group(3)),
                int(match.group(4)),
                int(match.group(5)),
                tzinfo=self._profile.timezone,
            )
        except ValueError:
            issues.append(SyslogIssue("TIMESTAMP_INVALID", base_offset, match.end()))
            source_timestamp = None
        else:
            source_timestamp = timestamp.isoformat()
        cursor = match.end()
        host_end = payload.find(b" ", cursor)
        if host_end < 0:
            issues.append(
                SyslogIssue("RFC3164_HOSTNAME_MISSING", base_offset + cursor, len(payload) - cursor)
            )
            return self._malformed(payload, base_offset, issues)
        hostname = _decode_ascii_field(
            payload[cursor:host_end],
            base_offset + cursor,
            "HOSTNAME_INVALID",
            issues,
        )
        remainder_offset = host_end + 1
        remainder = payload[remainder_offset:]
        app_name, procid, message_raw, message_relative_offset = _parse_3164_tag(remainder)
        message_offset = base_offset + remainder_offset + message_relative_offset
        message, message_bom = _decode_message(message_raw, message_offset, issues)
        return {
            "format": "RFC3164",
            "version": None,
            "source_timestamp": source_timestamp,
            "source_timezone": self._profile.timezone_name,
            "timestamp_inferred": True,
            "hostname": hostname,
            "app_name": app_name,
            "procid": procid,
            "msgid": None,
            "structured_data": (),
            "message": message,
            "message_bom": message_bom,
        }

    def _parse_timestamp(
        self,
        token: bytes,
        offset: int,
        received_at_ns: int,
        issues: list[SyslogIssue],
    ) -> tuple[str | None, str | None, bool]:
        if token == b"-":
            return None, None, False
        text = _decode_ascii_field(token, offset, "TIMESTAMP_INVALID", issues)
        if text is None:
            return None, None, False
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            issues.append(SyslogIssue("TIMESTAMP_INVALID", offset, len(token)))
            return None, None, False
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=self._profile.timezone)
            issues.append(SyslogIssue("TIMEZONE_INFERRED", offset, len(token)))
            return parsed.isoformat(), self._profile.timezone_name, True
        del received_at_ns
        return parsed.isoformat(), str(parsed.tzinfo), False

    @staticmethod
    def _malformed(
        payload: bytes,
        base_offset: int,
        issues: list[SyslogIssue],
    ) -> dict[str, object]:
        message, message_bom = _decode_message(payload, base_offset, issues)
        return {
            "format": "MALFORMED",
            "version": None,
            "source_timestamp": None,
            "source_timezone": None,
            "timestamp_inferred": False,
            "hostname": None,
            "app_name": None,
            "procid": None,
            "msgid": None,
            "structured_data": (),
            "message": message,
            "message_bom": message_bom,
        }

    def _validate_envelope(
        self,
        raw: bytes,
        *,
        event_id: str,
        received_at_ns: int,
        source_host: str,
        source_port: int,
    ) -> None:
        if not isinstance(raw, bytes):
            raise TypeError("raw Syslog datagram must be bytes")
        if len(raw) > self._profile.limits.max_datagram_bytes:
            raise ValueError("Syslog datagram exceeds the UDP capture limit")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("event_id must be non-empty")
        if (
            isinstance(received_at_ns, bool)
            or not isinstance(received_at_ns, int)
            or received_at_ns < 0
        ):
            raise ValueError("received_at_ns must be non-negative integer nanoseconds")
        if not isinstance(source_host, str) or not source_host:
            raise ValueError("source_host must be non-empty")
        if (
            isinstance(source_port, bool)
            or not isinstance(source_port, int)
            or not 0 <= source_port <= 65535
        ):
            raise ValueError("source_port must be from 0 through 65535")


def _parse_pri(raw: bytes, issues: list[SyslogIssue]) -> tuple[int | None, int]:
    match = _PRI.match(raw)
    if match is None:
        issues.append(SyslogIssue("PRI_MISSING_OR_INVALID", 0, min(len(raw), 5)))
        return None, 0
    pri = int(match.group(1))
    if pri > 191:
        issues.append(SyslogIssue("PRI_OUT_OF_RANGE", 1, len(match.group(1))))
        return None, match.end()
    return pri, match.end()


def _looks_like_rfc5424(payload: bytes) -> bool:
    first_space = payload.find(b" ")
    return first_space > 0 and payload[:first_space].isdigit()


def _timestamp_span(
    raw: bytes,
    *,
    payload_offset: int,
    format_name: str,
) -> tuple[int | None, int]:
    payload = raw[payload_offset:]
    if format_name == "RFC3164":
        match = _RFC3164_TIME.match(payload)
        return (payload_offset, match.end() - 1) if match is not None else (None, 0)
    if format_name == "RFC5424":
        version_end = payload.find(b" ")
        if version_end < 0:
            return None, 0
        timestamp_start = version_end + 1
        timestamp_end = payload.find(b" ", timestamp_start)
        if timestamp_end < 0:
            return None, 0
        return payload_offset + timestamp_start, timestamp_end - timestamp_start
    return None, 0


def _header_value(
    token_with_offset: tuple[bytes, int],
    issue_code: str,
    max_length: int,
    issues: list[SyslogIssue],
) -> str | None:
    token, offset = token_with_offset
    if token == b"-":
        return None
    if len(token) > max_length:
        issues.append(SyslogIssue(issue_code, offset + max_length, len(token) - max_length))
    return _decode_ascii_field(token, offset, issue_code, issues)


def _decode_ascii_field(
    token: bytes,
    offset: int,
    issue_code: str,
    issues: list[SyslogIssue],
) -> str | None:
    try:
        text = token.decode("ascii")
    except UnicodeDecodeError as cause:
        issues.append(
            SyslogIssue(
                issue_code,
                offset + cause.start,
                max(1, cause.end - cause.start),
            )
        )
        return token.decode("ascii", errors="replace")
    if not text:
        issues.append(SyslogIssue(issue_code, offset, 0))
        return None
    return text


def _parse_structured_data(
    payload: bytes,
    cursor: int,
    base_offset: int,
    limits: SyslogParserLimits,
    issues: list[SyslogIssue],
) -> tuple[tuple[StructuredDataElement, ...], int]:
    if payload[cursor : cursor + 1] == b"-":
        return (), cursor + 1
    elements: list[StructuredDataElement] = []
    parameter_count = 0
    while payload[cursor : cursor + 1] == b"[":
        element_start = cursor
        cursor += 1
        id_end = cursor
        while id_end < len(payload) and payload[id_end] not in b" ]":
            id_end += 1
        element_id = _decode_ascii_field(
            payload[cursor:id_end],
            base_offset + cursor,
            "SD_ID_INVALID",
            issues,
        )
        cursor = id_end
        parameters: list[tuple[str, str]] = []
        while cursor < len(payload) and payload[cursor : cursor + 1] == b" ":
            cursor += 1
            name_end = payload.find(b"=", cursor)
            if name_end < 0 or payload[name_end + 1 : name_end + 2] != b'"':
                issues.append(
                    SyslogIssue("SD_PARAM_INVALID", base_offset + cursor, len(payload) - cursor)
                )
                cursor = len(payload)
                break
            name = _decode_ascii_field(
                payload[cursor:name_end],
                base_offset + cursor,
                "SD_PARAM_NAME_INVALID",
                issues,
            )
            cursor = name_end + 2
            value = bytearray()
            value_start = cursor
            closed = False
            while cursor < len(payload):
                current = payload[cursor]
                if current == 0x22:
                    cursor += 1
                    closed = True
                    break
                if current == 0x5C:
                    if cursor + 1 >= len(payload):
                        break
                    escaped = payload[cursor + 1]
                    if escaped not in (0x22, 0x5C, 0x5D):
                        issues.append(SyslogIssue("SD_ESCAPE_INVALID", base_offset + cursor, 2))
                    value.append(escaped)
                    cursor += 2
                    continue
                value.append(current)
                cursor += 1
            if not closed:
                issues.append(
                    SyslogIssue(
                        "SD_PARAM_TRUNCATED",
                        base_offset + value_start,
                        len(payload) - value_start,
                    )
                )
                cursor = len(payload)
                break
            decoded_value = _decode_utf8(bytes(value), base_offset + value_start, issues)
            parameters.append((name or "", decoded_value))
            parameter_count += 1
            if parameter_count > limits.max_structured_parameters:
                issues.append(SyslogIssue("SD_PARAM_LIMIT", base_offset + cursor, 0))
                break
        if payload[cursor : cursor + 1] != b"]":
            issues.append(
                SyslogIssue(
                    "SD_ELEMENT_TRUNCATED",
                    base_offset + element_start,
                    max(0, len(payload) - element_start),
                )
            )
            return tuple(elements), cursor
        cursor += 1
        elements.append(
            StructuredDataElement(
                element_id=element_id or "",
                parameters=tuple(parameters),
            )
        )
        if len(elements) > limits.max_structured_elements:
            issues.append(SyslogIssue("SD_ELEMENT_LIMIT", base_offset + cursor, 0))
            break
    if not elements:
        issues.append(SyslogIssue("STRUCTURED_DATA_INVALID", base_offset + cursor, 1))
    return tuple(elements), cursor


def _parse_3164_tag(payload: bytes) -> tuple[str | None, str | None, bytes, int]:
    colon = payload.find(b":")
    if colon < 0:
        return None, None, payload, 0
    tag = payload[:colon]
    message_offset = colon + 1
    if payload[message_offset : message_offset + 1] == b" ":
        message_offset += 1
    procid: str | None = None
    app_bytes = tag
    if tag.endswith(b"]") and b"[" in tag:
        bracket = tag.rfind(b"[")
        app_bytes = tag[:bracket]
        procid = tag[bracket + 1 : -1].decode("ascii", errors="replace") or None
    app_name = app_bytes.decode("ascii", errors="replace") or None
    return app_name, procid, payload[message_offset:], message_offset


def _decode_message(
    raw: bytes,
    offset: int,
    issues: list[SyslogIssue],
) -> tuple[str, bool]:
    message_bom = raw.startswith(b"\xef\xbb\xbf")
    if message_bom:
        issues.append(SyslogIssue("UTF8_BOM", offset, 3))
        raw = raw[3:]
        offset += 3
    return _decode_utf8(raw, offset, issues), message_bom


def _decode_utf8(raw: bytes, offset: int, issues: list[SyslogIssue]) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        cursor = 0
        while cursor < len(raw):
            try:
                raw[cursor:].decode("utf-8")
                break
            except UnicodeDecodeError as cause:
                start = cursor + cause.start
                end = cursor + max(cause.end, cause.start + 1)
                issues.append(SyslogIssue("INVALID_UTF8", offset + start, end - start))
                cursor = end
        return raw.decode("utf-8", errors="replace")


def _byte_issues(raw: bytes) -> list[SyslogIssue]:
    issues: list[SyslogIssue] = []
    cursor = 0
    while cursor < len(raw):
        if raw[cursor] not in _CONTROL:
            cursor += 1
            continue
        start = cursor
        while cursor < len(raw) and raw[cursor] in _CONTROL:
            cursor += 1
        issues.append(SyslogIssue("CONTROL_CHARACTER", start, cursor - start))
    bom_cursor = raw.find(b"\xef\xbb\xbf")
    while bom_cursor >= 0:
        if bom_cursor != 0:
            issues.append(SyslogIssue("UTF8_BOM_PRESENT", bom_cursor, 3))
        bom_cursor = raw.find(b"\xef\xbb\xbf", bom_cursor + 3)
    return issues
