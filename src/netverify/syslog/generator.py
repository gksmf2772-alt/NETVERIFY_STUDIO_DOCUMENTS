"""Deterministic, allowlisted Syslog generation and replay."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import socket
import ssl
import time
from dataclasses import dataclass, field
from enum import Enum

from netverify.security import (
    ArtifactAad,
    EncryptedArtifact,
    decrypt_secret_artifact,
)

from .framing import SyslogFraming
from .parser import SyslogEvent

_EXACT_REPLAY_AUTHORITY = object()


class SyslogGeneratorError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class SyslogGeneratorTransport(str, Enum):
    UDP = "udp"
    TCP = "tcp"
    TLS = "tls"


class SyslogReplayMode(str, Enum):
    GENERATE = "generate"
    EXACT_WIRE = "exact-wire"
    SEMANTIC_REGENERATE = "semantic-regenerate"


@dataclass(frozen=True, slots=True)
class SyslogDestination:
    transport: SyslogGeneratorTransport
    host: str
    port: int

    def __post_init__(self) -> None:
        if not isinstance(self.transport, SyslogGeneratorTransport):
            raise TypeError("transport must be SyslogGeneratorTransport")
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError as cause:
            raise ValueError("generator destination must be a numeric IP address") from cause
        if address.version != 4 or not address.is_loopback:
            raise ValueError("local Syslog generator destination must be IPv4 loopback")
        if address.is_multicast or address.is_unspecified:
            raise ValueError("multicast and unspecified destinations are forbidden")
        if address.version == 4 and str(address) == "255.255.255.255":
            raise ValueError("broadcast destination is forbidden")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("destination port must be from 1 through 65535")


@dataclass(frozen=True, slots=True)
class SyslogGeneratorPolicy:
    policy_id: str
    allowed_destinations: tuple[SyslogDestination, ...]
    allowed_source_hosts: tuple[str, ...]
    max_count: int
    max_rate_per_second: float
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id:
            raise ValueError("policy_id is required")
        if (
            not isinstance(self.allowed_destinations, tuple)
            or not self.allowed_destinations
            or any(not isinstance(item, SyslogDestination) for item in self.allowed_destinations)
            or len(set(self.allowed_destinations)) != len(self.allowed_destinations)
        ):
            raise ValueError("allowed_destinations must contain unique destinations")
        if (
            not isinstance(self.allowed_source_hosts, tuple)
            or not self.allowed_source_hosts
            or len(set(self.allowed_source_hosts)) != len(self.allowed_source_hosts)
        ):
            raise ValueError("allowed_source_hosts must contain unique hosts")
        for host in self.allowed_source_hosts:
            try:
                address = ipaddress.ip_address(host)
            except ValueError as cause:
                raise ValueError("source allowlist must contain numeric IP addresses") from cause
            if not address.is_loopback:
                raise ValueError("local generator source allowlist is loopback-only")
        if (
            isinstance(self.max_count, bool)
            or not isinstance(self.max_count, int)
            or self.max_count < 1
        ):
            raise ValueError("max_count must be a positive integer")
        if (
            isinstance(self.max_rate_per_second, bool)
            or not isinstance(self.max_rate_per_second, int | float)
            or self.max_rate_per_second <= 0
        ):
            raise ValueError("max_rate_per_second must be positive")
        if (
            isinstance(self.issued_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.expires_at_ns, int)
            or self.issued_at_ns < 0
            or self.expires_at_ns <= self.issued_at_ns
        ):
            raise ValueError("generator policy lease is invalid")


@dataclass(frozen=True, slots=True)
class SyslogGeneratorPlan:
    seed: int
    destination: SyslogDestination
    source_host: str
    source_port: int
    count: int
    rate_per_second: float
    replay_mode: SyslogReplayMode
    forwarding_loop_marker: str
    timestamp: str = "2026-07-31T00:00:00Z"
    framing: SyslogFraming = SyslogFraming.OCTET_COUNTING
    malformed_fixture: str | None = None
    malformed_every: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise ValueError("seed must be an integer")
        if not isinstance(self.destination, SyslogDestination):
            raise TypeError("destination must be SyslogDestination")
        try:
            source_address = ipaddress.ip_address(self.source_host)
        except ValueError as cause:
            raise ValueError("source_host must be a numeric IP address") from cause
        if source_address.version != 4 or not source_address.is_loopback:
            raise ValueError("local Syslog generator source must be loopback")
        if (
            isinstance(self.source_port, bool)
            or not isinstance(self.source_port, int)
            or not 0 <= self.source_port <= 65535
        ):
            raise ValueError("source_port must be from 0 through 65535")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count < 1:
            raise ValueError("count must be a positive integer")
        if (
            isinstance(self.rate_per_second, bool)
            or not isinstance(self.rate_per_second, int | float)
            or self.rate_per_second <= 0
        ):
            raise ValueError("rate_per_second must be positive")
        if not isinstance(self.replay_mode, SyslogReplayMode):
            raise TypeError("replay_mode must be SyslogReplayMode")
        if (
            not isinstance(self.forwarding_loop_marker, str)
            or not self.forwarding_loop_marker
            or any(character in self.forwarding_loop_marker for character in ' "]\\')
        ):
            raise ValueError("forwarding_loop_marker is invalid")
        if self.destination.transport is SyslogGeneratorTransport.UDP:
            if self.framing is not SyslogFraming.OCTET_COUNTING:
                raise ValueError("UDP generator does not use stream framing")
        elif self.framing is SyslogFraming.AUTO_BOUNDED:
            raise ValueError("generator must choose an explicit wire framing")
        fixtures = {None, "invalid-utf8", "missing-pri", "control-character"}
        if self.malformed_fixture not in fixtures:
            raise ValueError("malformed_fixture is unsupported")
        if (self.malformed_fixture is None) != (self.malformed_every is None):
            raise ValueError("malformed fixture and interval must be supplied together")
        if self.malformed_every is not None and (
            isinstance(self.malformed_every, bool)
            or not isinstance(self.malformed_every, int)
            or self.malformed_every < 1
        ):
            raise ValueError("malformed_every must be a positive integer")
        if self.replay_mode is SyslogReplayMode.EXACT_WIRE and self.malformed_fixture is not None:
            raise ValueError("exact-wire replay cannot mutate bytes with a malformed fixture")

    @property
    def plan_sha256(self) -> str:
        payload = {
            "count": self.count,
            "destination": {
                "host": self.destination.host,
                "port": self.destination.port,
                "transport": self.destination.transport.value,
            },
            "forwarding_loop_marker": self.forwarding_loop_marker,
            "framing": self.framing.value,
            "malformed_every": self.malformed_every,
            "malformed_fixture": self.malformed_fixture,
            "rate_per_second": self.rate_per_second,
            "replay_mode": self.replay_mode.value,
            "seed": self.seed,
            "source_host": self.source_host,
            "source_port": self.source_port,
            "timestamp": self.timestamp,
        }
        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return hashlib.sha256(serialized).hexdigest()


@dataclass(frozen=True, slots=True)
class ExactWireReplayApproval:
    approval_id: str
    artifact_id: str
    ciphertext_sha256: str
    issued_at_ns: int
    expires_at_ns: int

    def __post_init__(self) -> None:
        if not self.approval_id or not self.artifact_id:
            raise ValueError("exact-wire replay approval identity is required")
        if len(self.ciphertext_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.ciphertext_sha256
        ):
            raise ValueError("ciphertext_sha256 must be lowercase SHA-256")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("exact-wire replay approval lease is invalid")


@dataclass(frozen=True, slots=True, init=False)
class AuthorizedExactWireReplay:
    approval: ExactWireReplayApproval
    encrypted_source_sha256: str
    raw: bytes = field(repr=False)

    def __init__(
        self,
        approval: ExactWireReplayApproval,
        encrypted_source_sha256: str,
        raw: bytes,
        *,
        _authority: object,
    ) -> None:
        if _authority is not _EXACT_REPLAY_AUTHORITY:
            raise TypeError(
                "authorized exact-wire sources must come from encrypted artifact authorization"
            )
        object.__setattr__(self, "approval", approval)
        object.__setattr__(self, "encrypted_source_sha256", encrypted_source_sha256)
        object.__setattr__(self, "raw", raw)


@dataclass(frozen=True, slots=True)
class SemanticReplaySource:
    original_event_id: str
    pri: int
    hostname: str
    app_name: str
    procid: str
    msgid: str
    message: str
    source_was_redacted: bool

    @classmethod
    def from_event(
        cls,
        event: SyslogEvent,
        *,
        source_was_redacted: bool,
    ) -> SemanticReplaySource:
        if not isinstance(event, SyslogEvent):
            raise TypeError("event must be SyslogEvent")
        return cls(
            original_event_id=event.event_id,
            pri=event.pri if event.pri is not None else 13,
            hostname=event.hostname or "-",
            app_name=event.app_name or "-",
            procid=event.procid or "-",
            msgid=event.msgid or "-",
            message=event.message,
            source_was_redacted=source_was_redacted,
        )


@dataclass(frozen=True, slots=True)
class SyslogGeneratorLedgerEntry:
    sequence: int
    replay_mode: str
    original_wire_replayed: bool
    raw_sha256: str
    raw_length: int
    forwarding_loop_marker: str | None
    malformed_fixture: str | None


@dataclass(frozen=True, slots=True)
class SyslogGeneratorResult:
    plan_sha256: str
    policy_id: str
    transport: str
    target_host: str
    target_port: int
    source_host: str
    source_port: int
    ledger: tuple[SyslogGeneratorLedgerEntry, ...]


def authorize_exact_wire_replay(
    envelope: EncryptedArtifact,
    *,
    data_key: bytes,
    aad: ArtifactAad,
    approval: ExactWireReplayApproval,
    now_ns: int,
) -> AuthorizedExactWireReplay:
    if not isinstance(envelope, EncryptedArtifact):
        raise TypeError("envelope must be EncryptedArtifact")
    if not isinstance(approval, ExactWireReplayApproval):
        raise TypeError("approval must be ExactWireReplayApproval")
    if aad.artifact_id != approval.artifact_id:
        raise SyslogGeneratorError(
            "SYSLOG_EXACT_REPLAY_APPROVAL_MISMATCH",
            "approval does not bind the encrypted source artifact",
        )
    if envelope.ciphertext_sha256 != approval.ciphertext_sha256:
        raise SyslogGeneratorError(
            "SYSLOG_EXACT_REPLAY_APPROVAL_MISMATCH",
            "approval does not bind the encrypted source ciphertext",
        )
    if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
        raise SyslogGeneratorError(
            "SYSLOG_EXACT_REPLAY_APPROVAL_EXPIRED",
            "exact-wire replay approval is not current",
        )
    raw = decrypt_secret_artifact(
        envelope,
        data_key=data_key,
        aad=aad,
    )
    return AuthorizedExactWireReplay(
        approval=approval,
        encrypted_source_sha256=envelope.ciphertext_sha256,
        raw=raw,
        _authority=_EXACT_REPLAY_AUTHORITY,
    )


class SyslogGenerator:
    def __init__(
        self,
        *,
        clock_ns=time.time_ns,
        sleep=asyncio.sleep,
    ) -> None:
        if not callable(clock_ns) or not callable(sleep):
            raise TypeError("clock_ns and sleep must be callable")
        self._clock_ns = clock_ns
        self._sleep = sleep

    async def execute(
        self,
        plan: SyslogGeneratorPlan,
        policy: SyslogGeneratorPolicy,
        *,
        exact_source: AuthorizedExactWireReplay | None = None,
        semantic_source: SemanticReplaySource | None = None,
        tls_context: ssl.SSLContext | None = None,
        tls_server_hostname: str | None = None,
    ) -> SyslogGeneratorResult:
        self._validate_preflight(
            plan,
            policy,
            exact_source=exact_source,
            semantic_source=semantic_source,
            tls_context=tls_context,
            tls_server_hostname=tls_server_hostname,
        )
        messages = self._messages(
            plan,
            exact_source=exact_source,
            semantic_source=semantic_source,
        )
        if plan.destination.transport is SyslogGeneratorTransport.UDP:
            source_port = await self._send_udp(plan, messages)
        else:
            source_port = await self._send_stream(
                plan,
                messages,
                tls_context=tls_context,
                tls_server_hostname=tls_server_hostname,
            )
        ledger = tuple(
            SyslogGeneratorLedgerEntry(
                sequence=index,
                replay_mode=plan.replay_mode.value,
                original_wire_replayed=plan.replay_mode is SyslogReplayMode.EXACT_WIRE,
                raw_sha256=hashlib.sha256(raw).hexdigest(),
                raw_length=len(raw),
                forwarding_loop_marker=(
                    plan.forwarding_loop_marker
                    if plan.replay_mode is not SyslogReplayMode.EXACT_WIRE
                    else None
                ),
                malformed_fixture=(
                    plan.malformed_fixture
                    if plan.malformed_every is not None and index % plan.malformed_every == 0
                    else None
                ),
            )
            for index, raw in enumerate(messages, start=1)
        )
        return SyslogGeneratorResult(
            plan_sha256=plan.plan_sha256,
            policy_id=policy.policy_id,
            transport=plan.destination.transport.value,
            target_host=plan.destination.host,
            target_port=plan.destination.port,
            source_host=plan.source_host,
            source_port=source_port,
            ledger=ledger,
        )

    def _validate_preflight(
        self,
        plan: SyslogGeneratorPlan,
        policy: SyslogGeneratorPolicy,
        *,
        exact_source: AuthorizedExactWireReplay | None,
        semantic_source: SemanticReplaySource | None,
        tls_context: ssl.SSLContext | None,
        tls_server_hostname: str | None,
    ) -> None:
        if not isinstance(plan, SyslogGeneratorPlan):
            raise TypeError("plan must be SyslogGeneratorPlan")
        if not isinstance(policy, SyslogGeneratorPolicy):
            raise TypeError("policy must be SyslogGeneratorPolicy")
        now_ns = self._clock_ns()
        if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
            raise SyslogGeneratorError(
                "SYSLOG_GENERATOR_POLICY_EXPIRED",
                "generator policy lease is not current",
            )
        if plan.destination not in policy.allowed_destinations:
            raise SyslogGeneratorError(
                "SYSLOG_GENERATOR_TARGET_FORBIDDEN",
                "generator destination is outside the allowlist",
            )
        if plan.source_host not in policy.allowed_source_hosts:
            raise SyslogGeneratorError(
                "SYSLOG_GENERATOR_SOURCE_FORBIDDEN",
                "generator source bind is outside the allowlist",
            )
        if plan.count > policy.max_count:
            raise SyslogGeneratorError(
                "SYSLOG_GENERATOR_COUNT_EXCEEDED",
                "generator count exceeds the policy bound",
            )
        if plan.rate_per_second > policy.max_rate_per_second:
            raise SyslogGeneratorError(
                "SYSLOG_GENERATOR_RATE_EXCEEDED",
                "generator rate exceeds the policy bound",
            )
        if plan.replay_mode is SyslogReplayMode.EXACT_WIRE:
            if exact_source is None or semantic_source is not None:
                raise SyslogGeneratorError(
                    "SYSLOG_EXACT_REPLAY_SOURCE_REQUIRED",
                    "exact-wire replay requires one authorized encrypted source",
                )
            approval = exact_source.approval
            if not approval.issued_at_ns <= now_ns < approval.expires_at_ns:
                raise SyslogGeneratorError(
                    "SYSLOG_EXACT_REPLAY_APPROVAL_EXPIRED",
                    "exact-wire replay approval is not current",
                )
            if approval.ciphertext_sha256 != exact_source.encrypted_source_sha256:
                raise SyslogGeneratorError(
                    "SYSLOG_EXACT_REPLAY_APPROVAL_MISMATCH",
                    "exact-wire replay approval binding is invalid",
                )
            marker = f'loop="{plan.forwarding_loop_marker}"'.encode()
            if marker not in exact_source.raw:
                raise SyslogGeneratorError(
                    "SYSLOG_EXACT_REPLAY_LOOP_MARKER_REQUIRED",
                    "exact-wire source must already contain the approved forwarding marker",
                )
        elif exact_source is not None:
            raise SyslogGeneratorError(
                "SYSLOG_EXACT_REPLAY_MODE_REQUIRED",
                "authorized exact source cannot be used for semantic generation",
            )
        if plan.replay_mode is SyslogReplayMode.SEMANTIC_REGENERATE:
            if semantic_source is None:
                raise SyslogGeneratorError(
                    "SYSLOG_SEMANTIC_REPLAY_SOURCE_REQUIRED",
                    "semantic replay requires parsed source fields",
                )
        elif semantic_source is not None:
            raise SyslogGeneratorError(
                "SYSLOG_SEMANTIC_REPLAY_MODE_REQUIRED",
                "semantic source requires semantic-regenerate mode",
            )
        if plan.destination.transport is SyslogGeneratorTransport.TLS:
            if tls_context is None or not tls_server_hostname:
                raise SyslogGeneratorError(
                    "SYSLOG_TLS_CONTEXT_REQUIRED",
                    "TLS generation requires a verified client context and server identity",
                )
        elif tls_context is not None or tls_server_hostname is not None:
            raise SyslogGeneratorError(
                "SYSLOG_TLS_MODE_REQUIRED",
                "TLS context is only valid for TLS generation",
            )

    def _messages(
        self,
        plan: SyslogGeneratorPlan,
        *,
        exact_source: AuthorizedExactWireReplay | None,
        semantic_source: SemanticReplaySource | None,
    ) -> tuple[bytes, ...]:
        random_source = random.Random(plan.seed)
        messages: list[bytes] = []
        for sequence in range(1, plan.count + 1):
            if plan.replay_mode is SyslogReplayMode.EXACT_WIRE:
                assert exact_source is not None
                raw = exact_source.raw
            elif plan.replay_mode is SyslogReplayMode.SEMANTIC_REGENERATE:
                assert semantic_source is not None
                raw = _semantic_message(plan, semantic_source, sequence)
            else:
                token = random_source.getrandbits(64)
                raw = _generated_message(plan, sequence, token)
            if (
                plan.malformed_fixture is not None
                and plan.malformed_every is not None
                and sequence % plan.malformed_every == 0
            ):
                raw = _malformed_message(plan.malformed_fixture, raw)
            messages.append(raw)
        return tuple(messages)

    async def _send_udp(
        self,
        plan: SyslogGeneratorPlan,
        messages: tuple[bytes, ...],
    ) -> int:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.bind((plan.source_host, plan.source_port))
            source_port = int(sock.getsockname()[1])
            for index, raw in enumerate(messages):
                await loop.sock_sendto(
                    sock,
                    raw,
                    (plan.destination.host, plan.destination.port),
                )
                await self._pace(plan, index, len(messages))
            return source_port
        finally:
            sock.close()

    async def _send_stream(
        self,
        plan: SyslogGeneratorPlan,
        messages: tuple[bytes, ...],
        *,
        tls_context: ssl.SSLContext | None,
        tls_server_hostname: str | None,
    ) -> int:
        reader, writer = await asyncio.open_connection(
            plan.destination.host,
            plan.destination.port,
            local_addr=(plan.source_host, plan.source_port),
            ssl=tls_context,
            server_hostname=tls_server_hostname,
        )
        del reader
        try:
            source_port = int(writer.get_extra_info("sockname")[1])
            for index, raw in enumerate(messages):
                writer.write(_frame(raw, plan.framing))
                await writer.drain()
                await self._pace(plan, index, len(messages))
            return source_port
        finally:
            writer.close()
            await writer.wait_closed()

    async def _pace(
        self,
        plan: SyslogGeneratorPlan,
        zero_based_index: int,
        total: int,
    ) -> None:
        if zero_based_index + 1 < total:
            await self._sleep(1 / plan.rate_per_second)


def _frame(raw: bytes, framing: SyslogFraming) -> bytes:
    if framing is SyslogFraming.OCTET_COUNTING:
        return str(len(raw)).encode() + b" " + raw
    if framing is SyslogFraming.NON_TRANSPARENT:
        return raw + b"\n"
    raise ValueError("generator framing must be explicit")


def _generated_message(
    plan: SyslogGeneratorPlan,
    sequence: int,
    token: int,
) -> bytes:
    return (
        f"<134>1 {plan.timestamp} netverify generator - GEN "
        f'[netverify@55555 loop="{plan.forwarding_loop_marker}" '
        f'seed="{plan.seed}" sequence="{sequence}"] token={token:016x}'
    ).encode()


def _semantic_message(
    plan: SyslogGeneratorPlan,
    source: SemanticReplaySource,
    sequence: int,
) -> bytes:
    message = source.message.replace("\\", "\\\\").replace("\r", " ").replace("\n", " ")
    redacted = "true" if source.source_was_redacted else "false"
    return (
        f"<{source.pri}>1 {plan.timestamp} {_header(source.hostname)} "
        f"{_header(source.app_name)} {_header(source.procid)} {_header(source.msgid)} "
        f'[netverify@55555 loop="{plan.forwarding_loop_marker}" sequence="{sequence}" '
        f'originalEvent="{_sd(source.original_event_id)}" redacted="{redacted}"] '
        f"{message}"
    ).encode()


def _malformed_message(fixture: str, base: bytes) -> bytes:
    if fixture == "invalid-utf8":
        return base + b"\xff"
    if fixture == "missing-pri":
        closing = base.find(b">")
        return base[closing + 1 :] if closing >= 0 else base
    if fixture == "control-character":
        return base + b"\x00"
    raise ValueError("unsupported malformed fixture")


def _header(value: str) -> str:
    cleaned = "".join(
        character for character in value if 33 <= ord(character) <= 126 and character != " "
    )
    return cleaned or "-"


def _sd(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")
