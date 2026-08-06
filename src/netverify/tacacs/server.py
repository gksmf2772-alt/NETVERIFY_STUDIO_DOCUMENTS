"""Policy-gated, stateful TACACS+ authentication/authorization/accounting server."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import secrets
import struct
import time
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import (
    HEADER_BYTES,
    SINGLE_CONNECT_FLAG,
    TacacsCodecError,
    TacacsHeader,
    TacacsPacketType,
    decode_header,
    encode_packet,
    printable_ascii,
    take_fields,
    transform_body,
    username_text,
)
from .policy import (
    TacacsAuthorizationRule,
    TacacsClientBinding,
    TacacsPolicySet,
    TacacsSafetyPolicy,
    validate_tacacs_safety_policy,
)

_AUTH_STATUS_PASS = 0x01
_AUTH_STATUS_FAIL = 0x02
_AUTH_STATUS_GETDATA = 0x03
_AUTH_STATUS_GETUSER = 0x04
_AUTH_STATUS_GETPASS = 0x05
_AUTH_STATUS_ERROR = 0x07
_AUTH_STATUS_FOLLOW = 0x21
_AUTH_REPLY_NOECHO = 0x01
_AUTH_CONTINUE_ABORT = 0x01

_AUTHOR_PASS_ADD = 0x01
_AUTHOR_FAIL = 0x10
_AUTHOR_ERROR = 0x11
_AUTHOR_FOLLOW = 0x21

_ACCT_START = 0x02
_ACCT_STOP = 0x04
_ACCT_WATCHDOG = 0x08
_ACCT_SUCCESS = 0x01
_ACCT_ERROR = 0x02
_ACCT_FOLLOW = 0x21

_AUTH_TYPE_ASCII = 0x01
_AUTH_TYPE_PAP = 0x02
_AUTH_ACTION_LOGIN = 0x01


class TacacsServerError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class TacacsDisposition(str, Enum):
    REPLIED = "replied"
    DUPLICATE_REPLIED = "duplicate_replied"
    DROPPED_FIXTURE = "dropped_fixture"
    DISCONNECTED_FIXTURE = "disconnected_fixture"
    REJECTED_POLICY = "rejected_policy"
    REJECTED_PROTOCOL = "rejected_protocol"
    MID_SESSION_DISCONNECT = "mid_session_disconnect"
    IDLE_TIMEOUT = "idle_timeout"


@dataclass(frozen=True, slots=True)
class TacacsFaultProfile:
    response_delay_seconds: float = 0.0
    drop_every_n: int = 0
    disconnect_every_n: int = 0
    server_error_actions: tuple[str, ...] = ()
    fallback_actions: tuple[str, ...] = ()
    fallback_target: str = "127.0.0.1"

    def __post_init__(self) -> None:
        if (
            isinstance(self.response_delay_seconds, bool)
            or not isinstance(self.response_delay_seconds, int | float)
            or not math.isfinite(self.response_delay_seconds)
            or not 0 <= self.response_delay_seconds <= 60
        ):
            raise ValueError("TACACS+ fixture delay must be between 0 and 60 seconds")
        for name in ("drop_every_n", "disconnect_every_n"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        allowed = {"authentication", "authorization", "accounting"}
        for values in (self.server_error_actions, self.fallback_actions):
            if len(values) != len(set(values)) or any(value not in allowed for value in values):
                raise ValueError("TACACS+ fixture actions are invalid")
        printable_ascii(
            self.fallback_target.encode("ascii"), field="fallback target", allow_empty=False
        )

    @property
    def profile_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsServerConfig:
    host: str
    port: int
    secret_policy_id: str
    allow_single_connection: bool = True
    idle_timeout_seconds: float = 30.0
    max_total_requests: int = 100_000
    max_ledger_entries: int = 100_000
    duplicate_cache_entries: int = 10_000
    max_accounting_sessions: int = 10_000

    def __post_init__(self) -> None:
        address = ipaddress.ip_address(self.host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("TACACS+ server requires one exact listener IP")
        if not 1 <= self.port <= 65535:
            raise ValueError("TACACS+ server port must be between 1 and 65535")
        if not self.secret_policy_id:
            raise ValueError("TACACS+ server requires a secret policy ID")
        if not 0 < self.idle_timeout_seconds <= 3600:
            raise ValueError("TACACS+ idle timeout is outside bounds")
        for name in (
            "max_total_requests",
            "max_ledger_entries",
            "duplicate_cache_entries",
            "max_accounting_sessions",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


@dataclass(frozen=True, slots=True)
class TacacsDecisionTrace:
    matched_rule_id: str | None
    effect: str
    evaluations: tuple[str, ...]
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class TacacsLedgerEntry:
    sequence_id: int
    connection_id: str
    reconnect_ordinal: int
    client_id: str | None
    client_endpoint: tuple[str, int]
    session_id: int | None
    packet_type: str | None
    request_sequence: int | None
    response_sequence: int | None
    single_connection: bool
    action: str
    state: str
    disposition: TacacsDisposition
    username: str | None
    matched_rule_id: str | None
    decision: str | None
    decision_trace: tuple[str, ...]
    accounting_correlation: str | None
    accounting_event: str | None
    duplicate: bool
    missing: bool
    request_sha256: str | None
    response_sha256: str | None
    started_ns: int
    completed_ns: int
    injected_delay_ns: int
    policy_sha256: str
    fixture_profile_sha256: str

    @property
    def result_key(self) -> str:
        payload = asdict(self)
        payload["disposition"] = self.disposition.value
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsServerStats:
    connections: int
    reconnects: int
    requests: int
    replies: int
    duplicates: int
    protocol_rejections: int
    policy_rejections: int
    authentication_decisions: int
    authorization_decisions: int
    accounting_records: int
    fixture_drops: int
    fixture_disconnects: int


@dataclass(slots=True)
class _AuthSession:
    session_id: int
    minor_version: int
    auth_type: int
    phase: str
    username: str
    expected_sequence: int
    attempts: int = 0


@dataclass(slots=True)
class _AccountingState:
    correlation: str
    username: str
    service: str
    started_ns: int
    last_ns: int
    stopped: bool = False


@dataclass(slots=True)
class _ConnectionState:
    connection_id: str
    client: tuple[str, int]
    client_binding: TacacsClientBinding
    reconnect_ordinal: int
    single_connection: bool = False
    first_reply_sent: bool = False
    requests: int = 0
    sessions: dict[int, _AuthSession] | None = None

    def __post_init__(self) -> None:
        if self.sessions is None:
            self.sessions = {}


class TacacsServer:
    protocol_security = "legacy-md5-xor-obfuscation-not-modern-encryption"
    unsupported_authentication_types = ("CHAP", "MSCHAP", "MSCHAPV2", "ARAP")

    def __init__(
        self,
        config: TacacsServerConfig,
        policy_set: TacacsPolicySet,
        safety_policy: TacacsSafetyPolicy,
        policy_public_key: Ed25519PublicKey,
        *,
        fault_profile: TacacsFaultProfile | None = None,
        clock_ns: object = time.time_ns,
    ) -> None:
        self.config = config
        self.policy_set = policy_set
        self.safety_policy = safety_policy
        self.policy_public_key = policy_public_key
        self.fault_profile = fault_profile or TacacsFaultProfile()
        if not callable(clock_ns):
            raise TypeError("TACACS+ clock must be callable")
        self._clock_ns = clock_ns
        self.run_id = secrets.token_hex(16)
        self.ledger: list[TacacsLedgerEntry] = []
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._active_connections = 0
        self._connection_total = 0
        self._client_connections: dict[str, int] = {}
        self._rate_windows: dict[str, deque[int]] = {}
        self._duplicates: OrderedDict[tuple[object, ...], bytes] = OrderedDict()
        self._accounting_states: OrderedDict[str, _AccountingState] = OrderedDict()
        self._request_count = 0
        self._reply_count = 0
        self._duplicate_count = 0
        self._protocol_rejections = 0
        self._policy_rejections = 0
        self._authn_decisions = 0
        self._authz_decisions = 0
        self._accounting_records = 0
        self._fixture_drops = 0
        self._fixture_disconnects = 0
        self._ledger_sequence = 0
        self.last_connection_error_type: str | None = None

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._server is None or not self._server.sockets:
            raise TacacsServerError("tacacs_server_state", "TACACS+ server is not running")
        host, port = self._server.sockets[0].getsockname()[:2]
        return str(ipaddress.ip_address(host)), int(port)

    @property
    def stats(self) -> TacacsServerStats:
        return TacacsServerStats(
            connections=self._connection_total,
            reconnects=sum(max(0, count - 1) for count in self._client_connections.values()),
            requests=self._request_count,
            replies=self._reply_count,
            duplicates=self._duplicate_count,
            protocol_rejections=self._protocol_rejections,
            policy_rejections=self._policy_rejections,
            authentication_decisions=self._authn_decisions,
            authorization_decisions=self._authz_decisions,
            accounting_records=self._accounting_records,
            fixture_drops=self._fixture_drops,
            fixture_disconnects=self._fixture_disconnects,
        )

    async def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.endpoint
        now_ns = int(self._clock_ns())
        validate_tacacs_safety_policy(
            self.safety_policy,
            self.policy_public_key,
            now_ns=now_ns,
            listener_host=self.config.host,
            listener_port=self.config.port,
            secret_policy_id=self.config.secret_policy_id,
            policy_set=self.policy_set,
            fixture_profile_sha256=self.fault_profile.profile_sha256,
        )
        self._server = await asyncio.start_server(
            self._accept,
            host=self.config.host,
            port=self.config.port,
            limit=self.safety_policy.max_body_bytes + HEADER_BYTES,
        )
        return self.endpoint

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in tuple(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*tuple(self._tasks), return_exceptions=True)

    async def __aenter__(self) -> TacacsServer:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._serve_connection(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._connection_done)

    def _connection_done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        cause = task.exception()
        if cause is not None:
            self.last_connection_error_type = type(cause).__name__

    async def _serve_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        client = (str(ipaddress.ip_address(peer[0])), int(peer[1]))
        binding = self.policy_set.client_for(client[0])
        if binding is None or self._active_connections >= self.safety_policy.max_connections:
            self._policy_rejections += 1
            writer.close()
            await writer.wait_closed()
            return
        self._active_connections += 1
        self._connection_total += 1
        ordinal = self._client_connections.get(binding.client_id, 0) + 1
        self._client_connections[binding.client_id] = ordinal
        state = _ConnectionState(
            connection_id=secrets.token_hex(12),
            client=client,
            client_binding=binding,
            reconnect_ordinal=ordinal,
        )
        try:
            while True:
                started_ns = int(self._clock_ns())
                try:
                    raw_header = await asyncio.wait_for(
                        reader.readexactly(HEADER_BYTES),
                        timeout=self.config.idle_timeout_seconds,
                    )
                except TimeoutError:
                    self._record_connection_event(
                        state, TacacsDisposition.IDLE_TIMEOUT, "idle", started_ns
                    )
                    break
                except asyncio.IncompleteReadError as cause:
                    if cause.partial or state.sessions:
                        self._record_connection_event(
                            state,
                            TacacsDisposition.MID_SESSION_DISCONNECT,
                            "tcp_eof",
                            started_ns,
                        )
                    break
                try:
                    header = decode_header(
                        raw_header,
                        max_body_bytes=self.safety_policy.max_body_bytes,
                    )
                    raw_body = await asyncio.wait_for(
                        reader.readexactly(header.body_length),
                        timeout=self.config.idle_timeout_seconds,
                    )
                except (TimeoutError, TacacsCodecError, asyncio.IncompleteReadError) as cause:
                    self._protocol_rejections += 1
                    self._record_connection_event(
                        state,
                        TacacsDisposition.REJECTED_PROTOCOL,
                        type(cause).__name__,
                        started_ns,
                    )
                    break
                raw_packet = raw_header + raw_body
                keep_open = await self._handle_packet(
                    state, header, raw_body, raw_packet, writer, started_ns
                )
                if not keep_open:
                    break
        finally:
            if state.sessions:
                for session in tuple(state.sessions.values()):
                    self._record(
                        state=state,
                        header=None,
                        action="authentication",
                        session_state=session.phase,
                        disposition=TacacsDisposition.MID_SESSION_DISCONNECT,
                        username=session.username or None,
                        request_hash=None,
                        response_hash=None,
                        started_ns=int(self._clock_ns()),
                    )
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, asyncio.CancelledError):
                pass
            self._active_connections -= 1

    async def _handle_packet(
        self,
        state: _ConnectionState,
        header: TacacsHeader,
        raw_body: bytes,
        raw_packet: bytes,
        writer: asyncio.StreamWriter,
        started_ns: int,
    ) -> bool:
        self._request_count += 1
        state.requests += 1
        request_hash = hashlib.sha256(raw_packet).hexdigest()
        if self._request_count > self.config.max_total_requests:
            self._policy_rejections += 1
            return False
        now_ns = int(self._clock_ns())
        if not self.safety_policy.issued_at_ns <= now_ns < self.safety_policy.expires_at_ns:
            self._policy_rejections += 1
            return False
        if not self._rate_allowed(state.client_binding.client_id, now_ns):
            self._policy_rejections += 1
            self._record(
                state=state,
                header=header,
                action=_action_name(header.packet_type),
                session_state="rate_limited",
                disposition=TacacsDisposition.REJECTED_POLICY,
                username=None,
                request_hash=request_hash,
                response_hash=None,
                started_ns=started_ns,
            )
            return False
        if header.unencrypted or header.sequence % 2 == 0:
            self._protocol_rejections += 1
            return False
        if header.sequence == 255:
            self._protocol_rejections += 1
            return False
        if state.first_reply_sent and header.single_connect != state.single_connection:
            self._protocol_rejections += 1
            return False
        global_duplicate_key = (
            state.client_binding.client_id,
            int(header.packet_type),
            header.session_id,
            header.sequence,
            request_hash,
        )
        connection_duplicate_key = (*global_duplicate_key, state.connection_id)
        cached_key = connection_duplicate_key
        cached = self._duplicates.get(cached_key)
        if cached is None:
            cached_key = global_duplicate_key
            cached = self._duplicates.get(cached_key)
        if cached is not None:
            self._duplicates.move_to_end(cached_key)
            writer.write(cached)
            await writer.drain()
            self._reply_count += 1
            self._duplicate_count += 1
            self._record(
                state=state,
                header=header,
                action=_action_name(header.packet_type),
                session_state="duplicate",
                disposition=TacacsDisposition.DUPLICATE_REPLIED,
                username=None,
                request_hash=request_hash,
                response_hash=hashlib.sha256(cached).hexdigest(),
                started_ns=started_ns,
                duplicate=True,
            )
            return True
        if self.fault_profile.disconnect_every_n and (
            self._request_count % self.fault_profile.disconnect_every_n == 0
        ):
            self._fixture_disconnects += 1
            self._record(
                state=state,
                header=header,
                action=_action_name(header.packet_type),
                session_state="fixture_disconnect",
                disposition=TacacsDisposition.DISCONNECTED_FIXTURE,
                username=None,
                request_hash=request_hash,
                response_hash=None,
                started_ns=started_ns,
            )
            return False
        if self.fault_profile.drop_every_n and (
            self._request_count % self.fault_profile.drop_every_n == 0
        ):
            self._fixture_drops += 1
            self._record(
                state=state,
                header=header,
                action=_action_name(header.packet_type),
                session_state="fixture_drop",
                disposition=TacacsDisposition.DROPPED_FIXTURE,
                username=None,
                request_hash=request_hash,
                response_hash=None,
                started_ns=started_ns,
            )
            return True
        try:
            plaintext = transform_body(header, raw_body, state.client_binding.shared_secret)
            response_body, completed, context = self._dispatch(state, header, plaintext)
        except (TacacsCodecError, UnicodeError, ValueError) as cause:
            self._protocol_rejections += 1
            self._record(
                state=state,
                header=header,
                action=_action_name(header.packet_type),
                session_state="decode_failed",
                disposition=TacacsDisposition.REJECTED_PROTOCOL,
                username=None,
                request_hash=request_hash,
                response_hash=None,
                started_ns=started_ns,
                decision=type(cause).__name__,
            )
            return False
        action = _action_name(header.packet_type)
        if action in self.fault_profile.server_error_actions:
            response_body = _error_body(header.packet_type)
            completed = True
            context["decision"] = "fixture_error"
        elif action in self.fault_profile.fallback_actions:
            response_body = _follow_body(
                header.packet_type,
                self.fault_profile.fallback_target.encode("ascii"),
            )
            completed = True
            context["decision"] = "fixture_fallback"
        response_header = TacacsHeader(
            minor_version=header.minor_version,
            packet_type=header.packet_type,
            sequence=header.sequence + 1,
            flags=(
                SINGLE_CONNECT_FLAG
                if state.single_connection
                or (
                    not state.first_reply_sent
                    and header.single_connect
                    and self.config.allow_single_connection
                )
                else 0
            ),
            session_id=header.session_id,
            body_length=len(response_body),
        )
        response = encode_packet(response_header, response_body, state.client_binding.shared_secret)
        if not state.first_reply_sent:
            state.single_connection = bool(response_header.flags & SINGLE_CONNECT_FLAG)
            state.first_reply_sent = True
        if self.fault_profile.response_delay_seconds:
            await asyncio.sleep(self.fault_profile.response_delay_seconds)
        writer.write(response)
        await writer.drain()
        self._reply_count += 1
        duplicate_key = (
            connection_duplicate_key
            if header.packet_type is TacacsPacketType.AUTHENTICATION and not completed
            else global_duplicate_key
        )
        self._duplicates[duplicate_key] = response
        self._duplicates.move_to_end(duplicate_key)
        while len(self._duplicates) > self.config.duplicate_cache_entries:
            self._duplicates.popitem(last=False)
        self._record(
            state=state,
            header=header,
            action=action,
            session_state=str(context.get("state", "complete")),
            disposition=TacacsDisposition.REPLIED,
            username=context.get("username"),
            request_hash=request_hash,
            response_hash=hashlib.sha256(response).hexdigest(),
            started_ns=started_ns,
            matched_rule_id=context.get("matched_rule_id"),
            decision=context.get("decision"),
            decision_trace=context.get("decision_trace", ()),
            accounting_correlation=context.get("accounting_correlation"),
            accounting_event=context.get("accounting_event"),
            duplicate=bool(context.get("duplicate", False)),
            missing=bool(context.get("missing", False)),
        )
        if completed and header.session_id in state.sessions:
            state.sessions.pop(header.session_id, None)
        return state.single_connection or bool(state.sessions)

    def _dispatch(
        self,
        state: _ConnectionState,
        header: TacacsHeader,
        body: bytes,
    ) -> tuple[bytes, bool, dict[str, object]]:
        if header.packet_type is TacacsPacketType.AUTHENTICATION:
            if (
                header.session_id not in state.sessions
                and state.sessions
                and not state.single_connection
            ):
                raise TacacsCodecError(
                    "tacacs_multiplex",
                    "concurrent authentication sessions require single-connection mode",
                )
            return self._authentication(state, header, body)
        if header.minor_version != 0 or header.sequence != 1:
            raise TacacsCodecError(
                "tacacs_version_sequence",
                "authorization/accounting require minor version 0 and sequence 1",
            )
        if state.sessions and not state.single_connection:
            raise TacacsCodecError(
                "tacacs_multiplex",
                "concurrent sessions require negotiated single-connection mode",
            )
        if header.session_id in state.sessions:
            raise TacacsCodecError(
                "tacacs_session_collision",
                "packet type collides with an active authentication session ID",
            )
        if header.packet_type is TacacsPacketType.AUTHORIZATION:
            return self._authorization(body)
        return self._accounting(state, body)

    def _authentication(
        self,
        state: _ConnectionState,
        header: TacacsHeader,
        body: bytes,
    ) -> tuple[bytes, bool, dict[str, object]]:
        existing = state.sessions.get(header.session_id)
        if existing is None:
            if header.sequence != 1:
                raise TacacsCodecError(
                    "tacacs_sequence", "new authentication session requires sequence 1"
                )
            if len(state.sessions) >= self.safety_policy.max_sessions_per_connection:
                raise TacacsCodecError("tacacs_session_limit", "connection session limit reached")
            action, _privilege, auth_type, _service, user_len, port_len, remote_len, data_len = (
                _unpack_auth_start(body)
            )
            user_raw, _port, _remote, data = take_fields(
                body,
                8,
                (user_len, port_len, remote_len, data_len),
                code="tacacs_auth_start",
            )
            username = username_text(user_raw)
            if action != _AUTH_ACTION_LOGIN or auth_type not in {_AUTH_TYPE_ASCII, _AUTH_TYPE_PAP}:
                self._authn_decisions += 1
                return (
                    _auth_reply(_AUTH_STATUS_FAIL, message=b"unsupported(v1)"),
                    True,
                    {
                        "state": "unsupported",
                        "username": username or None,
                        "decision": "fail",
                    },
                )
            expected_minor = 0 if auth_type == _AUTH_TYPE_ASCII else 1
            if header.minor_version != expected_minor:
                raise TacacsCodecError(
                    "tacacs_auth_version", "authentication minor version mismatch"
                )
            if auth_type == _AUTH_TYPE_PAP:
                if not username or not data:
                    self._authn_decisions += 1
                    return (
                        _auth_reply(_AUTH_STATUS_FAIL),
                        True,
                        {
                            "state": "pap_complete",
                            "username": username or None,
                            "decision": "fail",
                        },
                    )
                passed = self._verify_password(username, data)
                self._authn_decisions += 1
                return (
                    _auth_reply(_AUTH_STATUS_PASS if passed else _AUTH_STATUS_FAIL),
                    True,
                    {
                        "state": "pap_complete",
                        "username": username,
                        "decision": "pass" if passed else "fail",
                    },
                )
            phase = "await_user" if not username else "await_password"
            session = _AuthSession(
                session_id=header.session_id,
                minor_version=header.minor_version,
                auth_type=auth_type,
                phase=phase,
                username=username,
                expected_sequence=3,
            )
            state.sessions[header.session_id] = session
            if phase == "await_user":
                return (
                    _auth_reply(_AUTH_STATUS_GETUSER, message=b"Username:"),
                    False,
                    {
                        "state": phase,
                        "username": None,
                        "decision": "continue",
                    },
                )
            return (
                _auth_reply(
                    _AUTH_STATUS_GETPASS,
                    flags=_AUTH_REPLY_NOECHO,
                    message=b"Password:",
                ),
                False,
                {
                    "state": phase,
                    "username": username,
                    "decision": "continue",
                },
            )
        if (
            header.sequence != existing.expected_sequence
            or header.minor_version != existing.minor_version
        ):
            raise TacacsCodecError(
                "tacacs_sequence", "authentication continuation sequence mismatch"
            )
        user_message, data, flags = _unpack_auth_continue(body)
        if flags & ~_AUTH_CONTINUE_ABORT:
            raise TacacsCodecError("tacacs_continue_flags", "unknown authentication continue flags")
        if flags & _AUTH_CONTINUE_ABORT:
            self._authn_decisions += 1
            return (
                _auth_reply(_AUTH_STATUS_FAIL),
                True,
                {
                    "state": "aborted",
                    "username": existing.username or None,
                    "decision": "fail",
                },
            )
        existing.expected_sequence += 2
        if existing.expected_sequence > 255:
            raise TacacsCodecError("tacacs_sequence_wrap", "authentication sequence would wrap")
        if existing.phase == "await_user":
            existing.attempts += 1
            username = username_text(user_message)
            if not username:
                if existing.attempts >= 3:
                    self._authn_decisions += 1
                    return (
                        _auth_reply(_AUTH_STATUS_FAIL),
                        True,
                        {
                            "state": "username_failed",
                            "username": None,
                            "decision": "fail",
                        },
                    )
                return (
                    _auth_reply(_AUTH_STATUS_GETUSER, message=b"Username:"),
                    False,
                    {
                        "state": "await_user",
                        "username": None,
                        "decision": "continue",
                    },
                )
            existing.username = username
            existing.phase = "await_password"
            return (
                _auth_reply(
                    _AUTH_STATUS_GETPASS,
                    flags=_AUTH_REPLY_NOECHO,
                    message=b"Password:",
                ),
                False,
                {
                    "state": "await_password",
                    "username": username,
                    "decision": "continue",
                },
            )
        if existing.phase == "await_password":
            passed = self._verify_password(existing.username, user_message)
            user = self.policy_set.user_for(existing.username)
            if passed and user is not None and user.data_digest is not None:
                existing.phase = "await_data"
                return (
                    _auth_reply(_AUTH_STATUS_GETDATA, message=b"Verification data:"),
                    False,
                    {
                        "state": "await_data",
                        "username": existing.username,
                        "decision": "continue",
                    },
                )
            self._authn_decisions += 1
            return (
                _auth_reply(_AUTH_STATUS_PASS if passed else _AUTH_STATUS_FAIL),
                True,
                {
                    "state": "ascii_complete",
                    "username": existing.username,
                    "decision": "pass" if passed else "fail",
                },
            )
        user = self.policy_set.user_for(existing.username)
        passed = user is not None and user.verify_data(data)
        self._authn_decisions += 1
        return (
            _auth_reply(_AUTH_STATUS_PASS if passed else _AUTH_STATUS_FAIL),
            True,
            {
                "state": "ascii_data_complete",
                "username": existing.username,
                "decision": "pass" if passed else "fail",
            },
        )

    def _authorization(self, body: bytes) -> tuple[bytes, bool, dict[str, object]]:
        privilege, username, arguments = _parse_authorization(body)
        service = _argument_value(arguments, "service")
        command = _argument_value(arguments, "cmd")
        command_arguments = tuple(
            argument for argument in arguments if _argument_name(argument) == "cmd-arg"
        )
        user = self.policy_set.user_for(username)
        groups = () if user is None else user.groups
        evaluations: list[str] = []
        matched: TacacsAuthorizationRule | None = None
        for rule in self.policy_set.authorization_rules:
            matches, checks = rule.matches(
                username=username,
                user_groups=groups,
                service=service,
                privilege=privilege,
                command=command,
                arguments=command_arguments,
            )
            evaluations.append(f"{rule.rule_id}:{';'.join(checks)}")
            if matches:
                matched = rule
                break
        allowed = matched is not None and matched.effect == "allow"
        self._authz_decisions += 1
        response_arguments = matched.response_arguments if allowed and matched is not None else ()
        return (
            _author_reply(
                _AUTHOR_PASS_ADD if allowed else _AUTHOR_FAIL,
                arguments=response_arguments,
            ),
            True,
            {
                "state": "authorization_complete",
                "username": username,
                "matched_rule_id": None if matched is None else matched.rule_id,
                "decision": "allow" if allowed else "deny",
                "decision_trace": tuple(evaluations),
            },
        )

    def _accounting(
        self,
        state: _ConnectionState,
        body: bytes,
    ) -> tuple[bytes, bool, dict[str, object]]:
        flags, username, arguments = _parse_accounting(body)
        event = {_ACCT_START: "start", _ACCT_STOP: "stop", _ACCT_WATCHDOG: "watchdog"}.get(flags)
        if event is None:
            raise TacacsCodecError("tacacs_accounting_flags", "accounting requires one event flag")
        service = _argument_value(arguments, "service")
        task_id = _argument_value(arguments, "task_id") or _argument_value(arguments, "session_id")
        correlation = f"{state.client_binding.client_id}|{username}|{service}|{task_id}"
        now_ns = int(self._clock_ns())
        current = self._accounting_states.get(correlation) if task_id else None
        missing = not task_id or (event in {"stop", "watchdog"} and current is None)
        duplicate = False
        success = not missing
        if event == "start" and task_id:
            if current is not None:
                duplicate = True
            elif len(self._accounting_states) >= self.config.max_accounting_sessions:
                success = False
            else:
                self._accounting_states[correlation] = _AccountingState(
                    correlation=correlation,
                    username=username,
                    service=service,
                    started_ns=now_ns,
                    last_ns=now_ns,
                )
                self._accounting_records += 1
        elif current is not None:
            if event == "stop" and current.stopped:
                duplicate = True
            else:
                current.last_ns = now_ns
                current.stopped = event == "stop"
                self._accounting_records += 1
            self._accounting_states.move_to_end(correlation)
        while len(self._accounting_states) > self.config.max_accounting_sessions:
            self._accounting_states.popitem(last=False)
        return (
            _acct_reply(_ACCT_SUCCESS if success else _ACCT_ERROR),
            True,
            {
                "state": "accounting_complete",
                "username": username,
                "decision": "recorded" if success else "error",
                "accounting_correlation": correlation if task_id else None,
                "accounting_event": event,
                "duplicate": duplicate,
                "missing": missing,
            },
        )

    def _verify_password(self, username: str, candidate: bytes) -> bool:
        user = self.policy_set.user_for(username)
        return user is not None and user.verify_password(candidate)

    def _rate_allowed(self, client_id: str, now_ns: int) -> bool:
        window = self._rate_windows.setdefault(client_id, deque())
        cutoff = now_ns - 1_000_000_000
        while window and window[0] <= cutoff:
            window.popleft()
        limit = max(1, math.floor(self.safety_policy.max_rate_per_second))
        if len(window) >= limit:
            return False
        window.append(now_ns)
        return True

    def _record_connection_event(
        self,
        state: _ConnectionState,
        disposition: TacacsDisposition,
        reason: str,
        started_ns: int,
    ) -> None:
        self._record(
            state=state,
            header=None,
            action="connection",
            session_state=reason,
            disposition=disposition,
            username=None,
            request_hash=None,
            response_hash=None,
            started_ns=started_ns,
        )

    def _record(
        self,
        *,
        state: _ConnectionState,
        header: TacacsHeader | None,
        action: str,
        session_state: str,
        disposition: TacacsDisposition,
        username: str | None,
        request_hash: str | None,
        response_hash: str | None,
        started_ns: int,
        matched_rule_id: str | None = None,
        decision: str | None = None,
        decision_trace: tuple[str, ...] = (),
        accounting_correlation: str | None = None,
        accounting_event: str | None = None,
        duplicate: bool = False,
        missing: bool = False,
    ) -> None:
        if len(self.ledger) >= self.config.max_ledger_entries:
            return
        self._ledger_sequence += 1
        self.ledger.append(
            TacacsLedgerEntry(
                sequence_id=self._ledger_sequence,
                connection_id=state.connection_id,
                reconnect_ordinal=state.reconnect_ordinal,
                client_id=state.client_binding.client_id,
                client_endpoint=state.client,
                session_id=None if header is None else header.session_id,
                packet_type=None if header is None else header.packet_type.name.lower(),
                request_sequence=None if header is None else header.sequence,
                response_sequence=None if header is None else header.sequence + 1,
                single_connection=state.single_connection,
                action=action,
                state=session_state,
                disposition=disposition,
                username=username,
                matched_rule_id=matched_rule_id,
                decision=decision,
                decision_trace=decision_trace,
                accounting_correlation=accounting_correlation,
                accounting_event=accounting_event,
                duplicate=duplicate,
                missing=missing,
                request_sha256=request_hash,
                response_sha256=response_hash,
                started_ns=started_ns,
                completed_ns=int(self._clock_ns()),
                injected_delay_ns=round(self.fault_profile.response_delay_seconds * 1_000_000_000),
                policy_sha256=self.policy_set.profile_sha256,
                fixture_profile_sha256=self.fault_profile.profile_sha256,
            )
        )


def _unpack_auth_start(body: bytes) -> tuple[int, int, int, int, int, int, int, int]:
    if len(body) < 8:
        raise TacacsCodecError("tacacs_auth_start", "authentication START is truncated")
    return struct.unpack("!BBBBBBBB", body[:8])


def _unpack_auth_continue(body: bytes) -> tuple[bytes, bytes, int]:
    if len(body) < 5:
        raise TacacsCodecError("tacacs_auth_continue", "authentication CONTINUE is truncated")
    user_len, data_len, flags = struct.unpack("!HHB", body[:5])
    user_message, data = take_fields(body, 5, (user_len, data_len), code="tacacs_auth_continue")
    return user_message, data, flags


def _parse_authorization(body: bytes) -> tuple[int, str, tuple[str, ...]]:
    if len(body) < 8:
        raise TacacsCodecError("tacacs_authorization", "authorization request is truncated")
    _method, privilege, _auth_type, _service, user_len, port_len, remote_len, arg_count = (
        struct.unpack("!BBBBBBBB", body[:8])
    )
    if len(body) < 8 + arg_count:
        raise TacacsCodecError(
            "tacacs_authorization", "authorization argument lengths are truncated"
        )
    arg_lengths = tuple(body[8 : 8 + arg_count])
    fields = take_fields(
        body,
        8 + arg_count,
        (user_len, port_len, remote_len, *arg_lengths),
        code="tacacs_authorization",
    )
    username = username_text(fields[0])
    printable_ascii(fields[1], field="port")
    printable_ascii(fields[2], field="remote address")
    arguments = tuple(
        printable_ascii(value, field="authorization argument", allow_empty=False)
        for value in fields[3:]
    )
    for argument in arguments:
        _split_argument(argument)
    return privilege, username, arguments


def _parse_accounting(body: bytes) -> tuple[int, str, tuple[str, ...]]:
    if len(body) < 9:
        raise TacacsCodecError("tacacs_accounting", "accounting request is truncated")
    flags, _method, _privilege, _auth_type, _service, user_len, port_len, remote_len, arg_count = (
        struct.unpack("!BBBBBBBBB", body[:9])
    )
    if len(body) < 9 + arg_count:
        raise TacacsCodecError("tacacs_accounting", "accounting argument lengths are truncated")
    arg_lengths = tuple(body[9 : 9 + arg_count])
    fields = take_fields(
        body,
        9 + arg_count,
        (user_len, port_len, remote_len, *arg_lengths),
        code="tacacs_accounting",
    )
    username = username_text(fields[0])
    printable_ascii(fields[1], field="port")
    printable_ascii(fields[2], field="remote address")
    arguments = tuple(
        printable_ascii(value, field="accounting argument", allow_empty=False)
        for value in fields[3:]
    )
    for argument in arguments:
        _split_argument(argument)
    return flags, username, arguments


def _auth_reply(status: int, *, flags: int = 0, message: bytes = b"", data: bytes = b"") -> bytes:
    return struct.pack("!BBHH", status, flags, len(message), len(data)) + message + data


def _author_reply(
    status: int, *, arguments: tuple[str, ...] = (), message: bytes = b"", data: bytes = b""
) -> bytes:
    encoded = tuple(argument.encode("ascii") for argument in arguments)
    return (
        struct.pack("!BBHH", status, len(encoded), len(message), len(data))
        + bytes(len(argument) for argument in encoded)
        + message
        + data
        + b"".join(encoded)
    )


def _acct_reply(status: int, *, message: bytes = b"", data: bytes = b"") -> bytes:
    return struct.pack("!HHB", len(message), len(data), status) + message + data


def _error_body(packet_type: TacacsPacketType) -> bytes:
    if packet_type is TacacsPacketType.AUTHENTICATION:
        return _auth_reply(_AUTH_STATUS_ERROR)
    if packet_type is TacacsPacketType.AUTHORIZATION:
        return _author_reply(_AUTHOR_ERROR)
    return _acct_reply(_ACCT_ERROR)


def _follow_body(packet_type: TacacsPacketType, target: bytes) -> bytes:
    if packet_type is TacacsPacketType.AUTHENTICATION:
        return _auth_reply(_AUTH_STATUS_FOLLOW, data=target)
    if packet_type is TacacsPacketType.AUTHORIZATION:
        return _author_reply(_AUTHOR_FOLLOW, data=target)
    return _acct_reply(_ACCT_FOLLOW, data=target)


def _action_name(packet_type: TacacsPacketType) -> str:
    return {
        TacacsPacketType.AUTHENTICATION: "authentication",
        TacacsPacketType.AUTHORIZATION: "authorization",
        TacacsPacketType.ACCOUNTING: "accounting",
    }[packet_type]


def _split_argument(argument: str) -> tuple[str, str, str]:
    positions = tuple(
        (argument.find(separator), separator) for separator in ("=", "*") if separator in argument
    )
    if not positions:
        raise TacacsCodecError("tacacs_argument", "argument has no separator")
    position, separator = min(positions)
    if position <= 0:
        raise TacacsCodecError("tacacs_argument", "argument name is empty")
    return argument[:position], separator, argument[position + 1 :]


def _argument_name(argument: str) -> str:
    return _split_argument(argument)[0]


def _argument_value(arguments: tuple[str, ...], name: str) -> str:
    for argument in arguments:
        argument_name, _separator, value = _split_argument(argument)
        if argument_name == name:
            return value
    return ""
