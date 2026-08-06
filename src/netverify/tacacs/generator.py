"""Deterministic, policy-gated TACACS+ authentication/authorization/accounting client."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import random
import struct
import time
from dataclasses import asdict, dataclass
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from netverify.security import SecretValue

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
)

_AUTH_GETDATA = 0x03
_AUTH_GETUSER = 0x04
_AUTH_GETPASS = 0x05
_AUTH_TERMINAL = {0x01: "pass", 0x02: "fail", 0x07: "error", 0x21: "follow"}
_AUTHOR_STATUS = {
    0x01: "pass_add",
    0x02: "pass_replace",
    0x10: "fail",
    0x11: "error",
    0x21: "follow",
}
_ACCT_STATUS = {0x01: "success", 0x02: "error", 0x21: "follow"}
_ACCOUNTING_FLAGS = {"start": 0x02, "stop": 0x04, "watchdog": 0x08}
_SAFETY_CLASSES = ("LEGACY_PROTOCOL", "TEST_TRAFFIC")


class TacacsGeneratorError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class TacacsGeneratorAction(str, Enum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    ACCOUNTING = "accounting"


@dataclass(frozen=True, slots=True)
class TacacsAuthenticationRequest:
    request_id: str
    auth_type: str
    username: str
    password: SecretValue
    password_reference: str
    data_response: SecretValue | None = None
    data_reference: str | None = None
    send_username_in_start: bool = False
    privilege: int = 15
    service: int = 1
    port: str = "tty1"
    remote_address: str = "127.0.0.1"

    @property
    def action(self) -> TacacsGeneratorAction:
        return TacacsGeneratorAction.AUTHENTICATION


@dataclass(frozen=True, slots=True)
class TacacsAuthorizationRequest:
    request_id: str
    username: str
    arguments: tuple[str, ...]
    privilege: int = 15
    auth_method: int = 6
    auth_type: int = 1
    auth_service: int = 1
    port: str = "tty1"
    remote_address: str = "127.0.0.1"

    @property
    def action(self) -> TacacsGeneratorAction:
        return TacacsGeneratorAction.AUTHORIZATION


@dataclass(frozen=True, slots=True)
class TacacsAccountingRequest:
    request_id: str
    username: str
    event: str
    arguments: tuple[str, ...]
    privilege: int = 15
    auth_method: int = 6
    auth_type: int = 1
    auth_service: int = 1
    port: str = "tty1"
    remote_address: str = "127.0.0.1"

    @property
    def action(self) -> TacacsGeneratorAction:
        return TacacsGeneratorAction.ACCOUNTING


TacacsGeneratorRequest = (
    TacacsAuthenticationRequest | TacacsAuthorizationRequest | TacacsAccountingRequest
)


@dataclass(frozen=True, slots=True)
class TacacsGeneratorPlan:
    seed: int
    count: int
    sessions_per_second: float
    requests: tuple[TacacsGeneratorRequest, ...]

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise TypeError("TACACS+ generator seed must be an integer")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count <= 0:
            raise ValueError("TACACS+ generator count must be positive")
        if (
            isinstance(self.sessions_per_second, bool)
            or not isinstance(self.sessions_per_second, int | float)
            or not math.isfinite(self.sessions_per_second)
            or self.sessions_per_second <= 0
        ):
            raise ValueError("TACACS+ generator session rate must be finite and positive")
        if not self.requests:
            raise ValueError("TACACS+ generator requires request templates")
        if len({request.request_id for request in self.requests}) != len(self.requests):
            raise ValueError("TACACS+ generator request IDs must be unique")

    @property
    def manifest(self) -> dict[str, object]:
        requests: list[dict[str, object]] = []
        for request in self.requests:
            common: dict[str, object] = {
                "action": request.action.value,
                "request_id": request.request_id,
                "username": request.username,
            }
            if isinstance(request, TacacsAuthenticationRequest):
                common.update(
                    {
                        "auth_type": request.auth_type,
                        "data_reference": request.data_reference,
                        "password_reference": request.password_reference,
                        "send_username_in_start": request.send_username_in_start,
                    }
                )
            elif isinstance(request, TacacsAuthorizationRequest):
                common.update(
                    {"arguments": list(request.arguments), "privilege": request.privilege}
                )
            else:
                common.update(
                    {
                        "arguments": list(request.arguments),
                        "event": request.event,
                        "privilege": request.privilege,
                    }
                )
            requests.append(common)
        return {
            "count": self.count,
            "requests": requests,
            "seed": self.seed,
            "sessions_per_second": self.sessions_per_second,
            "type": "netverify.tacacs.generator-plan.v1",
        }

    @property
    def plan_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsGeneratorSafetyPolicy:
    policy_id: str
    destination_host: str
    destination_port: int
    destination_cidrs: tuple[str, ...]
    secret_policy_id: str
    safety_classes: tuple[str, ...]
    max_sessions: int
    max_sessions_per_second: float
    max_duration_seconds: float
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    explicit_opt_in: bool
    warning_acknowledged: bool
    signature: bytes

    def __post_init__(self) -> None:
        for value in (self.policy_id, self.secret_policy_id, self.lease_id):
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError("TACACS+ generator policy identifiers are required")
        destination = ipaddress.ip_address(self.destination_host)
        if destination.is_unspecified or destination.is_multicast:
            raise ValueError("TACACS+ generator destination must be one exact IP")
        if not 1 <= self.destination_port <= 65535:
            raise ValueError("TACACS+ generator destination port is invalid")
        networks = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in self.destination_cidrs
        )
        if not networks or any(network.version != destination.version for network in networks):
            raise ValueError("TACACS+ generator destination CIDRs are invalid")
        if destination not in networks[0] and not any(
            destination in network for network in networks
        ):
            raise ValueError("TACACS+ generator destination is outside policy CIDRs")
        if tuple(str(network) for network in networks) != self.destination_cidrs:
            raise ValueError("TACACS+ generator destination CIDRs must be canonical")
        if tuple(sorted(self.safety_classes)) != _SAFETY_CLASSES:
            raise ValueError("TACACS+ generator requires LEGACY_PROTOCOL and TEST_TRAFFIC")
        if self.max_sessions <= 0:
            raise ValueError("TACACS+ generator maximum session count must be positive")
        for value in (self.max_sessions_per_second, self.max_duration_seconds):
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError("TACACS+ generator rate/duration policy is invalid")
        if self.expires_at_ns <= self.issued_at_ns or self.issued_at_ns < 0:
            raise ValueError("TACACS+ generator policy time window is invalid")
        if self.explicit_opt_in is not True or self.warning_acknowledged is not True:
            raise ValueError("TACACS+ generator legacy traffic requires explicit warning opt-in")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("TACACS+ generator policy signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        payload = asdict(self)
        payload.pop("signature")
        payload["destination_cidrs"] = list(self.destination_cidrs)
        payload["safety_classes"] = list(self.safety_classes)
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_tacacs_generator_policy(
    *,
    policy_id: str,
    destination_host: str,
    destination_port: int,
    destination_cidrs: tuple[str, ...],
    secret_policy_id: str,
    max_sessions: int,
    max_sessions_per_second: float,
    max_duration_seconds: float,
    lease_id: str,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> TacacsGeneratorSafetyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("TACACS+ generator policy signer must be Ed25519")
    unsigned = TacacsGeneratorSafetyPolicy(
        policy_id=policy_id,
        destination_host=destination_host,
        destination_port=destination_port,
        destination_cidrs=destination_cidrs,
        secret_policy_id=secret_policy_id,
        safety_classes=_SAFETY_CLASSES,
        max_sessions=max_sessions,
        max_sessions_per_second=max_sessions_per_second,
        max_duration_seconds=max_duration_seconds,
        lease_id=lease_id,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        explicit_opt_in=True,
        warning_acknowledged=True,
        signature=b"\0" * 64,
    )
    values = {
        name: getattr(unsigned, name)
        for name in unsigned.__dataclass_fields__
        if name != "signature"
    }
    return TacacsGeneratorSafetyPolicy(
        **values,
        signature=private_key.sign(unsigned.canonical_bytes()),
    )


@dataclass(frozen=True, slots=True)
class TacacsGeneratorConfig:
    destination_host: str
    destination_port: int
    local_host: str
    secret_policy_id: str
    secret_reference: str
    shared_secret: SecretValue
    connect_timeout_seconds: float = 2.0
    response_timeout_seconds: float = 2.0
    max_body_bytes: int = 4096
    max_rounds_per_session: int = 8
    single_connection: bool = True

    def __post_init__(self) -> None:
        destination = ipaddress.ip_address(self.destination_host)
        local = ipaddress.ip_address(self.local_host)
        if destination.version != local.version or local.is_unspecified:
            raise ValueError("TACACS+ generator requires an exact same-family local address")
        if not 1 <= self.destination_port <= 65535:
            raise ValueError("TACACS+ generator destination port is invalid")
        if not self.secret_policy_id or not self.secret_reference:
            raise ValueError("TACACS+ generator secret references are required")
        if not isinstance(self.shared_secret, SecretValue):
            raise TypeError("TACACS+ generator shared secret must be SecretValue")
        if self.connect_timeout_seconds <= 0 or self.response_timeout_seconds <= 0:
            raise ValueError("TACACS+ generator timeouts must be positive")
        if not 12 <= self.max_body_bytes <= 16 * 1024 * 1024:
            raise ValueError("TACACS+ generator body limit is outside bounds")
        if not 1 <= self.max_rounds_per_session <= 127:
            raise ValueError("TACACS+ generator round limit is outside bounds")


@dataclass(frozen=True, slots=True)
class TacacsPreparedSession:
    index: int
    request_id: str
    action: TacacsGeneratorAction
    session_id: int
    planned_offset_ns: int


@dataclass(frozen=True, slots=True)
class TacacsGeneratorPacketLedger:
    session_index: int
    request_id: str
    action: str
    session_id: int
    request_sequence: int
    response_sequence: int
    planned_offset_ns: int
    actual_start_ns: int
    actual_end_ns: int
    request_sha256: str
    response_sha256: str
    response_status: str
    request_bytes: int
    response_bytes: int
    attempt: int
    seed: int
    plan_sha256: str

    @property
    def deterministic_key(self) -> str:
        payload = asdict(self)
        payload.pop("actual_start_ns")
        payload.pop("actual_end_ns")
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsGeneratorSessionResult:
    prepared: TacacsPreparedSession
    status: str
    packet_ledgers: tuple[TacacsGeneratorPacketLedger, ...]

    @property
    def deterministic_key(self) -> str:
        payload = {
            "action": self.prepared.action.value,
            "index": self.prepared.index,
            "packet_keys": [packet.deterministic_key for packet in self.packet_ledgers],
            "planned_offset_ns": self.prepared.planned_offset_ns,
            "request_id": self.prepared.request_id,
            "session_id": self.prepared.session_id,
            "status": self.status,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class TacacsGeneratorResult:
    plan_sha256: str
    policy_id: str
    lease_id: str
    destination: tuple[str, int]
    local_endpoint: tuple[str, int]
    sessions: tuple[TacacsGeneratorSessionResult, ...]
    started_ns: int
    completed_ns: int

    @property
    def deterministic_key(self) -> str:
        payload = {
            "destination": self.destination,
            "lease_id": self.lease_id,
            "plan_sha256": self.plan_sha256,
            "policy_id": self.policy_id,
            "session_keys": [session.deterministic_key for session in self.sessions],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


class TacacsGenerator:
    protocol_security = "legacy-md5-xor-obfuscation-not-modern-encryption"

    def __init__(
        self,
        config: TacacsGeneratorConfig,
        safety_policy: TacacsGeneratorSafetyPolicy,
        policy_public_key: Ed25519PublicKey,
        *,
        clock_ns: object = time.time_ns,
    ) -> None:
        self.config = config
        self.safety_policy = safety_policy
        self.policy_public_key = policy_public_key
        if not callable(clock_ns):
            raise TypeError("TACACS+ generator clock must be callable")
        self._clock_ns = clock_ns

    def prepare(self, plan: TacacsGeneratorPlan) -> tuple[TacacsPreparedSession, ...]:
        self._validate_plan(plan)
        generator = random.Random(plan.seed)
        used: set[int] = set()
        prepared: list[TacacsPreparedSession] = []
        for index in range(plan.count):
            session_id = generator.getrandbits(32)
            while session_id == 0 or session_id in used:
                session_id = generator.getrandbits(32)
            used.add(session_id)
            request = plan.requests[index % len(plan.requests)]
            prepared.append(
                TacacsPreparedSession(
                    index=index,
                    request_id=request.request_id,
                    action=request.action,
                    session_id=session_id,
                    planned_offset_ns=round(index * 1_000_000_000 / plan.sessions_per_second),
                )
            )
        return tuple(prepared)

    async def run(self, plan: TacacsGeneratorPlan) -> TacacsGeneratorResult:
        prepared = self.prepare(plan)
        self._validate_policy(plan)
        started_ns = int(self._clock_ns())
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.config.destination_host,
                    self.config.destination_port,
                    local_addr=(self.config.local_host, 0),
                ),
                timeout=self.config.connect_timeout_seconds,
            )
        except (TimeoutError, OSError) as cause:
            raise TacacsGeneratorError("tacacs_generator_connect", "connection failed") from cause
        local_host, local_port = writer.get_extra_info("sockname")[:2]
        try:
            sessions = await asyncio.wait_for(
                self._run_connected(plan, prepared, reader, writer),
                timeout=self.safety_policy.max_duration_seconds
                + self.config.response_timeout_seconds,
            )
        except TimeoutError as cause:
            raise TacacsGeneratorError(
                "tacacs_generator_deadline", "run deadline exceeded"
            ) from cause
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
        return TacacsGeneratorResult(
            plan_sha256=plan.plan_sha256,
            policy_id=self.safety_policy.policy_id,
            lease_id=self.safety_policy.lease_id,
            destination=(self.config.destination_host, self.config.destination_port),
            local_endpoint=(str(ipaddress.ip_address(local_host)), int(local_port)),
            sessions=sessions,
            started_ns=started_ns,
            completed_ns=int(self._clock_ns()),
        )

    async def _run_connected(
        self,
        plan: TacacsGeneratorPlan,
        prepared: tuple[TacacsPreparedSession, ...],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> tuple[TacacsGeneratorSessionResult, ...]:
        loop = asyncio.get_running_loop()
        run_start = loop.time()
        results: list[TacacsGeneratorSessionResult] = []
        single_established = False
        for item in prepared:
            due = run_start + item.planned_offset_ns / 1_000_000_000
            delay = due - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            request = plan.requests[item.index % len(plan.requests)]
            if isinstance(request, TacacsAuthenticationRequest):
                result, single_established = await self._authentication(
                    plan, item, request, reader, writer, single_established
                )
            elif isinstance(request, TacacsAuthorizationRequest):
                result, single_established = await self._authorization(
                    plan, item, request, reader, writer, single_established
                )
            else:
                result, single_established = await self._accounting(
                    plan, item, request, reader, writer, single_established
                )
            results.append(result)
            if item.index + 1 < len(prepared) and not single_established:
                raise TacacsGeneratorError(
                    "tacacs_generator_single_connect",
                    "server did not negotiate single-connection mode",
                )
        return tuple(results)

    async def _authentication(
        self,
        plan: TacacsGeneratorPlan,
        prepared: TacacsPreparedSession,
        request: TacacsAuthenticationRequest,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        single_established: bool,
    ) -> tuple[TacacsGeneratorSessionResult, bool]:
        auth_type = request.auth_type.lower()
        minor = 0 if auth_type == "ascii" else 1
        user = (
            request.username.encode("utf-8")
            if request.send_username_in_start or auth_type == "pap"
            else b""
        )
        password = request.password.reveal_bytes()
        try:
            data = password if auth_type == "pap" else b""
            body = _auth_start(request, user, data, auth_type)
        finally:
            _wipe_copy(password)
        packet_ledgers: list[TacacsGeneratorPacketLedger] = []
        response_body, response_header, ledger = await self._exchange(
            plan,
            prepared,
            reader,
            writer,
            packet_type=TacacsPacketType.AUTHENTICATION,
            minor_version=minor,
            sequence=1,
            body=body,
        )
        packet_ledgers.append(ledger)
        single_established = single_established or response_header.single_connect
        status = _parse_auth_reply(response_body)
        sequence = 3
        rounds = 1
        while status in {_AUTH_GETUSER, _AUTH_GETPASS, _AUTH_GETDATA}:
            rounds += 1
            if rounds > self.config.max_rounds_per_session or sequence >= 255:
                raise TacacsGeneratorError(
                    "tacacs_generator_round_limit", "authentication rounds exceeded"
                )
            if status == _AUTH_GETUSER:
                user_message = request.username.encode("utf-8")
                data = b""
            elif status == _AUTH_GETPASS:
                user_message = request.password.reveal_bytes()
                data = b""
            else:
                if request.data_response is None:
                    raise TacacsGeneratorError(
                        "tacacs_generator_getdata_missing",
                        "server requested GETDATA but no typed response was configured",
                    )
                user_message = b""
                data = request.data_response.reveal_bytes()
            try:
                continue_body = (
                    struct.pack("!HHB", len(user_message), len(data), 0) + user_message + data
                )
                response_body, response_header, ledger = await self._exchange(
                    plan,
                    prepared,
                    reader,
                    writer,
                    packet_type=TacacsPacketType.AUTHENTICATION,
                    minor_version=minor,
                    sequence=sequence,
                    body=continue_body,
                )
            finally:
                _wipe_copy(user_message)
                _wipe_copy(data)
            packet_ledgers.append(ledger)
            status = _parse_auth_reply(response_body)
            sequence += 2
        final_status = _AUTH_TERMINAL.get(status)
        if final_status is None:
            raise TacacsGeneratorError(
                "tacacs_generator_auth_status", "unknown auth response status"
            )
        return TacacsGeneratorSessionResult(
            prepared, final_status, tuple(packet_ledgers)
        ), single_established

    async def _authorization(
        self,
        plan: TacacsGeneratorPlan,
        prepared: TacacsPreparedSession,
        request: TacacsAuthorizationRequest,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        single_established: bool,
    ) -> tuple[TacacsGeneratorSessionResult, bool]:
        body = _authorization_body(request)
        response, header, ledger = await self._exchange(
            plan,
            prepared,
            reader,
            writer,
            packet_type=TacacsPacketType.AUTHORIZATION,
            minor_version=0,
            sequence=1,
            body=body,
        )
        status = _parse_author_reply(response)
        return TacacsGeneratorSessionResult(
            prepared, status, (ledger,)
        ), single_established or header.single_connect

    async def _accounting(
        self,
        plan: TacacsGeneratorPlan,
        prepared: TacacsPreparedSession,
        request: TacacsAccountingRequest,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        single_established: bool,
    ) -> tuple[TacacsGeneratorSessionResult, bool]:
        body = _accounting_body(request)
        response, header, ledger = await self._exchange(
            plan,
            prepared,
            reader,
            writer,
            packet_type=TacacsPacketType.ACCOUNTING,
            minor_version=0,
            sequence=1,
            body=body,
        )
        status = _parse_accounting_reply(response)
        return TacacsGeneratorSessionResult(
            prepared, status, (ledger,)
        ), single_established or header.single_connect

    async def _exchange(
        self,
        plan: TacacsGeneratorPlan,
        prepared: TacacsPreparedSession,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        packet_type: TacacsPacketType,
        minor_version: int,
        sequence: int,
        body: bytes,
    ) -> tuple[bytes, TacacsHeader, TacacsGeneratorPacketLedger]:
        flags = SINGLE_CONNECT_FLAG if self.config.single_connection else 0
        header = TacacsHeader(
            minor_version=minor_version,
            packet_type=packet_type,
            sequence=sequence,
            flags=flags,
            session_id=prepared.session_id,
            body_length=len(body),
        )
        packet = encode_packet(header, body, self.config.shared_secret)
        actual_start_ns = int(self._clock_ns())
        writer.write(packet)
        await writer.drain()
        try:
            raw_header = await asyncio.wait_for(
                reader.readexactly(HEADER_BYTES),
                timeout=self.config.response_timeout_seconds,
            )
            response_header = decode_header(raw_header, max_body_bytes=self.config.max_body_bytes)
            raw_body = await asyncio.wait_for(
                reader.readexactly(response_header.body_length),
                timeout=self.config.response_timeout_seconds,
            )
        except (TimeoutError, asyncio.IncompleteReadError, TacacsCodecError) as cause:
            raise TacacsGeneratorError(
                "tacacs_generator_response", "response framing failed"
            ) from cause
        if (
            response_header.packet_type is not packet_type
            or response_header.session_id != prepared.session_id
            or response_header.sequence != sequence + 1
            or response_header.minor_version != minor_version
            or response_header.unencrypted
        ):
            raise TacacsGeneratorError("tacacs_generator_correlation", "response header mismatch")
        plaintext = transform_body(response_header, raw_body, self.config.shared_secret)
        status = _response_status(packet_type, plaintext)
        response_packet = raw_header + raw_body
        ledger = TacacsGeneratorPacketLedger(
            session_index=prepared.index,
            request_id=prepared.request_id,
            action=prepared.action.value,
            session_id=prepared.session_id,
            request_sequence=sequence,
            response_sequence=response_header.sequence,
            planned_offset_ns=prepared.planned_offset_ns,
            actual_start_ns=actual_start_ns,
            actual_end_ns=int(self._clock_ns()),
            request_sha256=hashlib.sha256(packet).hexdigest(),
            response_sha256=hashlib.sha256(response_packet).hexdigest(),
            response_status=status,
            request_bytes=len(packet),
            response_bytes=len(response_packet),
            attempt=1,
            seed=plan.seed,
            plan_sha256=plan.plan_sha256,
        )
        return plaintext, response_header, ledger

    def _validate_plan(self, plan: TacacsGeneratorPlan) -> None:
        for request in plan.requests:
            if isinstance(request, TacacsAuthenticationRequest):
                if request.auth_type.lower() not in {"ascii", "pap"}:
                    raise TacacsGeneratorError(
                        "tacacs_generator_unsupported_auth",
                        f"authentication type {request.auth_type!r} is unsupported(v1)",
                    )
                if not isinstance(request.password, SecretValue) or not request.password_reference:
                    raise TacacsGeneratorError(
                        "tacacs_generator_secret", "typed password is required"
                    )
                if request.data_response is not None and not request.data_reference:
                    raise TacacsGeneratorError(
                        "tacacs_generator_secret", "GETDATA reference is required"
                    )
                password = request.password.reveal_bytes()
                data_response = (
                    b"" if request.data_response is None else request.data_response.reveal_bytes()
                )
                try:
                    password_limit = 255 if request.auth_type.lower() == "pap" else 65535
                    if len(password) > password_limit or len(data_response) > 65535:
                        raise TacacsGeneratorError(
                            "tacacs_generator_secret_length",
                            "authentication secret exceeds TACACS+ field bounds",
                        )
                finally:
                    _wipe_copy(password)
                    _wipe_copy(data_response)
                _common_request_fields(request)
            elif isinstance(request, TacacsAuthorizationRequest):
                _common_request_fields(request)
                _validate_arguments(request.arguments)
            elif isinstance(request, TacacsAccountingRequest):
                _common_request_fields(request)
                if request.event not in _ACCOUNTING_FLAGS:
                    raise TacacsGeneratorError(
                        "tacacs_generator_accounting", "unsupported accounting event"
                    )
                _validate_arguments(request.arguments)
            else:
                raise TacacsGeneratorError("tacacs_generator_action", "unknown generator request")

    def _validate_policy(self, plan: TacacsGeneratorPlan) -> None:
        policy = self.safety_policy
        now_ns = int(self._clock_ns())
        if not isinstance(self.policy_public_key, Ed25519PublicKey):
            raise TypeError("TACACS+ generator policy verifier must be Ed25519")
        if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
            raise TacacsGeneratorError("tacacs_generator_lease", "generator policy lease expired")
        if (policy.destination_host, policy.destination_port) != (
            self.config.destination_host,
            self.config.destination_port,
        ):
            raise TacacsGeneratorError(
                "tacacs_generator_destination", "destination differs from policy"
            )
        destination = ipaddress.ip_address(self.config.destination_host)
        if not any(destination in ipaddress.ip_network(cidr) for cidr in policy.destination_cidrs):
            raise TacacsGeneratorError("tacacs_generator_destination", "destination outside CIDRs")
        if policy.secret_policy_id != self.config.secret_policy_id:
            raise TacacsGeneratorError("tacacs_generator_secret_policy", "secret policy differs")
        planned_duration = (plan.count - 1) / plan.sessions_per_second
        if (
            plan.count > policy.max_sessions
            or plan.sessions_per_second > policy.max_sessions_per_second
            or planned_duration > policy.max_duration_seconds
        ):
            raise TacacsGeneratorError("tacacs_generator_bounds", "plan exceeds signed bounds")
        try:
            self.policy_public_key.verify(policy.signature, policy.canonical_bytes())
        except InvalidSignature as cause:
            raise TacacsGeneratorError(
                "tacacs_generator_signature", "policy signature invalid"
            ) from cause


def _auth_start(
    request: TacacsAuthenticationRequest,
    user: bytes,
    data: bytes,
    auth_type: str,
) -> bytes:
    port = request.port.encode("ascii")
    remote = request.remote_address.encode("ascii")
    type_code = 1 if auth_type == "ascii" else 2
    return (
        struct.pack(
            "!BBBBBBBB",
            1,
            request.privilege,
            type_code,
            request.service,
            len(user),
            len(port),
            len(remote),
            len(data),
        )
        + user
        + port
        + remote
        + data
    )


def _authorization_body(request: TacacsAuthorizationRequest) -> bytes:
    return _aaa_request_body(
        prefix=struct.pack(
            "!BBBB",
            request.auth_method,
            request.privilege,
            request.auth_type,
            request.auth_service,
        ),
        username=request.username,
        port=request.port,
        remote_address=request.remote_address,
        arguments=request.arguments,
    )


def _accounting_body(request: TacacsAccountingRequest) -> bytes:
    return _aaa_request_body(
        prefix=struct.pack(
            "!BBBBB",
            _ACCOUNTING_FLAGS[request.event],
            request.auth_method,
            request.privilege,
            request.auth_type,
            request.auth_service,
        ),
        username=request.username,
        port=request.port,
        remote_address=request.remote_address,
        arguments=request.arguments,
    )


def _aaa_request_body(
    *,
    prefix: bytes,
    username: str,
    port: str,
    remote_address: str,
    arguments: tuple[str, ...],
) -> bytes:
    user = username.encode("utf-8")
    port_bytes = port.encode("ascii")
    remote = remote_address.encode("ascii")
    encoded = tuple(argument.encode("ascii") for argument in arguments)
    return (
        prefix
        + bytes((len(user), len(port_bytes), len(remote), len(encoded)))
        + bytes(len(argument) for argument in encoded)
        + user
        + port_bytes
        + remote
        + b"".join(encoded)
    )


def _parse_author_reply(body: bytes) -> str:
    if len(body) < 6:
        raise TacacsGeneratorError("tacacs_generator_author_reply", "reply is truncated")
    status, arg_count, message_len, data_len = struct.unpack("!BBHH", body[:6])
    if len(body) < 6 + arg_count:
        raise TacacsGeneratorError("tacacs_generator_author_reply", "arg lengths truncated")
    arg_lengths = tuple(body[6 : 6 + arg_count])
    take_fields(
        body,
        6 + arg_count,
        (message_len, data_len, *arg_lengths),
        code="tacacs_generator_author_reply",
    )
    if status not in _AUTHOR_STATUS:
        raise TacacsGeneratorError("tacacs_generator_author_status", "unknown status")
    return _AUTHOR_STATUS[status]


def _parse_auth_reply(body: bytes) -> int:
    if len(body) < 6:
        raise TacacsGeneratorError("tacacs_generator_auth_reply", "reply is truncated")
    status, flags, message_len, data_len = struct.unpack("!BBHH", body[:6])
    if flags & ~0x01:
        raise TacacsGeneratorError("tacacs_generator_auth_reply", "reply flags are invalid")
    take_fields(body, 6, (message_len, data_len), code="tacacs_generator_auth_reply")
    if status not in {*_AUTH_TERMINAL, _AUTH_GETDATA, _AUTH_GETUSER, _AUTH_GETPASS}:
        raise TacacsGeneratorError("tacacs_generator_auth_status", "unknown auth status")
    return status


def _parse_accounting_reply(body: bytes) -> str:
    if len(body) < 5:
        raise TacacsGeneratorError("tacacs_generator_acct_reply", "reply is truncated")
    message_len, data_len, status = struct.unpack("!HHB", body[:5])
    take_fields(body, 5, (message_len, data_len), code="tacacs_generator_acct_reply")
    if status not in _ACCT_STATUS:
        raise TacacsGeneratorError("tacacs_generator_acct_status", "unknown status")
    return _ACCT_STATUS[status]


def _response_status(packet_type: TacacsPacketType, body: bytes) -> str:
    if not body:
        raise TacacsGeneratorError("tacacs_generator_empty_response", "response body is empty")
    if packet_type is TacacsPacketType.AUTHENTICATION:
        status = _parse_auth_reply(body)
        return _AUTH_TERMINAL.get(
            status,
            {_AUTH_GETDATA: "getdata", _AUTH_GETUSER: "getuser", _AUTH_GETPASS: "getpass"}.get(
                status, "unknown"
            ),
        )
    if packet_type is TacacsPacketType.AUTHORIZATION:
        return _AUTHOR_STATUS.get(body[0], "unknown")
    return _ACCT_STATUS.get(body[4] if len(body) >= 5 else -1, "unknown")


def _common_request_fields(request: TacacsGeneratorRequest) -> None:
    if not request.request_id or not request.username:
        raise TacacsGeneratorError("tacacs_generator_request", "request ID and username required")
    user = request.username.encode("utf-8")
    if len(user) > 255:
        raise TacacsGeneratorError("tacacs_generator_request", "username exceeds 255 bytes")
    for field, value in (("port", request.port), ("remote address", request.remote_address)):
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError as cause:
            raise TacacsGeneratorError(
                "tacacs_generator_request", f"{field} must be ASCII"
            ) from cause
        printable_ascii(encoded, field=field)
        if len(encoded) > 255:
            raise TacacsGeneratorError("tacacs_generator_request", f"{field} exceeds 255 bytes")
    if not 0 <= request.privilege <= 15:
        raise TacacsGeneratorError("tacacs_generator_request", "privilege is outside 0..15")


def _validate_arguments(arguments: tuple[str, ...]) -> None:
    if len(arguments) > 255:
        raise TacacsGeneratorError("tacacs_generator_arguments", "argument count exceeds 255")
    for argument in arguments:
        try:
            encoded = argument.encode("ascii")
        except UnicodeEncodeError as cause:
            raise TacacsGeneratorError(
                "tacacs_generator_arguments", "argument must be ASCII"
            ) from cause
        printable_ascii(encoded, field="argument", allow_empty=False)
        if not 2 <= len(encoded) <= 255 or ("=" not in argument and "*" not in argument):
            raise TacacsGeneratorError("tacacs_generator_arguments", "argument format is invalid")


def _wipe_copy(value: bytes) -> None:
    mutable = bytearray(value)
    for index in range(len(mutable)):
        mutable[index] = 0
