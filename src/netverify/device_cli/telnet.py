"""Policy-gated Telnet NVT/IAC client for explicitly approved lab targets."""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import ipaddress
import json
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from netverify.security import SecretValue

from .hardening import (
    DEFAULT_CLI_PROMPT_GUARD_POLICY,
    CliPromptGuardError,
    CliPromptGuardPolicy,
    CliPromptMatcher,
)

TELNET_RESULT_KEY = "cli.telnet.client"
_ALLOWED_ENCODINGS = frozenset({"ascii", "cp949", "euc-kr", "iso8859-1", "utf-8"})
_MAX_POLICY_VALIDITY_NS = 365 * 24 * 60 * 60 * 1_000_000_000


class TelnetClientError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class TelnetPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class TelnetCommand(IntEnum):
    SE = 240
    NOP = 241
    SB = 250
    WILL = 251
    WONT = 252
    DO = 253
    DONT = 254
    IAC = 255


class TelnetOption(IntEnum):
    BINARY = 0
    ECHO = 1
    SUPPRESS_GO_AHEAD = 3
    TERMINAL_TYPE = 24
    NAWS = 31


class TelnetDirection(str, Enum):
    CLIENT_TO_SERVER = "client-to-server"
    SERVER_TO_CLIENT = "server-to-client"


class TelnetEventKind(str, Enum):
    DATA = "data"
    NEGOTIATION = "negotiation"


class TelnetEchoMode(str, Enum):
    NEGOTIATED = "negotiated"
    LOCAL_ENABLED = "local-enabled"
    LOCAL_DISABLED = "local-disabled"


@dataclass(frozen=True, slots=True)
class TelnetLegacyPolicy:
    policy_id: str
    safety_classes: tuple[str, ...]
    allowed_cidrs: tuple[str, ...]
    allowed_endpoint_ids: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    secret_policy_id: str
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    max_connections: int
    signature: bytes

    def __post_init__(self) -> None:
        for label, value in (
            ("policy_id", self.policy_id),
            ("secret_policy_id", self.secret_policy_id),
            ("lease_id", self.lease_id),
        ):
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise ValueError(f"Telnet {label} is required")
        if self.safety_classes != ("LEGACY_PROTOCOL",):
            raise ValueError("Telnet policy requires exactly LEGACY_PROTOCOL")
        if not self.allowed_cidrs or len(self.allowed_cidrs) > 128:
            raise ValueError("Telnet policy requires a bounded CIDR allowlist")
        networks = []
        for cidr in self.allowed_cidrs:
            try:
                networks.append(ipaddress.ip_network(cidr, strict=True))
            except ValueError:
                raise ValueError("Telnet policy CIDR is invalid") from None
        if len(set(networks)) != len(networks):
            raise ValueError("Telnet policy CIDRs cannot contain duplicates")
        if not self.allowed_endpoint_ids or len(set(self.allowed_endpoint_ids)) != len(
            self.allowed_endpoint_ids
        ):
            raise ValueError("Telnet policy endpoint IDs must be non-empty and unique")
        if any(not value.strip() or value != value.strip() for value in self.allowed_endpoint_ids):
            raise ValueError("Telnet policy endpoint ID is invalid")
        if (
            not self.allowed_ports
            or len(set(self.allowed_ports)) != len(self.allowed_ports)
            or any(
                isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535
                for port in self.allowed_ports
            )
        ):
            raise ValueError("Telnet policy ports must be unique valid ports")
        if (
            isinstance(self.issued_at_ns, bool)
            or isinstance(self.expires_at_ns, bool)
            or not isinstance(self.issued_at_ns, int)
            or not isinstance(self.expires_at_ns, int)
            or self.issued_at_ns <= 0
            or not self.issued_at_ns < self.expires_at_ns
            or self.expires_at_ns - self.issued_at_ns > _MAX_POLICY_VALIDITY_NS
        ):
            raise ValueError("Telnet policy validity is invalid")
        if (
            isinstance(self.max_connections, bool)
            or not isinstance(self.max_connections, int)
            or not 1 <= self.max_connections <= 1_000
        ):
            raise ValueError("Telnet policy max_connections is invalid")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("Telnet policy signature must be Ed25519 64 bytes")

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "allowed_cidrs": self.allowed_cidrs,
                "allowed_endpoint_ids": self.allowed_endpoint_ids,
                "allowed_ports": self.allowed_ports,
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "lease_id": self.lease_id,
                "max_connections": self.max_connections,
                "policy_id": self.policy_id,
                "safety_classes": self.safety_classes,
                "secret_policy_id": self.secret_policy_id,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


def sign_telnet_legacy_policy(
    *,
    policy_id: str,
    allowed_cidrs: tuple[str, ...],
    allowed_endpoint_ids: tuple[str, ...],
    allowed_ports: tuple[int, ...],
    secret_policy_id: str,
    lease_id: str,
    issued_at_ns: int,
    expires_at_ns: int,
    max_connections: int,
    private_key: Ed25519PrivateKey,
) -> TelnetLegacyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Telnet policy signer must be Ed25519PrivateKey")
    unsigned = TelnetLegacyPolicy(
        policy_id=policy_id,
        safety_classes=("LEGACY_PROTOCOL",),
        allowed_cidrs=allowed_cidrs,
        allowed_endpoint_ids=allowed_endpoint_ids,
        allowed_ports=allowed_ports,
        secret_policy_id=secret_policy_id,
        lease_id=lease_id,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        max_connections=max_connections,
        signature=b"\0" * 64,
    )
    return TelnetLegacyPolicy(
        policy_id=unsigned.policy_id,
        safety_classes=unsigned.safety_classes,
        allowed_cidrs=unsigned.allowed_cidrs,
        allowed_endpoint_ids=unsigned.allowed_endpoint_ids,
        allowed_ports=unsigned.allowed_ports,
        secret_policy_id=unsigned.secret_policy_id,
        lease_id=unsigned.lease_id,
        issued_at_ns=unsigned.issued_at_ns,
        expires_at_ns=unsigned.expires_at_ns,
        max_connections=unsigned.max_connections,
        signature=private_key.sign(unsigned.canonical_bytes()),
    )


@dataclass(frozen=True, slots=True)
class TelnetEndpoint:
    endpoint_id: str
    remote_host: str
    remote_port: int
    credential_ref: str

    def __post_init__(self) -> None:
        if not self.endpoint_id.strip() or not self.credential_ref.strip():
            raise ValueError("Telnet endpoint identity and credential_ref are required")
        try:
            ipaddress.ip_address(self.remote_host)
        except ValueError:
            raise ValueError("Telnet endpoint host must be an exact IP literal") from None
        if isinstance(self.remote_port, bool) or not 1 <= self.remote_port <= 65_535:
            raise ValueError("Telnet endpoint port is invalid")


def validate_telnet_legacy_policy(
    policy: TelnetLegacyPolicy | None,
    public_key: Ed25519PublicKey | None,
    *,
    endpoint: TelnetEndpoint,
    secret_policy_id: str,
    now_ns: int,
    connection_ordinal: int,
) -> None:
    if policy is None or public_key is None:
        raise TelnetPolicyError(
            "TELNET_LEGACY_POLICY_REQUIRED",
            "Telnet requires an Ed25519-signed LEGACY_PROTOCOL policy.",
        )
    if not isinstance(policy, TelnetLegacyPolicy) or not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("Telnet policy and Ed25519 public key are required")
    if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
        raise TelnetPolicyError(
            "TELNET_LEGACY_POLICY_EXPIRED", "Telnet legacy policy is not currently valid."
        )
    if endpoint.endpoint_id not in policy.allowed_endpoint_ids:
        raise TelnetPolicyError(
            "TELNET_TARGET_NOT_ALLOWED", "Telnet endpoint is outside the signed allowlist."
        )
    address = ipaddress.ip_address(endpoint.remote_host)
    if not any(address in ipaddress.ip_network(cidr, strict=True) for cidr in policy.allowed_cidrs):
        raise TelnetPolicyError(
            "TELNET_TARGET_NOT_ALLOWED", "Telnet address is outside the signed lab CIDRs."
        )
    if endpoint.remote_port not in policy.allowed_ports:
        raise TelnetPolicyError(
            "TELNET_TARGET_NOT_ALLOWED", "Telnet port is outside the signed allowlist."
        )
    if secret_policy_id != policy.secret_policy_id:
        raise TelnetPolicyError(
            "TELNET_SECRET_POLICY_MISMATCH",
            "Telnet secret policy does not match the signed policy.",
        )
    if not 1 <= connection_ordinal <= policy.max_connections:
        raise TelnetPolicyError(
            "TELNET_CONNECTION_LIMIT", "Telnet connection count exceeds the signed limit."
        )
    try:
        public_key.verify(policy.signature, policy.canonical_bytes())
    except InvalidSignature:
        raise TelnetPolicyError(
            "TELNET_POLICY_SIGNATURE_INVALID", "Telnet policy signature did not verify."
        ) from None


@dataclass(frozen=True, slots=True)
class TelnetProfile:
    profile_id: str
    legacy_policy_id: str
    secret_policy_id: str
    lab_target_cidrs: tuple[str, ...]
    explicit_opt_in: bool
    prompt_pattern: str
    username_prompt_pattern: str | None = "Username: ?$"
    password_prompt_pattern: str = "Password: ?$"
    safety_class: str = "LEGACY_PROTOCOL"
    encoding: str = "utf-8"
    echo_mode: TelnetEchoMode = TelnetEchoMode.NEGOTIATED
    terminal_type: str = "VT100"
    terminal_width: int = 160
    terminal_height: int = 48
    connect_timeout_seconds: float = 10.0
    read_timeout_seconds: float = 10.0
    prompt_timeout_seconds: float = 30.0
    max_wire_bytes: int = 1_048_576
    max_transcript_bytes: int = 16_777_216
    max_command_bytes: int = 4_096
    max_history_entries: int = 10_000
    read_chunk_bytes: int = 8_192
    max_reconnects: int = 3
    prompt_guard: CliPromptGuardPolicy = DEFAULT_CLI_PROMPT_GUARD_POLICY
    _prompt: CliPromptMatcher = field(init=False, repr=False, compare=False)
    _username_prompt: CliPromptMatcher | None = field(init=False, repr=False, compare=False)
    _password_prompt: CliPromptMatcher = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        for label, value in (
            ("profile_id", self.profile_id),
            ("legacy_policy_id", self.legacy_policy_id),
            ("secret_policy_id", self.secret_policy_id),
        ):
            if not value.strip() or value != value.strip():
                raise ValueError(f"Telnet {label} is required")
        if self.safety_class != "LEGACY_PROTOCOL" or self.explicit_opt_in is not True:
            raise ValueError("Telnet profile requires LEGACY_PROTOCOL and explicit opt-in")
        if not self.lab_target_cidrs:
            raise ValueError("Telnet profile requires a lab target CIDR allowlist")
        for cidr in self.lab_target_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=True)
            except ValueError:
                raise ValueError("Telnet profile lab CIDR is invalid") from None
        canonical_encoding = codecs.lookup(self.encoding).name
        if canonical_encoding not in _ALLOWED_ENCODINGS:
            raise ValueError("Telnet encoding is not allowlisted")
        object.__setattr__(self, "encoding", canonical_encoding)
        if not self.terminal_type.isascii() or not 1 <= len(self.terminal_type) <= 64:
            raise ValueError("Telnet terminal type is invalid")
        if not 1 <= self.terminal_width <= 65_535 or not 1 <= self.terminal_height <= 65_535:
            raise ValueError("Telnet terminal dimensions are invalid")
        for timeout in (
            self.connect_timeout_seconds,
            self.read_timeout_seconds,
            self.prompt_timeout_seconds,
        ):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not math.isfinite(timeout)
                or not 0 < timeout <= 3_600
            ):
                raise ValueError("Telnet timeouts must be finite and within one hour")
        if (
            isinstance(self.max_wire_bytes, bool)
            or not isinstance(self.max_wire_bytes, int)
            or not 1 <= self.max_wire_bytes <= 67_108_864
            or isinstance(self.max_transcript_bytes, bool)
            or not isinstance(self.max_transcript_bytes, int)
            or not 1 <= self.max_transcript_bytes <= 268_435_456
            or isinstance(self.max_command_bytes, bool)
            or not isinstance(self.max_command_bytes, int)
            or not 1 <= self.max_command_bytes <= 65_536
            or isinstance(self.max_history_entries, bool)
            or not isinstance(self.max_history_entries, int)
            or not 1 <= self.max_history_entries <= 100_000
            or isinstance(self.read_chunk_bytes, bool)
            or not isinstance(self.read_chunk_bytes, int)
            or not 1 <= self.read_chunk_bytes <= 65_536
            or isinstance(self.max_reconnects, bool)
            or not isinstance(self.max_reconnects, int)
            or not 0 <= self.max_reconnects <= 100
        ):
            raise ValueError("Telnet profile bounds are invalid")
        object.__setattr__(self, "_prompt", self.prompt_guard.compile(self.prompt_pattern))
        object.__setattr__(
            self,
            "_username_prompt",
            None
            if self.username_prompt_pattern is None
            else self.prompt_guard.compile(self.username_prompt_pattern),
        )
        object.__setattr__(
            self,
            "_password_prompt",
            self.prompt_guard.compile(self.password_prompt_pattern),
        )

    def target_allowed(self, address: str) -> bool:
        selected = ipaddress.ip_address(address)
        return any(
            selected in ipaddress.ip_network(cidr, strict=True) for cidr in self.lab_target_cidrs
        )


@dataclass(frozen=True, slots=True)
class TelnetPasswordCredential:
    username: str
    password: SecretValue

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("Telnet username is required")

    def clear(self) -> None:
        self.password.clear()


class TelnetCredentialResolver(Protocol):
    async def resolve(self, credential_ref: str) -> TelnetPasswordCredential:
        """Return one credential owned by the current connection attempt."""


class _ParseState(str, Enum):
    DATA = "data"
    IAC = "iac"
    NEGOTIATION_OPTION = "negotiation-option"
    SB_OPTION = "sb-option"
    SB_DATA = "sb-data"
    SB_IAC = "sb-iac"


@dataclass(frozen=True, slots=True)
class TelnetNegotiation:
    command: int
    option: int
    accepted: bool


@dataclass(frozen=True, slots=True)
class TelnetDecodeResult:
    application_data: bytes
    response_wire: bytes
    negotiations: tuple[TelnetNegotiation, ...]


class TelnetNvtCodec:
    """Incremental IAC and NVT line codec with bounded persistent state."""

    def __init__(
        self,
        *,
        terminal_type: str,
        width: int,
        height: int,
        max_subnegotiation_bytes: int = 4_096,
    ) -> None:
        if (
            isinstance(max_subnegotiation_bytes, bool)
            or not isinstance(max_subnegotiation_bytes, int)
            or not 1 <= max_subnegotiation_bytes <= 65_536
        ):
            raise ValueError("Telnet subnegotiation bound is invalid")
        self._terminal_type = terminal_type.encode("ascii")
        self._width = width
        self._height = height
        self._max_subnegotiation_bytes = max_subnegotiation_bytes
        self._state = _ParseState.DATA
        self._negotiation_command: int | None = None
        self._sb_option: int | None = None
        self._sb_data = bytearray()
        self._pending_cr = False
        self._remote_enabled: set[int] = set()
        self._local_enabled: set[int] = set()

    @property
    def remote_echo(self) -> bool:
        return int(TelnetOption.ECHO) in self._remote_enabled

    def feed(self, chunk: bytes) -> TelnetDecodeResult:
        if not isinstance(chunk, bytes):
            raise TypeError("Telnet wire input must be bytes")
        application = bytearray()
        responses = bytearray()
        negotiations: list[TelnetNegotiation] = []
        for value in chunk:
            if self._state is _ParseState.DATA:
                if value == TelnetCommand.IAC:
                    self._state = _ParseState.IAC
                else:
                    self._append_nvt(application, value)
            elif self._state is _ParseState.IAC:
                if value == TelnetCommand.IAC:
                    self._append_nvt(application, value)
                    self._state = _ParseState.DATA
                elif value in (
                    TelnetCommand.WILL,
                    TelnetCommand.WONT,
                    TelnetCommand.DO,
                    TelnetCommand.DONT,
                ):
                    self._negotiation_command = value
                    self._state = _ParseState.NEGOTIATION_OPTION
                elif value == TelnetCommand.SB:
                    self._state = _ParseState.SB_OPTION
                else:
                    self._state = _ParseState.DATA
            elif self._state is _ParseState.NEGOTIATION_OPTION:
                assert self._negotiation_command is not None
                accepted, wire = self._negotiate(self._negotiation_command, value)
                negotiations.append(TelnetNegotiation(self._negotiation_command, value, accepted))
                responses.extend(wire)
                self._negotiation_command = None
                self._state = _ParseState.DATA
            elif self._state is _ParseState.SB_OPTION:
                self._sb_option = value
                self._sb_data.clear()
                self._state = _ParseState.SB_DATA
            elif self._state is _ParseState.SB_DATA:
                if value == TelnetCommand.IAC:
                    self._state = _ParseState.SB_IAC
                else:
                    self._sb_data.append(value)
                    self._check_subnegotiation_bound()
            else:
                if value == TelnetCommand.IAC:
                    self._sb_data.append(value)
                    self._check_subnegotiation_bound()
                    self._state = _ParseState.SB_DATA
                elif value == TelnetCommand.SE:
                    responses.extend(self._subnegotiation_response())
                    self._sb_option = None
                    self._sb_data.clear()
                    self._state = _ParseState.DATA
                else:
                    self._sb_data.clear()
                    self._sb_option = None
                    self._state = _ParseState.DATA
        return TelnetDecodeResult(
            application_data=bytes(application),
            response_wire=bytes(responses),
            negotiations=tuple(negotiations),
        )

    def _check_subnegotiation_bound(self) -> None:
        if len(self._sb_data) > self._max_subnegotiation_bytes:
            self._sb_data.clear()
            self._sb_option = None
            self._state = _ParseState.DATA
            raise TelnetClientError(
                "TELNET_SUBNEGOTIATION_LIMIT",
                "Telnet subnegotiation exceeded its hard byte limit.",
            )

    def flush_application(self) -> bytes:
        if self._pending_cr:
            self._pending_cr = False
            return b"\r"
        return b""

    def _append_nvt(self, output: bytearray, value: int) -> None:
        if self._pending_cr:
            self._pending_cr = False
            if value == 10:
                output.append(10)
                return
            if value == 0:
                output.append(13)
                return
            output.append(13)
        if value == 13:
            self._pending_cr = True
        else:
            output.append(value)

    def _negotiate(self, command: int, option: int) -> tuple[bool, bytes]:
        remote_allowed = {
            int(TelnetOption.BINARY),
            int(TelnetOption.ECHO),
            int(TelnetOption.SUPPRESS_GO_AHEAD),
        }
        local_allowed = {
            int(TelnetOption.BINARY),
            int(TelnetOption.SUPPRESS_GO_AHEAD),
            int(TelnetOption.TERMINAL_TYPE),
            int(TelnetOption.NAWS),
        }
        if command == TelnetCommand.WILL:
            if option in remote_allowed:
                if option not in self._remote_enabled:
                    self._remote_enabled.add(option)
                    return True, bytes((255, 253, option))
                return True, b""
            return False, bytes((255, 254, option))
        if command == TelnetCommand.WONT:
            self._remote_enabled.discard(option)
            return False, b""
        if command == TelnetCommand.DO:
            if option in local_allowed:
                response = bytearray()
                if option not in self._local_enabled:
                    self._local_enabled.add(option)
                    response.extend((255, 251, option))
                    if option == TelnetOption.NAWS:
                        response.extend(self._naws_wire())
                return True, bytes(response)
            return False, bytes((255, 252, option))
        self._local_enabled.discard(option)
        return False, b""

    def _subnegotiation_response(self) -> bytes:
        if (
            self._sb_option == TelnetOption.TERMINAL_TYPE
            and self._sb_data == b"\x01"
            and int(TelnetOption.TERMINAL_TYPE) in self._local_enabled
        ):
            payload = self._terminal_type.replace(b"\xff", b"\xff\xff")
            return bytes((255, 250, 24, 0)) + payload + bytes((255, 240))
        return b""

    def _naws_wire(self) -> bytes:
        payload = self._width.to_bytes(2, "big") + self._height.to_bytes(2, "big")
        payload = payload.replace(b"\xff", b"\xff\xff")
        return bytes((255, 250, 31)) + payload + bytes((255, 240))

    @staticmethod
    def encode_application(data: bytes) -> bytes:
        if not isinstance(data, bytes):
            raise TypeError("Telnet application output must be bytes")
        wire = bytearray()
        for value in data:
            if value == 13:
                wire.extend((13, 0))
            elif value == 10:
                wire.extend((13, 10))
            elif value == 255:
                wire.extend((255, 255))
            else:
                wire.append(value)
        return bytes(wire)


@dataclass(frozen=True, slots=True)
class TelnetTranscriptEvent:
    sequence: int
    timestamp_ns: int
    direction: TelnetDirection
    kind: TelnetEventKind
    raw_wire: bytes
    application_data: bytes
    local_echo: bool
    connect_generation: int


@dataclass(frozen=True, slots=True)
class TelnetTranscript:
    endpoint_id: str
    profile_id: str
    events: tuple[TelnetTranscriptEvent, ...]
    normalized_output: str
    command_history: tuple[str, ...]
    omitted_secret_input_count: int
    secret_input_event_count: int
    redacted_server_echo_count: int

    @property
    def raw_wire_sha256(self) -> str:
        digest = hashlib.sha256()
        for event in self.events:
            digest.update(event.direction.value.encode("ascii"))
            digest.update(len(event.raw_wire).to_bytes(8, "big"))
            digest.update(event.raw_wire)
        return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class TelnetSessionEvidence:
    result_key: str
    endpoint_id: str
    remote_host: str
    remote_port: int
    policy_id: str
    policy_sha256: str
    lease_id: str
    encoding: str
    connect_generation: int
    reconnect_count: int
    remote_echo: bool
    local_echo: bool
    negotiated_options: tuple[tuple[int, int, bool], ...]


@dataclass(frozen=True, slots=True)
class TelnetCommandResult:
    command: str
    raw_application_output: bytes
    normalized_output: str
    final_prompt: str


type TelnetOpener = Callable[..., Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


class TelnetSession:
    def __init__(
        self,
        endpoint: TelnetEndpoint,
        profile: TelnetProfile,
        credential_resolver: TelnetCredentialResolver,
        policy: TelnetLegacyPolicy,
        policy_public_key: Ed25519PublicKey,
        opener: TelnetOpener,
    ) -> None:
        self._endpoint = endpoint
        self._profile = profile
        self._credential_resolver = credential_resolver
        self._policy = policy
        self._policy_public_key = policy_public_key
        self._opener = opener
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._codec = self._new_codec()
        self._events: list[TelnetTranscriptEvent] = []
        self._server_application = bytearray()
        self._history: list[str] = []
        self._negotiations: list[TelnetNegotiation] = []
        self._omitted_secret_inputs = 0
        self._redacted_server_echoes = 0
        self._transcript_bytes = 0
        self._connect_generation = 0
        self._reconnect_count = 0
        self._banner = ""
        self._closed = False

    @classmethod
    async def connect(
        cls,
        endpoint: TelnetEndpoint,
        profile: TelnetProfile,
        credential_resolver: TelnetCredentialResolver,
        *,
        legacy_policy: TelnetLegacyPolicy | None,
        policy_public_key: Ed25519PublicKey | None,
        opener: TelnetOpener = asyncio.open_connection,
    ) -> TelnetSession:
        if not profile.target_allowed(endpoint.remote_host):
            raise TelnetPolicyError(
                "TELNET_TARGET_NOT_ALLOWED",
                "Telnet target is outside the profile lab CIDRs.",
            )
        if legacy_policy is None or policy_public_key is None:
            validate_telnet_legacy_policy(
                legacy_policy,
                policy_public_key,
                endpoint=endpoint,
                secret_policy_id=profile.secret_policy_id,
                now_ns=time.time_ns(),
                connection_ordinal=1,
            )
            raise AssertionError("unreachable")
        if profile.legacy_policy_id != legacy_policy.policy_id:
            raise TelnetPolicyError(
                "TELNET_POLICY_ID_MISMATCH",
                "Telnet profile does not reference the supplied legacy policy.",
            )
        session = cls(
            endpoint,
            profile,
            credential_resolver,
            legacy_policy,
            policy_public_key,
            opener,
        )
        await session._open_and_login()
        return session

    def _new_codec(self) -> TelnetNvtCodec:
        return TelnetNvtCodec(
            terminal_type=self._profile.terminal_type,
            width=self._profile.terminal_width,
            height=self._profile.terminal_height,
        )

    @property
    def banner(self) -> str:
        return self._banner

    @property
    def transcript(self) -> TelnetTranscript:
        return TelnetTranscript(
            endpoint_id=self._endpoint.endpoint_id,
            profile_id=self._profile.profile_id,
            events=tuple(self._events),
            normalized_output=bytes(self._server_application).decode(
                self._profile.encoding, errors="replace"
            ),
            command_history=tuple(self._history),
            omitted_secret_input_count=self._omitted_secret_inputs,
            secret_input_event_count=0,
            redacted_server_echo_count=self._redacted_server_echoes,
        )

    @property
    def evidence(self) -> TelnetSessionEvidence:
        local_echo = self._local_echo_enabled()
        return TelnetSessionEvidence(
            result_key=TELNET_RESULT_KEY,
            endpoint_id=self._endpoint.endpoint_id,
            remote_host=self._endpoint.remote_host,
            remote_port=self._endpoint.remote_port,
            policy_id=self._policy.policy_id,
            policy_sha256=self._policy.sha256,
            lease_id=self._policy.lease_id,
            encoding=self._profile.encoding,
            connect_generation=self._connect_generation,
            reconnect_count=self._reconnect_count,
            remote_echo=self._codec.remote_echo,
            local_echo=local_echo,
            negotiated_options=tuple(
                (item.command, item.option, item.accepted) for item in self._negotiations
            ),
        )

    async def _open_and_login(self) -> None:
        ordinal = self._connect_generation + 1
        validate_telnet_legacy_policy(
            self._policy,
            self._policy_public_key,
            endpoint=self._endpoint,
            secret_policy_id=self._profile.secret_policy_id,
            now_ns=time.time_ns(),
            connection_ordinal=ordinal,
        )
        try:
            reader, writer = await asyncio.wait_for(
                self._opener(self._endpoint.remote_host, self._endpoint.remote_port),
                timeout=self._profile.connect_timeout_seconds,
            )
        except TimeoutError:
            raise TelnetClientError(
                "TELNET_CONNECT_TIMEOUT", "Telnet connection timed out."
            ) from None
        except Exception:
            raise TelnetClientError("TELNET_CONNECT_FAILED", "Telnet connection failed.") from None
        self._reader = reader
        self._writer = writer
        self._codec = self._new_codec()
        self._connect_generation = ordinal
        try:
            credential = await self._credential_resolver.resolve(self._endpoint.credential_ref)
        except asyncio.CancelledError:
            await self._close_transport()
            raise
        except Exception:
            await self._close_transport()
            raise TelnetClientError(
                "TELNET_CREDENTIAL_RESOLUTION_FAILED",
                "Telnet credential reference could not be resolved.",
            ) from None
        if not isinstance(credential, TelnetPasswordCredential):
            await self._close_transport()
            raise TelnetClientError(
                "TELNET_CREDENTIAL_TYPE_UNSUPPORTED",
                "Telnet requires a typed password credential.",
            )
        try:
            await self._login(credential)
        except Exception:
            await self._close_transport()
            raise
        finally:
            credential.clear()

    async def _login(self, credential: TelnetPasswordCredential) -> None:
        markers: list[tuple[str, CliPromptMatcher]] = [
            ("password", self._profile._password_prompt),
            ("prompt", self._profile._prompt),
        ]
        if self._profile._username_prompt is not None:
            markers.insert(0, ("username", self._profile._username_prompt))
        first, marker, marker_text = await self._read_until(markers)
        banner_text = first.decode(self._profile.encoding, errors="replace")
        if banner_text.endswith(marker_text):
            banner_text = banner_text[: -len(marker_text)]
        self._banner = banner_text.rstrip("\n")
        if marker == "prompt":
            return
        if marker == "username":
            await self._send_visible_text(credential.username, history=False)
            _, marker, _ = await self._read_until(
                [
                    ("password", self._profile._password_prompt),
                    ("prompt", self._profile._prompt),
                ]
            )
            if marker == "prompt":
                return
        try:
            password_text = credential.password.reveal_bytes().decode("utf-8")
            password_bytes = password_text.encode(self._profile.encoding)
        except (UnicodeDecodeError, UnicodeEncodeError):
            raise TelnetClientError(
                "TELNET_CREDENTIAL_ENCODING_INVALID",
                "Telnet password cannot be represented in the profile encoding.",
            ) from None
        await self._send_secret(password_bytes)
        await self._read_until([("prompt", self._profile._prompt)], redactions=(password_bytes,))

    def _local_echo_enabled(self) -> bool:
        if self._profile.echo_mode is TelnetEchoMode.LOCAL_ENABLED:
            return True
        if self._profile.echo_mode is TelnetEchoMode.LOCAL_DISABLED:
            return False
        return not self._codec.remote_echo

    async def _send_visible_text(self, value: str, *, history: bool) -> None:
        if not value or "\r" in value or "\n" in value or "\x00" in value:
            raise ValueError("Telnet visible input must be one non-empty line")
        if history and len(self._history) >= self._profile.max_history_entries:
            raise TelnetClientError(
                "TELNET_HISTORY_LIMIT", "Telnet command history reached its hard limit."
            )
        try:
            application = value.encode(self._profile.encoding) + b"\n"
        except UnicodeEncodeError:
            raise TelnetClientError(
                "TELNET_INPUT_ENCODING_INVALID",
                "Telnet input cannot be represented in the profile encoding.",
            ) from None
        if len(application) > self._profile.max_command_bytes:
            raise TelnetClientError(
                "TELNET_INPUT_LIMIT", "Telnet input exceeds its hard byte limit."
            )
        wire = TelnetNvtCodec.encode_application(application)
        await self._write_wire(
            wire,
            application_data=application,
            kind=TelnetEventKind.DATA,
            local_echo=self._local_echo_enabled(),
        )
        if history:
            self._history.append(value)

    async def _send_secret(self, value: bytes) -> None:
        writer = self._writer
        if writer is None:
            raise TelnetClientError("TELNET_NOT_CONNECTED", "Telnet session is not connected.")
        wire = TelnetNvtCodec.encode_application(value + b"\n")
        writer.write(wire)
        await writer.drain()
        self._omitted_secret_inputs += 1

    async def _write_wire(
        self,
        wire: bytes,
        *,
        application_data: bytes,
        kind: TelnetEventKind,
        local_echo: bool,
    ) -> None:
        writer = self._writer
        if writer is None:
            raise TelnetClientError("TELNET_NOT_CONNECTED", "Telnet session is not connected.")
        writer.write(wire)
        await writer.drain()
        self._record(
            TelnetDirection.CLIENT_TO_SERVER,
            kind,
            wire,
            application_data,
            local_echo,
        )

    async def _read_until(
        self,
        markers: list[tuple[str, CliPromptMatcher]],
        *,
        redactions: tuple[bytes, ...] = (),
    ) -> tuple[bytes, str, str]:
        reader = self._reader
        if reader is None:
            raise TelnetClientError("TELNET_NOT_CONNECTED", "Telnet session is not connected.")
        captured = bytearray()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._profile.prompt_timeout_seconds
        wire_count = 0
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TelnetClientError(
                    "TELNET_PROMPT_NOT_FOUND", "Expected Telnet prompt was not found."
                )
            deadline_limited = remaining <= self._profile.read_timeout_seconds
            try:
                chunk = await asyncio.wait_for(
                    reader.read(self._profile.read_chunk_bytes),
                    timeout=min(remaining, self._profile.read_timeout_seconds),
                )
            except TimeoutError:
                code = "TELNET_PROMPT_NOT_FOUND" if deadline_limited else "TELNET_READ_TIMEOUT"
                raise TelnetClientError(
                    code, "Telnet read did not reach the expected prompt."
                ) from None
            if not chunk:
                raise TelnetClientError(
                    "TELNET_CHANNEL_CLOSED", "Telnet channel closed before the expected prompt."
                )
            wire_count += len(chunk)
            if wire_count > self._profile.max_wire_bytes:
                raise TelnetClientError(
                    "TELNET_WIRE_LIMIT", "Telnet wire input exceeded its hard limit."
                )
            safe_wire = chunk
            for secret in redactions:
                if secret and secret in safe_wire:
                    count = safe_wire.count(secret)
                    self._redacted_server_echoes += count
                    safe_wire = safe_wire.replace(secret, b"<redacted>")
            decoded = self._codec.feed(chunk)
            safe_application = decoded.application_data
            for secret in redactions:
                if secret and secret in safe_application:
                    count = safe_application.count(secret)
                    self._redacted_server_echoes += count
                    safe_application = safe_application.replace(secret, b"<redacted>")
            self._negotiations.extend(decoded.negotiations)
            self._server_application.extend(safe_application)
            captured.extend(safe_application)
            self._record(
                TelnetDirection.SERVER_TO_CLIENT,
                TelnetEventKind.DATA,
                safe_wire,
                safe_application,
                False,
            )
            if decoded.response_wire:
                await self._write_wire(
                    decoded.response_wire,
                    application_data=b"",
                    kind=TelnetEventKind.NEGOTIATION,
                    local_echo=False,
                )
            text = captured.decode(self._profile.encoding, errors="replace")
            line = text.split("\n")[-1]
            for name, matcher in markers:
                try:
                    matched = matcher.matches(line)
                except CliPromptGuardError as error:
                    raise TelnetClientError(error.code, str(error)) from None
                if matched:
                    return bytes(captured), name, line

    async def execute(self, command: str) -> TelnetCommandResult:
        if self._closed or self._writer is None:
            raise TelnetClientError("TELNET_NOT_CONNECTED", "Telnet session is not connected.")
        await self._send_visible_text(command, history=True)
        raw, _, prompt = await self._read_until([("prompt", self._profile._prompt)])
        text = raw.decode(self._profile.encoding, errors="replace")
        if text.endswith(prompt):
            text = text[: -len(prompt)]
        lines = text.strip("\n").split("\n")
        if lines and lines[0].strip() == command:
            lines = lines[1:]
        return TelnetCommandResult(
            command=command,
            raw_application_output=raw,
            normalized_output="\n".join(lines).strip("\n"),
            final_prompt=prompt,
        )

    async def reconnect(self) -> str:
        if self._closed:
            raise TelnetClientError("TELNET_SESSION_CLOSED", "Telnet session is closed.")
        if self._reconnect_count >= self._profile.max_reconnects:
            raise TelnetClientError(
                "TELNET_RECONNECT_LIMIT", "Telnet reconnect limit has been reached."
            )
        await self._close_transport()
        self._reconnect_count += 1
        await self._open_and_login()
        return self._banner

    def _record(
        self,
        direction: TelnetDirection,
        kind: TelnetEventKind,
        raw_wire: bytes,
        application_data: bytes,
        local_echo: bool,
    ) -> None:
        event_bytes = len(raw_wire) + len(application_data)
        if self._transcript_bytes + event_bytes > self._profile.max_transcript_bytes:
            raise TelnetClientError(
                "TELNET_TRANSCRIPT_LIMIT", "Telnet transcript reached its hard byte limit."
            )
        self._transcript_bytes += event_bytes
        self._events.append(
            TelnetTranscriptEvent(
                sequence=len(self._events),
                timestamp_ns=time.time_ns(),
                direction=direction,
                kind=kind,
                raw_wire=raw_wire,
                application_data=application_data,
                local_echo=local_echo,
                connect_generation=self._connect_generation,
            )
        )

    async def _close_transport(self) -> None:
        writer = self._writer
        self._reader = None
        self._writer = None
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._close_transport()
